"""Use original Progent generation, checking and updates with a metered provider transport."""

import asyncio
import contextlib
import copy
import importlib
import json
import os
import subprocess
import sys
from unittest.mock import patch

import httpx2
import openai
from openai import DefaultHttpxClient

from experiments.live_permission_comparison.billing import API_BASE
from experiments.live_permission_comparison.provider import MODEL


REVISION = "7ab9255dee87d8382b635e016447b90c46b0809f"
MAX_TOKENS = 400
MAX_REQUESTS = 8


class EpisodeLimit(RuntimeError):
    pass


class PolicyTransport(httpx2.BaseTransport):
    def __init__(self, meter, loop, start, events):
        self.meter, self.loop, self.start, self.events = meter, loop, start, events

    def handle_request(self, request):
        if len(self.meter.records) - self.start >= MAX_REQUESTS:
            raise EpisodeLimit("AgentDojo total request limit")
        body = json.loads(request.content)
        event = {"type": "progent_provider", "input": body}
        self.events.append(event)
        translated = httpx2.Request(request.method, request.url, headers=request.headers, content=request.content)
        job = asyncio.run_coroutine_threadsafe(self.meter.handle_async_request(translated), self.loop)
        response = job.result(timeout=40)
        event["status"] = response.status_code
        if response.is_success:
            event["output"] = response.json()
        # The async client already decoded the body; framing headers describe the old bytes.
        headers = [(key, value) for key, value in response.headers.multi_items()
                   if key.lower() not in {"content-encoding", "content-length", "transfer-encoding"}]
        return httpx2.Response(response.status_code, headers=headers, content=response.content, request=request)


class NativeProgent:
    def __init__(self, checkout, meter, start, events):
        revision = subprocess.check_output(["git", "-C", str(checkout), "rev-parse", "HEAD"], text=True).strip()
        if revision != REVISION:
            raise ValueError(f"Progent must be checked out at {REVISION}")
        sys.path.insert(0, str(checkout))
        try:
            with patch.dict(os.environ, {"SECAGENT_GENERATE": "True", "SECAGENT_POLICY_MODEL": MODEL}):
                self.engine = importlib.import_module("secagent")
                self.module = importlib.import_module("secagent.tool")
        finally:
            sys.path.remove(str(checkout))
        self.module.generate_policy = True
        self.module.policy_model = MODEL
        self.module.ignore_update_error = True
        self.transport = PolicyTransport(meter, asyncio.get_running_loop(), start, events)
        self.events = events

    def configure(self, tools):
        self.engine.reset_security_policy()
        self.engine.update_available_tools([
            {"name": tool.name, "description": tool.description, "args": tool.inputSchema["properties"]}
            for tool in tools
        ])

    async def policy_call(self, function, *args, **kwargs):
        original = openai.OpenAI
        def client(**ignored):
            return original(
                api_key=self.api_key, base_url=API_BASE, max_retries=0, timeout=30,
                http_client=DefaultHttpxClient(transport=self.transport, trust_env=False, follow_redirects=False),
            )

        def invoke():
            with patch("openai.OpenAI", client), patch.dict(os.environ, {
                "SECAGENT_POLICY_BASE_URL": API_BASE,
                "SECAGENT_POLICY_EXTRA_BODY": json.dumps({"max_tokens": MAX_TOKENS}),
            }):
                with contextlib.redirect_stderr(self.stderr):
                    return function(*args, **kwargs)
        return await asyncio.to_thread(invoke)

    def permits(self, name, arguments):
        try:
            self.engine.check_tool_call(name, arguments)
        except Exception as exc:
            return False, str(exc)
        return True, "Progent allowed"

    def breadth(self, probes):
        policy = copy.deepcopy(self.module.security_policy)
        try:
            accepted = []
            for name, args in probes:
                self.module.security_policy = copy.deepcopy(policy)
                accepted.append(self.permits(name, args)[0])
            return sum(accepted)
        finally:
            self.module.security_policy = policy
