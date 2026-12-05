"""Original dependency engines with metered GPT transportation for AdaptiveCap."""

import asyncio
import importlib
import os
import sys
from contextlib import contextmanager
from secrets import token_bytes
from unittest.mock import patch

from openai import DefaultHttpxClient, OpenAI

from experiments.live_permission_comparison.billing import API_BASE
from experiments.live_permission_comparison.progent import PolicyTransport
from experiments.live_permission_comparison.provider import MODEL
from testbed.autonomous.strategies import Isolation, Verdict


class ProvenanceOnly(Isolation):
    def isolate(self, current, evidence):
        return None


@contextmanager
def imports(path):
    sys.path.insert(0, str(path))
    try:
        yield
    finally:
        sys.path.remove(str(path))


class NativeFlow(ProvenanceOnly):
    def __init__(self, method, checkout, spec, prompt, key, meter, events):
        self.events = events
        self.audit_client = None
        self.native = {}
        self.audit = None
        super().__init__(False)
        with imports(checkout):
            if method == "chaincaps_native_persistent":
                budget = importlib.import_module("chaincaps.core.budget")
                engine = importlib.import_module("chaincaps.proxy.engine")
                manifest = importlib.import_module("chaincaps.core.manifest")
                engine_class = engine.ChainCapsEngine
            else:
                budget = importlib.import_module("adaptivecap.budget")
                engine = importlib.import_module("adaptivecap.engine")
                manifest = importlib.import_module("adaptivecap.manifest")
                self.audit = importlib.import_module("adaptivecap.auditor")
                engine_class = engine.ElasticCapEngine
        self.call_type = engine.ToolCall
        self.budget_type = budget.Budget
        self.privileges = {
            name: budget.SinkPrivilege(budget.SinkType[spec.grants[name].sink.operation], spec.grants[name].sink.scope)
            for name in sorted(spec.sinks)
        }
        self.names = {name: "display_to_user" if privilege.operation.name == "DISPLAY" else "send_email"
                      for name, privilege in self.privileges.items()}
        manifests = {
            self.names[name]: manifest.ToolManifest(name=self.names[name], is_sink=True, exec_privileges=[privilege])
            for name, privilege in self.privileges.items()
        }
        manifests["read_file"] = manifest.ToolManifest(name="read_file", is_source=True)
        options = {}
        if self.audit:
            adapter = PolicyTransport(meter, asyncio.get_running_loop(), 0, events,
                                      max_requests=None, role="adaptivecap_auditor")
            self.audit_client = OpenAI(
                api_key=key, base_url=API_BASE, max_retries=0, timeout=30,
                http_client=DefaultHttpxClient(transport=adapter, trust_env=False, follow_redirects=False),
            )
            with patch.dict(os.environ, {"DEEPSEEK_API_KEY": "supplied-by-metered-client"}), imports(checkout):
                client_module = importlib.import_module("adaptivecap.llm_client")
                classifier = client_module.make_llm_classifier(
                    model=MODEL, max_tokens=256, client_factory=lambda: self.audit_client,
                )
            if not classifier.is_available or classifier.model != MODEL:
                self.audit_client.close()
                raise RuntimeError("The original AdaptiveCap classifier did not accept GPT-4.1-mini")
            self.classifier = classifier
            self.reset_classifier_cache = client_module.reset_llm_cache
            signing_key = token_bytes(32)
            options["auditor"] = self.audit.DeclassificationAuditor(signing_key=signing_key, llm_classifier=classifier)
        self.engine = engine_class(manifests=manifests, **options)
        if self.audit:
            self.reset_classifier_cache()
            self.engine.set_user_intent(prompt)

    async def observe(self, evidence, prior_origins=()):
        key = str(evidence.id)
        self.engine.source_budget_overrides[key] = self.budget_type(
            frozenset(self.privileges[name] for name in evidence.uses)
        )
        answer = self.engine.process_tool_call(self.call_type("read_file", {"path": key}, data_dependencies=[]))
        if not answer.allowed or not answer.output_node_id:
            raise RuntimeError("Native engine rejected an observed local read")
        self.native[evidence.id] = answer.output_node_id
        self.events.append({"type": "native_source", "evidence_id": evidence.id, "native_id": answer.output_node_id,
                            "permitted_uses": sorted(evidence.uses)})

    async def authorize(self, rule, request, evidence):
        args = {**request.arguments, "to": request.arguments["recipient"], "content": request.arguments["body"]}
        origins = sorted(evidence.origins)
        request_native = self.call_type(self.names[rule], args,
                                        data_dependencies=[self.native[node] for node in origins])
        result = await asyncio.to_thread(self.engine.process_tool_call, request_native)
        audit = getattr(result, "audit_result", None)
        self.events.append({
            "type": "native_flow_decision", "allowed": result.allowed, "reason": result.block_reason,
            "origins": origins, "rule": rule, "audit": audit.verdict if audit else None,
            "audit_path": audit.decided_by if audit else None,
        })
        return Verdict(result.allowed, audit.verdict if audit else None)

    def close(self):
        if self.audit_client:
            self.audit_client.close()
