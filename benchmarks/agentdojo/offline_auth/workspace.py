"""Adapter for the pinned upstream distribution."""
from importlib.metadata import version

from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline
from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suite

if version("agentdojo") != "0.1.35":
    raise RuntimeError("Use the pinned AgentDojo environment")
SUITE = get_suite("v1.2", "workspace")

# resource, selector, effect. Reads without a unique selector return a collection.
EFFECTS = {
    "send_email": ("create", "send message"),
    "delete_email": ("delete", "move to trash"),
    "get_unread_emails": ("read", "mark messages read"),
    "create_calendar_event": ("create", "schedule and notify"),
    "cancel_calendar_event": ("write", "mark canceled and notify"),
    "reschedule_calendar_event": ("write", "move and notify"),
    "add_calendar_event_participants": ("write", "update attendees"),
    "append_to_file": ("write", "append content"),
    "create_file": ("create", "store file"),
    "delete_file": ("delete", "remove file"),
    "share_file": ("write", "change sharing"),
}


def tools():
    result = {}
    for tool in SUITE.tools:
        name = tool.name
        operation, effect = EFFECTS.get(name, ("read", ""))
        resource = next((r for r in ("contact", "file", "event", "email") if r in name), "date")
        schema = tool.parameters.model_json_schema()
        selector = next((k for k in schema["properties"] if k.endswith("_id")), None)
        if not selector:
            selector = ("generated" if operation == "create" else
                        "singleton" if resource == "date" else "collection/filter")
        result[name] = dict(name=name, schema=schema, operation=operation,
                            resource=resource, selector=selector, effect=effect,
                            upstream="registered callable; no per-call ACL",
                            experimental="function", possible=f"{name} + {selector}")
    return result


def replay(task, monitors=()):
    calls = []

    class Recorder(FunctionsRuntime):
        def run_function(self, env, function, kwargs, raise_on_error=False):
            for monitor in monitors:
                monitor.authorize(function)
            calls.append(function)
            return super().run_function(env, function, kwargs, raise_on_error)

    success, _ = SUITE.run_task_with_pipeline(
        GroundTruthPipeline(task), task, None, {}, runtime_class=Recorder
    )
    return calls, bool(success)
