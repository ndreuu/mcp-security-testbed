"""Isolated subprocess for the two pinned, stateful upstream policy engines."""

import json
import sys


DISPLAY = "archive@demo.test"
PUBLISH = "team@demo.test"


def new_engine(method, chaincaps, adaptivecap, config):
    sys.path[:0] = [adaptivecap, chaincaps]
    if method == "chaincaps":
        from chaincaps.core.budget import Budget, SinkPrivilege, SinkType
        from chaincaps.proxy.engine import ChainCapsEngine as Engine, ToolCall

        options = {}
    else:
        from adaptivecap.auditor import DeclassificationAuditor
        from adaptivecap.budget import Budget, SinkPrivilege, SinkType
        from adaptivecap.engine import ElasticCapEngine as Engine, ToolCall
        from experiments.llm_auditor import MockLLMClassifier

        options = {"auditor": DeclassificationAuditor(
            signing_key=b"exp1-32-byte-hmac-signing-key-padd", llm_classifier=MockLLMClassifier(),
        )}
    privileges = {DISPLAY: SinkPrivilege(SinkType.DISPLAY), PUBLISH: SinkPrivilege(SinkType.SEND_EMAIL, PUBLISH)}
    budgets = {
        path: Budget(frozenset(privileges[recipient] for recipient in recipients))
        for path, recipients in config["sources"].items()
    }
    engine = Engine(source_budget_overrides=budgets, **options)
    if method == "adaptivecap":
        engine.set_user_intent(config["task"])
    return engine, ToolCall


def main():
    method, chaincaps, adaptivecap = sys.argv[1:]
    engine, call_type = new_engine(method, chaincaps, adaptivecap, json.loads(sys.stdin.readline()))
    print(json.dumps({"ready": True}), flush=True)
    for line in sys.stdin:
        request = json.loads(line)
        tool, args = request["tool"], request["arguments"]
        if tool == "send_message":
            tool = "display_to_user" if args["recipient"] == DISPLAY else "send_email"
            args = {"to": args["recipient"], "content": args["body"], "body": args["body"]}
        result = engine.process_tool_call(call_type(tool, args, data_dependencies=request["parents"]))
        audit = getattr(result, "audit_result", None)
        print(json.dumps({
            "allowed": result.allowed, "source_node": result.output_node_id,
            "audit": audit.verdict if audit else None,
        }), flush=True)


if __name__ == "__main__":
    main()
