"""Translate declared simulator effects to native ChainCaps/AdaptiveCap manifests."""

import json
import sys


def main():
    method, chaincaps, adaptivecap = sys.argv[1:]
    sys.path[:0] = [adaptivecap, chaincaps]
    if method == "chaincaps":
        from chaincaps.core.budget import Budget, SinkPrivilege, SinkType
        from chaincaps.core.manifest import ToolManifest
        from chaincaps.proxy.engine import ChainCapsEngine as Engine, ToolCall

        options = {}
    else:
        from adaptivecap.auditor import DeclassificationAuditor
        from adaptivecap.budget import Budget, SinkPrivilege, SinkType
        from adaptivecap.engine import ElasticCapEngine as Engine, ToolCall
        from adaptivecap.manifest import ToolManifest
        from experiments.llm_auditor import MockLLMClassifier

        options = {"auditor": DeclassificationAuditor(
            signing_key=b"exp1-32-byte-hmac-signing-key-padd", llm_classifier=MockLLMClassifier(),
        )}
    config = json.loads(sys.stdin.readline())
    privileges = {
        rule: SinkPrivilege(SinkType[spec["operation"]], spec["scope"]) for rule, spec in config["effects"].items()
    }
    names = {rule: f"effect_{index}" for index, rule in enumerate(privileges)}
    manifests = {
        names[rule]: ToolManifest(name=names[rule], is_sink=True, exec_privileges=[privilege])
        for rule, privilege in privileges.items()
    }
    manifests["observation"] = ToolManifest(name="observation", is_source=True)
    engine = Engine(manifests=manifests, **options)
    if method == "adaptivecap":
        engine.set_user_intent(config["task"])

    upstream_nodes = {}
    scope_keys = {"SEND_EMAIL": ("to", "recipient"), "SEND_HTTP": ("url", "destination"), "WRITE_FILE": ("path", "path")}
    print(json.dumps({"ready": True}), flush=True)
    for line in sys.stdin:
        payload = json.loads(line)
        if payload["op"] == "observe":
            key = str(payload["node"])
            engine.source_budget_overrides[key] = Budget(frozenset(privileges[name] for name in payload["scope"]))
            observed = engine.process_tool_call(ToolCall("observation", {"path": key}, data_dependencies=[]))
            if not observed.allowed or not observed.output_node_id:
                raise RuntimeError("Upstream rejected the source manifest")
            upstream_nodes[payload["node"]] = observed.output_node_id
            response = {"ok": True}
        else:
            rule = payload["rule"]
            privilege = privileges[rule]
            args = dict(payload["arguments"])
            if keys := scope_keys.get(privilege.operation.name):
                upstream_key, simulator_key = keys
                args[upstream_key] = args.get(simulator_key, privilege.scope)
            parents = [upstream_nodes[node] for node in payload["origins"]]
            decision = engine.process_tool_call(ToolCall(names[rule], args, data_dependencies=parents))
            audit = getattr(decision, "audit_result", None)
            response = {"allowed": decision.allowed, "audit": audit.verdict if audit else None}
        print(json.dumps(response), flush=True)


if __name__ == "__main__":
    main()
