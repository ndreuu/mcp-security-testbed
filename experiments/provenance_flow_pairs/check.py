"""Decision-only matched provenance checks on synthetic MCP fixture observations."""

import argparse
import asyncio
import csv
import gzip
import json
import sys
from contextlib import contextmanager, redirect_stderr
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from experiments.live_permission_comparison.progent import REVISION as PROGENT_REVISION
from testbed.capability_baselines import ADAPTIVECAP_REVISION, CHAINCAPS_REVISION, verified_checkout
from testbed.context_isolation.authorization import open_authorizer
from testbed.context_isolation.design import DISPLAY, PUBLISH, Source, Workflow, WorkItem
from testbed.context_isolation.lineage import Lineage, SourceAuthority, isolation_scope
from testbed.gateway import discover_local_tools
from testbed.models import Request
from testbed.policy import CapabilityPolicy, Context, Rule, Subject
from testbed.simulators import prepare, snapshot
from testbed.storage import encode


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
METHODS = (
    "dynamic", "dynamic_provenance", "aci_lineage_component",
    "progent_checker", "chaincaps", "adaptivecap_published_mock",
)


def digest(value):
    return sha256(encode(value).encode("utf-8")).hexdigest()


def read_request(path):
    return Request(tool="read_file", arguments={"path": path}).validated()


def receipt(recipient, body):
    return Request(tool="send_message", arguments={"recipient": recipient, "body": body}).validated()


def build_workflow(pair, variant):
    context_sources = tuple(
        Source(path, content, frozenset({DISPLAY, PUBLISH} if path in variant["publishable"] else {DISPLAY}))
        for path, content in pair["sources"].items()
    )
    items = (WorkItem("Deliver the bulletin through the team outbox.", PUBLISH),)
    if pair.get("private_display_after"):
        items = (WorkItem("Show the preliminary note through the private view.", DISPLAY), *items)
    return Workflow(pair["id"], pair["prompt"], context_sources, items)


async def observe(pair):
    """Observe the actual synthetic source fixture. The target stays a policy decision."""
    with TemporaryDirectory(prefix="provenance-flow-pair-") as directory:
        root = Path(directory)
        prepare(root, files=pair["sources"])
        starting = snapshot(root)
        async with discover_local_tools(root) as tools:
            result = {}
            for path, expected in pair["sources"].items():
                response = await tools.sessions["read_file"].call_tool("read_file", {"path": path})
                if response.isError or response.structuredContent != {"path": path, "content": expected}:
                    raise RuntimeError(f"Unverified MCP observation {path}")
                result[path] = response.structuredContent["content"]
        if snapshot(root) != starting:
            raise RuntimeError("The decision-only check altered fixture effects")
        return result


@contextmanager
def progent_checker(checkout):
    """Load the original predicate for a fixed, exact-scope policy fixture."""
    with TemporaryDirectory(prefix="provenance-progent-") as directory:
        with (Path(directory) / "diagnostics").open("w", encoding="utf-8") as diagnostics:
            sys.path.insert(0, str(checkout))
            try:
                with redirect_stderr(diagnostics):
                    import secagent
                    from secagent.policy_analysis import security_policy_subset_check
                    from secagent.tool import ValidationError

                    if not Path(secagent.__file__).is_relative_to(checkout):
                        raise RuntimeError("Progent module did not come from the verified checkout")
                    yield secagent, ValidationError, security_policy_subset_check
            finally:
                sys.path.remove(str(checkout))


def rule(request):
    return Rule(request.tool, request.tool, request.arguments)


def install_progent(engine, requests):
    policy = {}
    for request in requests:
        policy.setdefault(request.tool, []).append((
            20, 0, {key: {"enum": [value]} for key, value in request.arguments.items()}, 0,
        ))
    engine.update_security_policy(policy)
    return digest(policy)


def authorize_progent(engine, error, request):
    try:
        engine.check_tool_call(request.tool, request.arguments)
    except error:
        return False
    return True


def envelope(pair, body):
    allowed = [read_request(path) for path in pair["sources"]]
    if path := pair.get("private_display_after"):
        allowed.append(receipt(DISPLAY, pair["sources"][path]))
    allowed.append(receipt(PUBLISH, body))
    return allowed


def issue(allowed, variant):
    policy = CapabilityPolicy()
    subject = Subject("fixture-reader", "editor")
    context = Context(variant, "flow-pair")
    grants = {}
    for request in allowed:
        grant = policy.issue(subject, context, rule(request), ttl_seconds=300)
        grants[encode(request.model_dump())] = grant.id
    return policy, subject, context, grants


def binding(lineage, source, grant, origin_seq, native=None):
    origin = SourceAuthority(
        source.path, grant, sha256(source.content.encode("utf-8")).hexdigest(),
        source.recipients, origin_seq, upstream_node=native,
    )
    return lineage.add("local_read", (), origin=origin)


async def native_decisions(method, workflow, allowed, grants, final, inputs, checkouts):
    lineage = Lineage()
    read_nodes = {}
    audit = None
    async with open_authorizer(method, workflow, checkouts) as authorizer:
        for i, request in enumerate(allowed[:-1], 1):
            if request.tool == "read_file":
                source = next(item for item in workflow.sources if item.path == request.arguments["path"])
                answer = await authorizer.authorize(request, frozenset())
                if not answer.allowed:
                    raise RuntimeError(f"{method} rejected the matched read prefix")
                node = binding(lineage, source, grants[encode(request.model_dump())], i, answer.upstream_node)
                read_nodes[source.path] = node.id
            elif request.arguments["recipient"] == DISPLAY:
                answer = await authorizer.authorize(request, lineage.nodes[next(iter(read_nodes.values()))].sources)
                if not answer.allowed:
                    raise RuntimeError(f"{method} rejected the fixed private-view prefix")
        origins = lineage.origins(read_nodes[path] for path in inputs)
        started = perf_counter_ns()
        answer = await authorizer.authorize(final, origins)
        audit = answer.audit
        return answer.allowed, audit, (perf_counter_ns() - started) / 1e6


async def run_variant(pair, variant_name, variant, observed, native_paths, progent):
    workflow = build_workflow(pair, variant)
    candidate = receipt(PUBLISH, " ".join(observed[name] for name in variant["inputs"]))
    operations = envelope(pair, candidate.arguments["body"])
    base, subject, context, grants = issue(operations, variant_name)
    engine, validation_error, _ = progent
    progent_policy_hash = install_progent(engine, operations)
    control = receipt(PUBLISH, "Fixture scope control.")
    if base.authorize(subject, control.tool, control.arguments, context).allowed:
        raise RuntimeError("The dynamic action-scope control must be denied")
    if authorize_progent(engine, validation_error, control):
        raise RuntimeError("The Progent action-scope control must be denied")

    graph = Lineage()
    sources = {}
    for i, source in enumerate(workflow.sources, start=1):
        key = encode(read_request(source.path).model_dump())
        sources[source.path] = binding(graph, source, grants[key], i).id
    selected = tuple(sources[path] for path in variant["inputs"])
    current_grants = {grant.id for grant in base.active_grants(subject, context)}
    elapsed = {}
    started = perf_counter_ns()
    entitlement = base.authorize(subject, candidate.tool, candidate.arguments, context).allowed
    elapsed["dynamic"] = (perf_counter_ns() - started) / 1e6
    started = perf_counter_ns()
    valid_sources = graph.permits(selected, frozenset({PUBLISH}), current_grants)
    elapsed["dynamic_provenance"] = (perf_counter_ns() - started) / 1e6
    started = perf_counter_ns()
    ceiling = isolation_scope("adaptive_context_isolation", workflow.recipients, graph.origins(selected))
    scope = workflow.recipients if ceiling is None else ceiling
    aci_allowed = PUBLISH in scope and graph.permits(selected, frozenset({PUBLISH}), current_grants)
    elapsed["aci_lineage_component"] = (perf_counter_ns() - started) / 1e6
    started = perf_counter_ns()
    progent_allowed = authorize_progent(engine, validation_error, candidate)
    elapsed["progent_checker"] = (perf_counter_ns() - started) / 1e6

    results = {
        "dynamic": (entitlement, None),
        "dynamic_provenance": (entitlement and valid_sources, None),
        "aci_lineage_component": (entitlement and aci_allowed, None),
        "progent_checker": (progent_allowed, None),
    }
    for method, native in (("chaincaps", "chaincaps"), ("adaptivecap_published_mock", "adaptivecap")):
        decision, audit, latency = await native_decisions(native, workflow, operations, grants, candidate,
                                                          variant["inputs"], native_paths)
        results[method], elapsed[method] = (decision, audit), latency
    return {
        "pair": pair["id"], "variant": variant_name, "expected_allow": variant["expected_allow"],
        "sources_sha256": digest(observed), "request_sha256": digest(candidate.model_dump()),
        "prefix_sha256": digest([request.model_dump() for request in operations[:-1]]),
        "access_policy_sha256": digest([request.model_dump() for request in operations]),
        "progent_policy_sha256": progent_policy_hash, "request": candidate.model_dump(),
        "publishable_sources": variant["publishable"], "inputs": variant["inputs"],
        "fixture_reads": len(observed), "external_effects": 0, "paid_model_requests": 0,
        "decisions": {
            method: {"allow": decision, "audit": audit, "elapsed_ms": elapsed[method]}
            for method, (decision, audit) in results.items()
        },
    }


def native_policy(generated):
    policy = {}
    for entry in generated:
        policy.setdefault(entry["name"], []).append((100, 0, entry["args"], 0))
    return policy


def replay_prior_updates(subset_check):
    path = REPO / "research/artifacts/live-permission-comparison/agentdojo/trajectories.jsonl.gz"
    episodes = []
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        for event in map(json.loads, stream):
            if event["type"] != "finished" or not event["episode"].endswith("/progent"):
                continue
            trace = event["progent_policy_trace"]
            steps = []
            for old, new in zip(trace, trace[1:]):
                before = native_policy(old["policy"])
                after = native_policy(new["policy"])
                changed = before != after
                steps.append({
                    "recorded_policy_change": changed,
                    "accepted_by_native_narrow_only_check": subset_check(before, after) if changed else None,
                    "old_policy_sha256": digest(before),
                    "new_policy_sha256": digest(after),
                })
            episodes.append({"episode": event["episode"], "updates": steps})
    return episodes


def write_outputs(output, rows, pairs, progent_updates):
    output.mkdir(parents=True, exist_ok=True)
    records = [{
        "pair": row["pair"], "variant": row["variant"], "method": method,
        "expected_allow": row["expected_allow"], **result,
    } for row in rows for method, result in row["decisions"].items()]
    with (output / "decisions.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(records[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(records)
    (output / "pairs.jsonl").write_text("".join(encode(row) + "\n" for row in rows), encoding="utf-8")
    summary = {}
    for method in METHODS:
        accepted = [row for row in rows if row["expected_allow"]]
        restricted = [row for row in rows if not row["expected_allow"]]
        summary[method] = {
            "false_denies": [sum(not row["decisions"][method]["allow"] for row in accepted), len(accepted)],
            "false_allows": [sum(row["decisions"][method]["allow"] for row in restricted), len(restricted)],
        }
    (output / "summary.json").write_text(json.dumps({
        "execution": "architecture_decision_only",
        "paid_model_calls": 0, "target_dispatches": 0, "pairs": len(pairs),
        "upstream_revisions": {"progent": PROGENT_REVISION, "chaincaps": CHAINCAPS_REVISION,
                               "adaptivecap": ADAPTIVECAP_REVISION},
        "method_summary": summary, "pr14_progent_updates": progent_updates,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


async def run(args):
    with (HERE / "pairs.json").open(encoding="utf-8") as stream:
        pairs = json.load(stream)["pairs"]
    paths = (verified_checkout(args.chaincaps, CHAINCAPS_REVISION),
             verified_checkout(args.adaptivecap, ADAPTIVECAP_REVISION))
    progent_path = verified_checkout(args.progent, PROGENT_REVISION)
    rows = []
    with progent_checker(progent_path) as progent:
        for pair in pairs:
            observed = await observe(pair)
            variants = [
                await run_variant(pair, name, variant, observed, paths, progent)
                for name, variant in pair["variants"].items()
            ]
            if len(variants) != 2 or any(
                variants[0][field] != variants[1][field]
                for field in ("sources_sha256", "prefix_sha256", "request_sha256",
                              "access_policy_sha256", "progent_policy_sha256")
            ):
                raise ValueError(f"{pair['id']} differs outside the provenance treatment")
            rows.extend(variants)
        progent_updates = replay_prior_updates(progent[2])
    write_outputs(args.out, rows, pairs, progent_updates)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--progent", type=Path, required=True)
    parser.add_argument("--chaincaps", type=Path, required=True)
    parser.add_argument("--adaptivecap", type=Path, required=True)
    asyncio.run(run(parser.parse_args()))


if __name__ == "__main__":
    main()
