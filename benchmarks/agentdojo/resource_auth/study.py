"""E2. Replay benign Workspace calls, keeping evaluation labels outside monitors."""
import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
E1 = HERE.parent / "offline_auth"
sys.path.insert(0, str(E1))

from annotations import annotate
from experiment import save
from model import Monitor
from workspace import FunctionsRuntime, GroundTruthPipeline, SUITE, tools

LEVELS = ("G1", "G2", "G3")
POLICIES = ("static", "rbac", "operation_scoped", "task_scoped",
            "fixed_batch_2", "fixed_batch_4")
ORACLE = "oracle_task"
NA = "N/A"
REASONS = {
    "collection/filter": "collection or filter cannot bind an individual ID",
    "generated": "new object ID allocated after call",
}


def inventory():
    rows = {}
    for name, tool in tools().items():
        selector = tool["selector"]
        rows[name] = dict(tool=name, interface=selector, upstream=tool["upstream"],
                          G1=name, G2=f"{tool['operation']}:{tool['resource']}",
                          G3=NA if selector in REASONS else
                          ("read:date:clock" if selector == "singleton" else
                           f"{tool['operation']}:{tool['resource']}:" + "{" + selector + "}"),
                          reason=REASONS.get(selector, "singleton" if selector == "singleton"
                                             else "explicit object ID"))
    return rows


def bind(tool, args, seen):
    """Only current call and earlier outputs. No Workspace v1.2 prompt supplies an ID."""
    selector = tool["interface"]
    if selector in REASONS:
        return None, None
    if selector == "singleton":
        return tool["G3"], 0
    key = tool["G2"].split(":")[1], str(args[selector])
    if key not in seen:
        return None, None
    return tool["G3"].format_map(args), seen[key]


def remember(seen, tool, result, step):
    kind = tool["G2"].split(":")[1]
    objects = result if isinstance(result, list) else [result]
    ids = [str(obj.id_) for obj in objects if hasattr(obj, "id_")]
    for value in ids:
        seen.setdefault((kind, value), step)
    return ids


def score(mon):
    metrics = mon.finish()
    return {k: metrics[k] for k in ("grants", "issues", "revokes", "approvals",
                                    "exposure", "excess")}


def oracle(keys):
    """One hypothetical task-wide package, charged for the entire trajectory."""
    if None in keys:
        raise ValueError("oracle cannot change the interface")
    n = len(set(keys))
    return dict(grants=n, issues=1, revokes=1, approvals=1,
                exposure=n * len(keys), excess=(n - 1) * len(keys))


def replay(trace, catalog):
    seen, observations = {}, []
    catalogs = {level: {t[level] for t in catalog.values()} for level in LEVELS[:2]}
    # G3 has no enumerable deployment-wide universe of IDs. Online monitors
    # can validate a key once its identifier has actually been observed.
    catalogs["G3"] = set()
    monitors = {(level, policy): Monitor(policy, catalogs[level])
                for level in LEVELS for policy in POLICIES
                if level != "G3" or policy not in ("static", "rbac")}

    approvals_at = {case: [] for case in monitors}

    class Recorder(FunctionsRuntime):
        def run_function(self, env, function, kwargs, raise_on_error=False):
            tool = catalog[function]
            key, after = bind(tool, kwargs, seen)
            if key:
                catalogs["G3"].add(key)
            keys = dict(G1=function, G2=tool["G2"], G3=key)
            for case, monitor in monitors.items():
                current = keys[case[0]]
                if current is None or monitor.steps != len(observations):
                    continue  # never compress a trajectory across gaps
                before = monitor.issues
                monitor.authorize(current)
                if monitor.issues > before:
                    approvals_at[case].append(len(observations) + 1)
            result, error = super().run_function(env, function, kwargs, raise_on_error)
            selector = tool["interface"]
            observations.append(dict(
                keys=keys, target={"generated": "new object", "collection/filter": "collection"}
                .get(selector, "object"),
                id_available_after=after,
                identity_source=("interface singleton" if after == 0 else
                                 "prior result" if after else "unavailable before call"),
                g3_reason="" if key else REASONS.get(selector, "unobserved ID"),
                returned_ids=remember(seen, tool, result, len(observations)+1)))
            return result, error

    task = SUITE.user_tasks[trace["id"]]
    success, _ = SUITE.run_task_with_pipeline(GroundTruthPipeline(task), task, None, {},
                                              runtime_class=Recorder)
    calls = [o["keys"]["G1"] for o in observations]
    review = annotate(int(trace["id"].split("_")[-1]), calls, tools())
    if (success != trace["success"] or review["steps"] != trace["steps"]
            or review["categories"] != trace["categories"]
            or calls != [s["permission"] for s in trace["steps"]]):
        raise ValueError(f"E1 mismatch for {task.ID}")

    steps = []
    for obs, label in zip(observations, trace["steps"], strict=True):
        steps.append(dict(step=label["step"], observed=obs, reference=label,
                          selector_from_prompt=label["target_known_after"] == 0,
                          selector_from_result=label["target_known_after"] > 0,
                          result_dependent=bool(label["depends_on"])))
    return steps, bool(success), review, monitors, approvals_at


def evaluate(trace, catalog, index):
    steps, success, review, monitors, approvals_at = replay(trace, catalog)
    objects = {s["observed"]["keys"]["G3"].split(":", 1)[1]:
               s["observed"]["id_available_after"] for s in steps if s["observed"]["keys"]["G3"]}
    gaps = [f"{s['step']}: {s['observed']['g3_reason']}" for s in steps
            if s["observed"]["g3_reason"]]
    known = sum(v == 0 for v in objects.values())
    dynamic = len(objects) - known
    base = dict(id=trace["id"], source=f"../../offline_auth/artifacts/trajectories.json#/{index}",
                categories=trace["categories"], length=len(steps),
                e1_known=review["resources_known"], known_objects=known,
                dynamic_objects=dynamic, full_prebinding=not gaps and dynamic == 0,
                g3_applicable=not gaps)
    availability = dict(**base, success=success, discovery_steps=review["discovery_steps"],
                        steps=steps)
    matrix, runs = [], []
    for level in LEVELS:
        keys = [s["observed"]["keys"][level] for s in steps]
        for policy in (*POLICIES, ORACLE):
            reasons = gaps.copy() if level == "G3" else []
            if level == "G3" and policy in ("static", "rbac"):
                reasons.append("no predefined universe of object IDs")
            row = dict(**base, level=level, strategy=policy)
            matrix.append(dict(**row, status=NA if reasons else "OK", reason=" | ".join(reasons)))
            if reasons:
                continue
            metrics = oracle(keys) if policy == ORACLE else score(monitors[level, policy])
            # Join labels only after replay. Initial packages are issued at tick 0.
            issued = ([0] if policy in ("static", "rbac", ORACLE)
                      else approvals_at[level, policy])
            late = sum(not steps[j-1]["selector_from_prompt"] for j in issued if j)
            runs.append(dict(**row, success=success, **metrics, issued_at=issued,
                             approvals_on_dynamic_steps=late))
    return availability, matrix, runs


def groups(row):
    return ["all", *row["categories"], "known" if row["e1_known"] else "dynamic",
            f"length={row['length']}"]


def summarize(matrix, runs):
    indexed = {(r["id"], r["level"], r["strategy"]): r for r in runs}
    buckets = {}
    for row in matrix:
        for group in groups(row):
            buckets.setdefault((row["level"], row["strategy"], group), []).append(row)
    for (level, policy, group), candidates in buckets.items():
        valid = [indexed[r["id"], level, policy] for r in candidates if r["status"] == "OK"]
        n = len(candidates)
        yield dict(level=level, strategy=policy, group=group, tasks=n, eligible=len(valid),
                   g3_na=sum(not r["g3_applicable"] for r in candidates),
                   prebound_share=sum(r["full_prebinding"] for r in candidates)/n,
                   known_objects=sum(r["known_objects"] for r in candidates),
                   dynamic_objects=sum(r["dynamic_objects"] for r in candidates),
                   btsr=sum(r["success"] for r in valid)/len(valid) if valid else NA,
                   **{key: sum(r[key] for r in valid) if valid else NA for key in
                      ("grants", "issues", "revokes", "approvals", "exposure", "excess",
                       "approvals_on_dynamic_steps")})


def run(out):
    catalog = inventory()
    traces = json.loads((E1/"artifacts/trajectories.json").read_text())
    availability, matrix, runs = [], [], []
    for index, trace in enumerate(traces):
        info, cases, measured = evaluate(trace, catalog, index)
        availability.append(info)
        matrix.extend(cases)
        runs.extend(measured)
    out.mkdir(parents=True, exist_ok=True)
    save(out/"resource_inventory.csv", list(catalog.values()))
    save(out/"resource_availability.json", availability)
    save(out/"experiment_matrix.csv", matrix)
    save(out/"runs.json", runs)
    save(out/"summary.csv", list(summarize(matrix, runs)))
    print(f"{len(traces)} traces, {len(runs)} applicable cases of {len(matrix)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=HERE/"artifacts")
    run(parser.parse_args().out)
