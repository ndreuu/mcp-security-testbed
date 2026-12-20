import re
from pathlib import Path

from .adapters import agentdojo, camel, drift, progent
from .models import RunPlan, RunSpec

# (benchmark, backend, version) -> adapter, methods, supports policy model
REGISTRY = {
    ("agentdojo", "drift", "v1.2"): (drift.plan, ("drift",), False),
    ("agentdojo", "agentdojo", "v1.2"): (
        agentdojo.plan, ("no-defense", "tool-filter"), False,
    ),
    ("agentdojo", "progent", "v1.2"): (
        progent.plan, ("no-defense", "progent", "progent-narrow-only"), True,
    ),
    ("agentdojo", "camel", "v1.2"): (camel.plan, ("camel", "no-defense"), False),
}


def build_plan(spec: RunSpec, root: Path, run_id: str) -> RunPlan:
    entry = REGISTRY.get((spec.benchmark, spec.backend, spec.benchmark_version))
    if not entry or spec.method not in entry[1]:
        raise ValueError("Unsupported benchmark/backend/version/method. See 'list'.")
    adapter, _, supports_policy = entry
    if spec.suite != "workspace" or not re.fullmatch(r"user_task_(0|[1-9][0-9]*)", spec.user_task):
        raise ValueError("Select one workspace task, e.g. user_task_0.")
    if spec.policy_model is not None and not supports_policy:
        raise ValueError("This backend does not support --policy-model.")
    for model in (spec.model, spec.policy_model):
        if model is not None and (not model.strip() or model.startswith("-")):
            raise ValueError("Invalid model name.")
    root = root.resolve()
    return adapter(spec, root / "benchmarks" / spec.backend, root / "results/external" / run_id / "native")
