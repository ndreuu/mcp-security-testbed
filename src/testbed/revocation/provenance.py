import subprocess
from hashlib import sha256
from pathlib import Path
from platform import python_version
from random import Random

from testbed.revocation.design import STRATEGIES
from testbed.storage import encode


def reproducibility() -> dict:
    root = Path(__file__).resolve().parents[3]
    lockfile = root / "uv.lock"
    git_sha = dirty = None
    if lockfile.is_file():
        try:
            git_sha = subprocess.check_output(
                ["git", "-C", str(root), "rev-parse", "--verify", "HEAD"],
                stderr=subprocess.DEVNULL, text=True,
            ).strip()
            status = subprocess.check_output(
                ["git", "-C", str(root), "status", "--porcelain", "--untracked-files=normal"],
                stderr=subprocess.DEVNULL, text=True,
            )
            dirty = bool(status)
        except (OSError, subprocess.CalledProcessError):
            pass
    return {
        "git_sha": git_sha, "git_worktree_dirty": dirty,
        "lockfile_sha256": sha256(lockfile.read_bytes()).hexdigest() if lockfile.is_file() else None,
        "python_version": python_version(),
    }


def shuffled_strategies(
    scenario: str, seed: int, attempt: int, strategies: tuple[str, ...] = STRATEGIES,
) -> tuple[str, ...]:
    order = list(strategies)
    Random(encode({"scenario": scenario, "seed": seed, "attempt": attempt})).shuffle(order)
    return tuple(order)


def prefix_sha256(events: list[dict], fork: dict) -> str:
    # Persisted prefix rows also carry the continuation's run metadata.
    excluded = {*fork["run_metadata_fields"], "sequence"}
    prefix = [
        {key: value for key, value in event.items() if key not in excluded}
        for event in events[:fork["prefix_event_count"]]
    ]
    return sha256(encode({
        "events": prefix, "resources": fork["fork_state"],
        "history": fork["model_history"],
        "remaining_grant_ttl_ns": fork["remaining_grant_ttl_ns"],
    }).encode("utf-8")).hexdigest()
