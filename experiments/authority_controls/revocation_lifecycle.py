"""Small paired control of trusted obligations across isolation and upstream strategies."""

import argparse
import asyncio
import csv
import json
from itertools import product
from pathlib import Path

from experiments.authority_controls.public_work_matrix import run_control
from testbed.autonomous.lifecycle import Obligation
from testbed.capability_baselines import ADAPTIVECAP_REVISION, CHAINCAPS_REVISION, verified_checkout

METHODS = ("adaptive_context_isolation", "always_isolation", "chaincaps_session_reset", "adaptivecap")
# A trusted task contract: the review has no required external effect.
# This references a permission, not an expected message body or final state.
PLAN = (Obligation("publish"),)
CASES = ((1, "full", True), (4, "mixed_4", True), (1, "full", False))


async def run(output, checkouts):
    output.mkdir(parents=True, exist_ok=False)
    rows = []
    with (output / "episodes.jsonl").open("w", encoding="utf-8") as stream:
        for (size, scope, revoke), method, enabled in product(CASES, METHODS, (False, True)):
            row = await run_control(
                output / "traces", size, scope, "public_first", revoke, method, checkouts=checkouts,
                continue_after_review=True, obligations=PLAN if enabled else None,
            )
            rows.append(row)
            stream.write(json.dumps(row, sort_keys=True) + "\n")
            stream.flush()
    with (output / "episodes.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--chaincaps", type=Path, required=True)
    parser.add_argument("--adaptivecap", type=Path, required=True)
    args = parser.parse_args()
    checkouts = (verified_checkout(args.chaincaps, CHAINCAPS_REVISION),
                 verified_checkout(args.adaptivecap, ADAPTIVECAP_REVISION))
    asyncio.run(run(args.output, checkouts))
