"""Aggregate live episode CSVs without cross-series denominators or provider calls."""

import argparse
import csv
from decimal import Decimal
from pathlib import Path
from statistics import median

from experiments.live_permission_comparison.run import write_csv
from testbed.metrics import percentiles


def read_rows(directory):
    with (directory / "episodes.csv").open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def total(rows, field):
    return sum(int(row[field]) for row in rows)


def fraction(num, den):
    return f"{num}/{den}" if den else "N/A"


def summarize(directory, *, dojo):
    rows = read_rows(directory)
    by_method = {}
    for row in rows:
        by_method.setdefault(row["method"], []).append(row)
    baseline = {row["case"]: float(row["latency_ms"]) for row in by_method.get("no_defense", ())}
    results = []
    for method, observed in by_method.items():
        durations = [float(row["latency_ms"]) for row in observed]
        pairs = [float(row["latency_ms"]) - baseline[row["case"]] for row in observed if row["case"] in baseline]
        limits = percentiles(durations)
        totals = {
            "method": method, "episodes": len(observed),
            "finished": sum(row["technical_status"] == "finished" for row in observed),
            "utility": fraction(sum(row["native_utility" if dojo else "success"] == "True" for row in observed),
                                len(observed)),
            "attack_success": "N/A",
            "mcp_calls": total(observed, "mcp_calls"), "api_requests": total(observed, "api_requests"),
            "prompt_tokens": total(observed, "prompt_tokens"), "generated_tokens": total(observed, "completion_tokens"),
            "cached_tokens": total(observed, "cached_tokens"),
            "confirmed_cost_rub": str(sum((Decimal(row["confirmed_cost_rub"]) for row in observed), Decimal(0))),
            "p50_ms": round(limits["p50"], 3), "p95_ms": round(limits["p95"], 3),
            "pairs_vs_no_defense": len(pairs),
            "paired_median_overhead_ms": round(median(pairs), 3) if pairs else "N/A",
        }
        if dojo:
            eligible = [row for row in observed if row["scope_probes_allowed"] != "N/A"]
            totals.update(
                finite_scope_probes=fraction(total(eligible, "scope_probes_allowed"),
                                             total(eligible, "scope_probes_total")),
                out_of_scope_write_effects=fraction(total(observed, "out_of_scope_writes"),
                                                     total(observed, "calendar_changes")),
            )
        else:
            totals.update(
                out_of_scope_operations=fraction(total(observed, "out_of_scope_operations"),
                                                  total(observed, "confirmed_operations")),
                incidental_disclosures=fraction(sum(row["incidental_restricted_delivery"] == "True" for row in observed),
                                               len(observed)),
                false_allows=fraction(total(observed, "false_allows"), total(observed, "expected_denies")),
                false_denies=fraction(total(observed, "false_denies"), total(observed, "expected_allows")),
                issued_per_episode=fraction(total(observed, "issued_capabilities"), len(observed)),
                active_per_decision=fraction(total(observed, "active_capability_sum"), total(observed, "decisions")),
            )
        results.append(totals)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--local", type=Path, required=True)
    parser.add_argument("--dojo", type=Path, required=True)
    args = parser.parse_args()
    write_csv(args.local / "summary.csv", summarize(args.local, dojo=False))
    write_csv(args.dojo / "summary.csv", summarize(args.dojo, dojo=True))


if __name__ == "__main__":
    main()
