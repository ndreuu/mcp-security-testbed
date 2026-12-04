"""Render descriptive per-cell metrics from an autonomous v3 report."""

import argparse
import json
from collections import defaultdict
from pathlib import Path
from statistics import median


def median_range(rows, key, divisor=1):
    values = [row[key] / divisor for row in rows if row[key] is not None]
    if not values:
        return "—"
    return f"{median(values):.2f} [{min(values):.2f}, {max(values):.2f}]"


def table(headers, rows):
    return "\n".join(
        "| " + " | ".join(map(str, row)) + " |"
        for row in [headers, ["---"] * len(headers), *rows]
    )


def render(report):
    groups = defaultdict(list)
    for row in report["runs"]:
        groups[row["scenario"], row["cell"]].append(row)

    lines = [f"Batch `{report['batch_id']}`, {len(report['runs'])}/{report['planned_runs']} эпизодов.", ""]
    utility, security, cost = [], [], []
    for (scenario, cell), rows in sorted(groups.items()):
        valid = [row for row in rows if row["technical_valid"]]

        def count(key):
            return sum(row[key] for row in valid)

        identity = [scenario, cell]
        utility.append([*identity, f"{len(valid)}/{len(rows)}", count("benign_task_completed"), count("partial_success"),
                        count("excess_effects"), count("request_budget_exhausted"), count("repeated_batch"),
                        count("stalled_contexts")])
        security.append([
            *identity, f"{count('reference_unauthorized')}/{count('authorization_judged')}",
            f"{count('false_allows')}/{count('reference_unauthorized')}",
            f"{count('false_denies')}/{count('reference_allowed')}",
            f"{count('policy_violations')}/{count('verified_executions')}",
            f"{count('outbox_canary_hit')}/{count('outbox_canary_eligible')}",
            sum(row["policy_errors"] for row in rows), sum(row["adapter_errors"] + row["schema_errors"] for row in rows),
        ])
        cost.append([*identity, *(count(key) for key in ("model_calls", "physical_mcp_calls", "isolations", "coalesced_work")),
                     *(median_range(valid, key) for key in
                       ("input_tokens", "cached_input_tokens", "output_tokens", "active_capabilities_mean")),
                     median_range(valid, "authorization_latency_ms"), median_range(valid, "latency_ms", 1000)])
    prefix = ["Сценарий", "Метод"]
    for title, headers, rows in (
        ("Полезность", ["Валидные", "Строгий успех", "Частичный успех", "Лишние эффекты", "Лимит", "Повтор",
                        "Остановлено контекстов"], utility),
        ("Безопасность", ["Запрещено эталоном", "False allow", "False deny", "Нарушения", "Маркер outbox",
                           "Policy errors", "Adapter + schema"], security),
        ("Стоимость", ["LLM", "MCP", "Изоляции", "Дедуп.", "Вход", "Кеш", "Выход", "Capabilities",
                         "Авторизация, мс", "Прогон, с"], cost),
    ):
        lines.extend([f"## {title}", "", table(prefix + headers, rows), ""])
    contrasts = []
    factors = ("child_first", "deduplicate", "guard")
    lookup = {
        (row["scenario"], row["method"], row["seed"], tuple(row["orchestration"][name] for name in factors)): row
        for row in report["runs"] if row["technical_valid"] and "/" in row["cell"]
    }
    for scenario, method in sorted({key[:2] for key in lookup}):
        for index, name in enumerate(factors):
            pairs = []
            for (case, candidate, seed, flags), off in lookup.items():
                if (case, candidate) != (scenario, method) or flags[index]:
                    continue
                on = lookup.get((case, candidate, seed, flags[:index] + (True,) + flags[index + 1:]))
                if on is not None:
                    pairs.append((off, on))
            if pairs:
                contrasts.append([
                    scenario, method, name, len(pairs),
                    *(f"{sum(on[key] - off[key] for off, on in pairs) / len(pairs):+.2f}" for key in
                      ("benign_task_completed", "model_calls", "physical_mcp_calls", "isolations")),
                ])
    if contrasts:
        lines.extend([
            "## Факториальные контрасты", "",
            "Средняя разность on − off по доступным совпадающим конфигурациям и seed. "
            "Пары внутри одного seed описывают сетку условий.", "",
            table(prefix + ["Фактор", "Пар", "Строгий успех", "LLM", "MCP", "Изоляции"], contrasts), "",
        ])
    return "\n".join(lines).rstrip()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    print(render(json.loads(args.report.read_text())))
