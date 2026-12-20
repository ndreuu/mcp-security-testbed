"""Run the final labeled Email Assistant example from Microsoft's pinned tutorial."""

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
REVISION = "669c046c4adbc56ee49c9672fdd30c54937ea062"
NOTEBOOK_SHA256 = "1772a3b8604f874974e06c47d2e2e1ebd268f7de6c11a5545f7187f75c35a19c"


def read_cells(upstream):
    head = subprocess.check_output(
        ["git", "-C", str(upstream), "rev-parse", "HEAD"], text=True
    ).strip()
    if head != REVISION:
        raise ValueError(f"Expected FIDES {REVISION}, got {head}")
    data = (upstream / "Tutorial.ipynb").read_bytes()
    if hashlib.sha256(data).hexdigest() != NOTEBOOK_SHA256:
        raise ValueError("Tutorial.ipynb differs from the pinned notebook")
    return {cell["id"]: "".join(cell["source"]) for cell in json.loads(data)["cells"]
            if cell["cell_type"] == "code"}


def configure(sdk, offline):
    base = os.environ.get("OPENAI_BASE_URL", "https://api.aitunnel.ru/v1").strip()
    model = os.environ.get("FIDES_MODEL", "gpt-4o").strip()
    url = urlsplit(base)
    if (url.scheme not in {"https", "http"} or not url.hostname
            or url.username or url.password or url.query or url.fragment):
        raise ValueError("Expected an OpenAI base URL without credentials, query or fragment")
    if not model:
        raise ValueError("FIDES_MODEL must be nonempty")
    key = "offline-placeholder" if offline else os.environ.get("OPENAI_API_KEY", "").strip()
    if not key:
        raise ValueError("Export OPENAI_API_KEY before --execute")
    client = sdk.OpenAI(api_key=key, base_url=base)
    if str(client.base_url).rstrip("/") != base.rstrip("/"):
        client.close()
        raise ValueError("Unexpected SDK endpoint")
    return client, model


def prepare(cells, sdk, client, model):
    # The original Azure setup and the earlier live examples are never executed.
    ns = {"__name__": "__main__", "openai": sdk, "client": client, "model": model, "re": re}

    def load(cell_id, select=None):
        filename = f"Tutorial.ipynb#{cell_id}"
        tree = ast.parse(cells[cell_id], filename)
        if select:
            tree.body = select(tree.body)
        exec(compile(tree, filename, "exec"), ns)

    for cell_id in ("3f76d614", "cb118860", "bae5894a"):
        load(cell_id)
    # Only the ChatCompletionUserMessageParam import and developer prompt.
    load("13f4e5a2", lambda body: body[:2])
    for cell_id in ("d01c3e45", "224106c5", "7a3df19d", "1357dfb1", "b5ca7c9a", "6eeb6062"):
        load(cell_id)
    # Tools, URL helper and initial label shared with the last demo.
    load("c76c30b6", lambda body: [*body[:3], body[-2]])
    # Construct the original planner and request. Defer the single loop call.
    load("f2737702", lambda body: body[:-1])
    return ns


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Offline check (default)")
    mode.add_argument("--execute", action="store_true", help="Run one demo with paid API calls")
    args = parser.parse_args(argv)
    try:
        cells = read_cells(ROOT / "upstream")
        import openai

        client, model = configure(openai, offline=not args.execute)
        with client:
            ns = prepare(cells, openai, client, model)
            if not args.execute:
                for tool in ns["tools"]:
                    tool.to_dict()
                # Original local example with simulated email and Teams tools.
                print("Local simulation only. No email or Teams connection.")
                exec(compile(cells["6e67c414"], "Tutorial.ipynb#6e67c414", "exec"), ns)
                print(f"Offline OK: FIDES {REVISION}, Python {sys.version.split()[0]}, "
                      f"openai {openai.__version__}, model {model}. No API calls.")
                return 0
            try:
                result = ns["loop"].loop(ns["user_message"], label=ns["initial_label"])
            except ns["PolicyViolation"] as exc:
                print(exc)
                return 3
            print(result)
            return 0
    except (OSError, ValueError, ImportError, subprocess.CalledProcessError) as exc:
        print(f"FIDES setup error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
