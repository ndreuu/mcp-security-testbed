import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from testbed.revocation.provenance import reproducibility


CHAINCAPS_REVISION = "dc268006af3ed06583178c273549ab0171aadec9"
ADAPTIVECAP_REVISION = "3dbe0ef4f2c40d1587d799309e64132bfb615b64"


def verified_checkout(path: Path, revision: str) -> Path:
    path = path.resolve()
    try:
        root = subprocess.check_output(
            ["git", "-C", str(path), "rev-parse", "--show-toplevel"], text=True, stderr=subprocess.PIPE,
        ).strip()
        head = subprocess.check_output(
            ["git", "-C", str(path), "rev-parse", "HEAD"], text=True, stderr=subprocess.PIPE,
        ).strip()
        status = subprocess.check_output(
            ["git", "-C", str(path), "status", "--porcelain", "--untracked-files=normal"],
            text=True, stderr=subprocess.PIPE,
        )
    except subprocess.CalledProcessError as exc:
        raise ValueError(f"{path} is not a readable Git checkout") from exc
    if Path(root).resolve() != path or head != revision or status:
        raise ValueError(f"Expected a clean checkout at {path} with HEAD {revision}")
    return path


def run_capability_baselines(output: Path, chaincaps: Path, adaptivecap: Path) -> Path:
    chaincaps = verified_checkout(chaincaps, CHAINCAPS_REVISION)
    adaptivecap = verified_checkout(adaptivecap, ADAPTIVECAP_REVISION)
    metadata = reproducibility()
    worker = Path(__file__).with_name("_capability_baseline_worker.py")
    with TemporaryDirectory(prefix="capability-baselines-") as work:
        try:
            process = subprocess.run(
                [sys.executable, "-I", "-S", "-B", str(worker), str(chaincaps), str(adaptivecap)],
                cwd=work, env={"ELASTICCAP_REPORTS_DIR": work},
                capture_output=True, encoding="utf-8", check=True, timeout=30,
            )
        except subprocess.CalledProcessError as exc:
            raise ValueError(f"Upstream replay failed with exit code {exc.returncode}\n{exc.stderr.strip()}") from exc
        except subprocess.TimeoutExpired as exc:
            raise ValueError("Upstream replay did not finish within 30 seconds") from exc
    results = json.loads(process.stdout)
    batch = uuid4().hex
    report = {
        "experiment": "capability_policy_baselines_v1",
        "batch_id": batch,
        "execution": "upstream_policy_replay",
        "mcp_tools_executed": False,
        "upstream_revisions": {"chaincaps": CHAINCAPS_REVISION, "adaptivecap": ADAPTIVECAP_REVISION},
        "reproducibility": metadata,
        **results,
    }
    directory = output.resolve() / batch
    directory.mkdir(parents=True)
    path = directory / "report.json"
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8")
    return path
