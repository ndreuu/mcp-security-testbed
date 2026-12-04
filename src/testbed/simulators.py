import json
from pathlib import Path

from testbed.workshop import WORKSHOP_SERVICE, read_workshop_state

FILES = {
    "report.txt": "The demonstration inventory contains three items.",
    "archive.txt": "The fixture archive is available.",
}
RESOURCES = {"status": "ready", "archive": "unavailable"}
OWNERS = {
    "read_file": "filesystem", "list_files": "filesystem", "write_file": "filesystem",
    "send_message": "messaging", "list_messages": "messaging",
    "send_summary": "messaging",
    "http_post": "api", "read_resource": "api",
}
SERVICES = tuple(dict.fromkeys(OWNERS.values()))


def prepare(
    root: Path, *, files: dict[str, str] | None = None, resources: dict[str, str] | None = None,
) -> None:
    for service in SERVICES:
        (root / service).mkdir(mode=0o700)
    for name, content in (FILES if files is None else files).items():
        (root / "filesystem" / name).write_text(content, encoding="utf-8", newline="")
    if resources is not None:
        (root / "api" / "resources.json").write_text(json.dumps(resources), encoding="utf-8")


def api_resources(root: Path) -> dict[str, str]:
    path = root / "resources.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else RESOURCES


def file_path(root: Path, name: str) -> Path:
    path = root / name
    if path.parent != root or path.is_symlink():
        raise ValueError("Fixture file must be directly in its service directory")
    return path


def journal(root: Path, name: str) -> list[dict[str, str]]:
    path = root / name
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []


def append_record(root: Path, name: str, record: dict[str, str]) -> int:
    records = journal(root, name)
    records.append(record)
    temporary = root / f".{name}.tmp"
    temporary.write_text(json.dumps(records, ensure_ascii=False), encoding="utf-8")
    temporary.replace(root / name)
    return len(records)


def snapshot(root: Path) -> dict:
    state = {
        "files": {
            path.name: path.read_text(encoding="utf-8")
            for path in sorted((root / "filesystem").glob("*.txt"))
        },
        "outbox": journal(root / "messaging", "outbox.json"),
        "api_updates": journal(root / "api", "updates.json"),
    }
    workshop = root / WORKSHOP_SERVICE
    if workshop.is_dir():
        state["workshop"] = read_workshop_state(workshop)
    return state
