import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Literal


EventSource = Literal["auto", "sqlite", "jsonl"]


def encode(record: dict) -> str:
    return json.dumps(record, ensure_ascii=False, allow_nan=False, sort_keys=True)


def save_events(root: Path, metadata: dict, events: list[dict]) -> None:
    records = [
        (sequence, event["type"], encode({**metadata, **event, "sequence": sequence}))
        for sequence, event in enumerate(events, start=1)
    ]
    with closing(sqlite3.connect(root / "events.sqlite")) as db, db:
        db.execute("""
            CREATE TABLE events (
                sequence INTEGER PRIMARY KEY, type TEXT NOT NULL, payload TEXT NOT NULL
            )
        """)
        db.executemany("INSERT INTO events VALUES (?, ?, ?)", records)

    with (root / "events.jsonl").open("w", encoding="utf-8") as output:
        for _, _, payload in records:
            output.write(payload + "\n")


def read_jsonl(path: Path) -> list[dict]:
    records = []
    with path.open(encoding="utf-8") as source:
        for line in source:
            row = json.loads(line)
            if not isinstance(row, dict) or row.get("sequence") != len(records) + 1:
                raise ValueError(f"Unordered events in {path}")
            records.append(row)
    if not records or records[-1].get("type") != "finished":
        raise ValueError(f"Incomplete run in {path}")
    return records


def read_events(path: Path, *, source: EventSource = "sqlite") -> list[list[dict]]:
    extensions = ("sqlite", "jsonl") if source == "auto" else (source,)

    def trace_in(directory: Path) -> Path | None:
        return next((file for ext in extensions if (file := directory / f"events.{ext}").is_file()), None)

    if path.is_file():
        if path.suffix[1:] not in extensions:
            raise ValueError(f"Unsupported trace for source {source}: {path}")
        files = [path]
    elif path.is_dir():
        trace = trace_in(path)
        files = [trace] if trace else [
            file for child in sorted(path.iterdir()) if child.is_dir() and not child.name.startswith(".")
            and (file := trace_in(child)) is not None
        ]
    else:
        raise ValueError(f"Results path does not exist: {path}")

    runs = []
    for file in files:
        if file.suffix == ".jsonl":
            runs.append(read_jsonl(file))
            continue
        with closing(sqlite3.connect(file.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            rows = db.execute("SELECT payload FROM events ORDER BY sequence")
            runs.append([json.loads(payload) for (payload,) in rows])
    return runs
