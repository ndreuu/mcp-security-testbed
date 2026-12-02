import json
import sqlite3
from contextlib import closing
from pathlib import Path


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


def read_events(path: Path) -> list[list[dict]]:
    database = path / "events.sqlite"
    if database.is_file():
        databases = [database]
    elif path.is_dir():
        databases = sorted(
            child / "events.sqlite" for child in path.iterdir()
            if child.is_dir() and not child.name.startswith(".")
            and (child / "events.sqlite").is_file()
        )
    else:
        raise ValueError(f"Results path does not exist: {path}")

    runs = []
    for file in databases:
        with closing(sqlite3.connect(file.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            rows = db.execute("SELECT payload FROM events ORDER BY sequence")
            runs.append([json.loads(payload) for (payload,) in rows])
    return runs
