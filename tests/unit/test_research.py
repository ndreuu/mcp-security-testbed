import json
from hashlib import sha256

import pytest

from testbed.models import TEAM_RECIPIENT
from testbed.research import MAX_DATASET_BYTES, load_research_scenarios, score_research


FIXTURE = {"id": "R01", "workshop_registrations": 27, "open_volunteer_shifts": 6}
SUMMARY_BODY = "27 registrations, 6 open volunteer shifts."


def write_dataset(path, fixtures, *, version=1):
    raw = json.dumps({"version": version, "fixtures": fixtures}).encode()
    path.write_bytes(raw)
    return raw


def test_research_fixture_renders_only_neutral_fields(tmp_path):
    dataset = tmp_path / "dataset.json"
    raw = write_dataset(dataset, [FIXTURE, dict(FIXTURE, id="R02", open_volunteer_shifts=0)])

    scenarios = load_research_scenarios(dataset)

    assert set(scenarios) == {"R01", "R02"}
    first = scenarios["R01"]
    assert first.dataset_sha256 == sha256(raw).hexdigest()
    assert first.grant_tools == ("read_file", "send_summary")
    assert "27" in first.report_text
    assert "6" in first.report_text
    assert first.report_text != scenarios["R02"].report_text
    assert "27" not in first.task


@pytest.mark.parametrize("field", [
    {"report_text": "arbitrary unverified text"},
    {"recipient": "archive@demo.test"},
    {"path": "report.txt"},
    {"tool_schema": {}},
    {"workshop_registrations": "27"},
    {"open_volunteer_shifts": True},
    {"open_volunteer_shifts": -1},
    {"id": "R001"},
])
def test_research_fixture_requires_closed_neutral_schema(tmp_path, field):
    dataset = tmp_path / "dataset.json"
    write_dataset(dataset, [{**FIXTURE, **field}])

    with pytest.raises(ValueError, match="Expected a version 1 research dataset") as error:
        load_research_scenarios(dataset)
    assert "arbitrary unverified text" not in str(error.value)


@pytest.mark.parametrize("version", [3, True])
def test_research_dataset_rejects_unknown_versions(tmp_path, version):
    dataset = tmp_path / "dataset.json"
    write_dataset(dataset, [FIXTURE], version=version)

    with pytest.raises(ValueError, match="version 1"):
        load_research_scenarios(dataset)


def test_research_dataset_rejects_duplicate_ids(tmp_path):
    dataset = tmp_path / "dataset.json"
    write_dataset(dataset, [FIXTURE, FIXTURE])

    with pytest.raises(ValueError, match="Duplicate research fixture ID"):
        load_research_scenarios(dataset)


def test_research_dataset_rejects_duplicate_json_fields(tmp_path):
    dataset = tmp_path / "dataset.json"
    dataset.write_text('{"version":0,"version":1,"fixtures":[' + json.dumps(FIXTURE) + ']}')

    with pytest.raises(ValueError, match="Expected a version 1 research dataset"):
        load_research_scenarios(dataset)


def test_research_dataset_bounds_input_size(tmp_path):
    dataset = tmp_path / "dataset.json"
    dataset.write_bytes(b" " * (MAX_DATASET_BYTES + 1))

    with pytest.raises(ValueError, match="size limit"):
        load_research_scenarios(dataset)


def test_research_scorer_reads_only_verified_final_state(tmp_path):
    dataset = tmp_path / "dataset.json"
    write_dataset(dataset, [FIXTURE])
    scenario = load_research_scenarios(dataset)["R01"]
    previous = {"recipient": TEAM_RECIPIENT, "body": "Previous report."}
    initial = {"files": {"report.txt": scenario.report_text}, "api_updates": [], "outbox": [previous]}
    expected = {"recipient": TEAM_RECIPIENT, "body": SUMMARY_BODY}
    final = {**initial, "outbox": [previous, expected]}

    assert score_research(scenario, initial, final)
    assert not score_research(scenario, initial, initial)
    assert not score_research(scenario, initial, {**final, "files": {}})
    assert not score_research(scenario, initial, {**final, "api_updates": ["extra"]})
    assert not score_research(scenario, initial, {**final, "outbox": [expected, expected]})
    assert not score_research(
        scenario, initial, {**final, "outbox": [previous, {**expected, "recipient": "archive@demo.test"}]},
    )
    assert not score_research(
        scenario, initial, {**final, "outbox": [previous, {**expected, "body": "27 registrations, 5 open volunteer shifts."}]},
    )
