import pandas as pd
from sqlalchemy import create_engine
from src.incident_store import initialize_database, create_incidents, list_incidents, list_incident_events, update_incident, store_telemetry_event, telemetry_event_count


def test_incident_register_create_list_and_update(tmp_path):
    db = tmp_path / "incidents.db"
    engine = create_engine(f"sqlite:///{db}", future=True)
    initialize_database(engine)
    count = create_incidents(engine, [{
        "ml_risk_score": 0.91,
        "triage_verdict": "SUSPICIOUS",
        "protocol": "tcp",
        "service": "https",
        "requests_per_min": 450,
        "error_rate": 0.7,
    }], "test.csv", actor="analyst1")
    assert count == 1
    records = list_incidents(engine)
    assert len(records) == 1
    assert records[0]["status"] == "Open"
    assert records[0]["source"] == "test.csv"
    events = list_incident_events(engine, records[0]["id"])
    assert len(events) == 1
    assert events[0]["action"] == "CREATED"
    assert events[0]["actor"] == "analyst1"
    assert update_incident(engine, records[0]["id"], "Investigating", "Reviewing evidence", actor="analyst1")
    updated = list_incidents(engine)[0]
    assert updated["status"] == "Investigating"
    assert updated["analyst_notes"] == "Reviewing evidence"
    events = list_incident_events(engine, records[0]["id"])
    assert len(events) == 2
    assert events[0]["action"] == "UPDATED"
    assert "Investigating" in events[0]["details"]


def test_incident_register_rejects_invalid_status(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'incidents.db'}", future=True)
    initialize_database(engine)
    create_incidents(engine, [{"ml_risk_score": 0.8}], "unit-test")
    incident_id = list_incidents(engine)[0]["id"]
    try:
        update_incident(engine, incident_id, "Delete everything", "invalid")
        assert False, "Expected invalid status to be rejected"
    except ValueError:
        pass



def test_telemetry_event_storage_and_duplicate_protection(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'telemetry.db'}", future=True)
    initialize_database(engine)
    event = {
        "event_id": "sensor-a-0001",
        "timestamp": "2026-12-22T12:00:00Z",
        "protocol": "tcp",
        "service": "https",
        "duration_sec": 1.5,
        "src_bytes": 100,
        "dst_bytes": 200,
        "requests_per_min": 350,
        "error_rate": 0.7,
    }
    assert store_telemetry_event(engine, event, "sensor-a", 1.0, "SUSPICIOUS",
                                 ["request_rate_threshold", "error_rate_threshold"])
    assert not store_telemetry_event(engine, event, "sensor-a", 1.0, "SUSPICIOUS", [])
    assert telemetry_event_count(engine) == 1
