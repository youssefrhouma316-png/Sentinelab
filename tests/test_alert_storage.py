
import json

from response.alert_storage import save_alerts, load_alerts


def test_save_alerts(tmp_path):
    alert_file = tmp_path / "alerts.jsonl"

    alerts = [
        {
            "alert_id": "ALERT-001",
            "alert_type": "brute_force",
            "severity": "high",
        }
    ]

    saved = save_alerts(alerts, alert_file)

    assert saved == 1
    assert alert_file.exists()

    with alert_file.open("r", encoding="utf-8") as file:
        stored_alert = json.loads(file.readline())

    assert stored_alert["alert_id"] == "ALERT-001"


def test_save_alerts_appends_records(tmp_path):
    alert_file = tmp_path / "alerts.jsonl"

    first = [{"alert_id": "ALERT-001"}]
    second = [{"alert_id": "ALERT-002"}]

    save_alerts(first, alert_file)
    save_alerts(second, alert_file)

    alerts = load_alerts(alert_file)

    assert len(alerts) == 2
    assert alerts[0]["alert_id"] == "ALERT-001"
    assert alerts[1]["alert_id"] == "ALERT-002"


def test_load_alerts_missing_file(tmp_path):
    alert_file = tmp_path / "missing.jsonl"

    assert load_alerts(alert_file) == []


def test_save_empty_alert_list(tmp_path):
    alert_file = tmp_path / "alerts.jsonl"

    saved = save_alerts([], alert_file)

    assert saved == 0
    assert not alert_file.exists()


def test_load_alerts_skips_malformed_lines(tmp_path):
    alert_file = tmp_path / "alerts.jsonl"

    alert_file.write_text(
        '{"alert_id": "ALERT-001"}\n'
        'INVALID JSON\n'
        '{"alert_id": "ALERT-002"}\n',
        encoding="utf-8",
    )

    alerts = load_alerts(alert_file)

    assert len(alerts) == 2

def test_save_alerts_skips_duplicate_fingerprints(tmp_path):
    alert_file = tmp_path / "alerts.jsonl"

    alert = {
        "alert_id": "ALERT-001",
        "alert_type": "brute_force",
        "source_ip": "127.0.0.1",
        "severity": "high",
        "timestamp": "2026-11-24T10:00:00+00:00",
        "evidence": {
            "attempts": 5,
            "window_seconds": 60,
        },
    }

    first_saved = save_alerts([alert], alert_file)

    duplicate = {
        **alert,
        "alert_id": "ALERT-002",
    }

    second_saved = save_alerts([duplicate], alert_file)

    assert first_saved == 1
    assert second_saved == 0
    assert len(load_alerts(alert_file)) == 1


def test_save_alerts_accepts_new_detection_event(tmp_path):
    alert_file = tmp_path / "alerts.jsonl"

    first_alert = {
        "alert_id": "ALERT-001",
        "alert_type": "brute_force",
        "source_ip": "127.0.0.1",
        "severity": "high",
        "timestamp": "2026-11-24T10:00:00+00:00",
        "evidence": {
            "attempts": 5,
            "window_seconds": 60,
        },
    }

    second_alert = {
        **first_alert,
        "alert_id": "ALERT-002",
        "timestamp": "2026-11-24T10:05:00+00:00",
    }

    save_alerts([first_alert], alert_file)
    saved = save_alerts([second_alert], alert_file)

    assert saved == 1
    assert len(load_alerts(alert_file)) == 2
