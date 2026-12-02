
from detection import engine


def test_engine_combines_alerts(monkeypatch, tmp_path):
    log_file = tmp_path / "security_events.jsonl"

    brute_force_alert = {
        "alert_type": "brute_force",
        "source_ip": "192.168.1.10",
        "severity": "high",
        "attempts": 5,
    }

    request_burst_alert = {
        "alert_type": "request_burst",
        "source_ip": "192.168.1.20",
        "severity": "medium",
        "requests": 30,
    }

    reconnaissance_alert = {
        "alert_type": "reconnaissance",
        "source_ip": "192.168.1.30",
        "severity": "medium",
        "unique_paths": 10,
    }

    monkeypatch.setattr(
        engine,
        "detect_brute_force",
        lambda log_file: [brute_force_alert],
    )

    monkeypatch.setattr(
        engine,
        "detect_request_burst",
        lambda log_file: [request_burst_alert],
    )

    monkeypatch.setattr(
        engine,
        "detect_reconnaissance",
        lambda log_file: [reconnaissance_alert],
    )

    alerts = engine.run_detection(log_file)

    assert len(alerts) == 3

    assert alerts[0]["alert_type"] == "brute_force"
    assert alerts[1]["alert_type"] == "request_burst"
    assert alerts[2]["alert_type"] == "reconnaissance"

    # Verify standardized alert structure
    for alert in alerts:
        assert "alert_id" in alert
        assert "description" in alert
        assert "evidence" in alert
        assert "timestamp" in alert


def test_engine_returns_empty_list(monkeypatch, tmp_path):
    log_file = tmp_path / "security_events.jsonl"

    monkeypatch.setattr(
        engine,
        "detect_brute_force",
        lambda log_file: [],
    )

    monkeypatch.setattr(
        engine,
        "detect_request_burst",
        lambda log_file: [],
    )

    monkeypatch.setattr(
        engine,
        "detect_reconnaissance",
        lambda log_file: [],
    )

    alerts = engine.run_detection(log_file)

    assert alerts == []


def test_engine_handles_missing_log_file(tmp_path):
    log_file = tmp_path / "missing.jsonl"

    alerts = engine.run_detection(log_file)

    assert alerts == []


def test_engine_includes_reconnaissance_alert(monkeypatch, tmp_path):
    log_file = tmp_path / "security_events.jsonl"

    reconnaissance_alert = {
        "alert_type": "reconnaissance",
        "source_ip": "192.168.1.30",
        "severity": "medium",
        "unique_paths": 10,
    }

    monkeypatch.setattr(
        engine,
        "detect_brute_force",
        lambda log_file: [],
    )

    monkeypatch.setattr(
        engine,
        "detect_request_burst",
        lambda log_file: [],
    )

    monkeypatch.setattr(
        engine,
        "detect_reconnaissance",
        lambda log_file: [reconnaissance_alert],
    )

    alerts = engine.run_detection(log_file)

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "reconnaissance"
    assert alerts[0]["source_ip"] == "192.168.1.30"
    assert "alert_id" in alerts[0]
    assert alerts[0]["evidence"]["unique_paths"] == 10

def test_engine_includes_suricata_alert(monkeypatch, tmp_path):
    log_file = tmp_path / "security_events.jsonl"

    suricata_alert = {
        "alert_type": "suricata_alert",
        "source_ip": "192.168.1.50",
        "severity": "high",
        "timestamp": "2026-11-25T10:00:00+0100",
        "signature": "ET SCAN Possible Nmap Scan",
        "signature_id": 2009358,
    }

    class FakeReader:
        def read_new_events(self):
            return [{
                "event_type": "suricata_alert",
                "timestamp": "2026-11-25T10:00:00+0100",
                "source_ip": "192.168.1.50",
                "alert": {
                    "signature": "ET SCAN Possible Nmap Scan",
                    "signature_id": 2009358,
                    "severity": 1,
                },
            }]

    monkeypatch.setattr(engine, "detect_brute_force", lambda log_file: [])
    monkeypatch.setattr(engine, "detect_request_burst", lambda log_file: [])
    monkeypatch.setattr(engine, "detect_reconnaissance", lambda log_file: [])

    alerts = engine.run_detection(
        log_file,
        suricata_reader=FakeReader(),
    )

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "suricata_alert"
    assert alerts[0]["source_ip"] == "192.168.1.50"
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["evidence"]["signature_id"] == 2009358


def test_engine_works_without_suricata_reader(monkeypatch, tmp_path):
    log_file = tmp_path / "security_events.jsonl"

    monkeypatch.setattr(engine, "detect_brute_force", lambda log_file: [])
    monkeypatch.setattr(engine, "detect_request_burst", lambda log_file: [])
    monkeypatch.setattr(engine, "detect_reconnaissance", lambda log_file: [])

    alerts = engine.run_detection(log_file)

    assert alerts == []