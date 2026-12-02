import json

from collectors.suricata_collector import (
    normalize_suricata_event,
    read_suricata_events,
)


def test_normalize_suricata_alert():
    event = {
        "timestamp": "2026-11-25T10:00:00.000000+0100",
        "event_type": "alert",
        "src_ip": "192.168.1.10",
        "src_port": 45678,
        "dest_ip": "192.168.1.20",
        "dest_port": 80,
        "proto": "TCP",
        "flow_id": 12345,
        "alert": {
            "signature": "Test IDS alert",
            "signature_id": 100001,
            "category": "Attempted Information Leak",
            "severity": 2,
            "action": "allowed",
        },
    }

    result = normalize_suricata_event(event)

    assert result["event_type"] == "suricata_alert"
    assert result["source_ip"] == "192.168.1.10"
    assert result["destination_ip"] == "192.168.1.20"
    assert result["protocol"] == "TCP"
    assert result["alert"]["signature"] == "Test IDS alert"
    assert result["alert"]["severity"] == 2


def test_normalize_suricata_dns():
    event = {
        "timestamp": "2026-11-25T10:00:00+0100",
        "event_type": "dns",
        "src_ip": "192.168.1.10",
        "dest_ip": "8.8.8.8",
        "proto": "UDP",
        "dns": {
            "type": "request",
            "queries": [
                {"rrname": "example.com", "rrtype": "A"}
            ],
        },
    }

    result = normalize_suricata_event(event)

    assert result["event_type"] == "suricata_dns"
    assert result["dns"]["type"] == "request"
    assert result["dns"]["queries"][0]["rrname"] == "example.com"


def test_normalize_suricata_http():
    event = {
        "timestamp": "2026-11-25T10:00:00+0100",
        "event_type": "http",
        "src_ip": "192.168.1.10",
        "dest_ip": "192.168.1.20",
        "proto": "TCP",
        "http": {
            "hostname": "example.com",
            "url": "/login",
            "http_method": "POST",
            "status": 200,
        },
    }

    result = normalize_suricata_event(event)

    assert result["event_type"] == "suricata_http"
    assert result["http"]["hostname"] == "example.com"
    assert result["http"]["method"] == "POST"
    assert result["http"]["status"] == 200


def test_unsupported_event_returns_none():
    event = {
        "timestamp": "2026-11-25T10:00:00+0100",
        "event_type": "stats",
    }

    assert normalize_suricata_event(event) is None


def test_invalid_event_returns_none():
    assert normalize_suricata_event(None) is None
    assert normalize_suricata_event({}) is None


def test_read_suricata_events(tmp_path):
    eve_file = tmp_path / "eve.json"

    events = [
        {
            "timestamp": "2026-11-25T10:00:00+0100",
            "event_type": "dns",
            "src_ip": "192.168.1.10",
            "dns": {"type": "request"},
        },
        {
            "timestamp": "2026-11-25T10:00:01+0100",
            "event_type": "stats",
        },
    ]

    with eve_file.open("w", encoding="utf-8") as file:
        for event in events:
            file.write(json.dumps(event) + "\n")

        file.write("invalid json\n")

    result = read_suricata_events(eve_file)

    assert len(result) == 1
    assert result[0]["event_type"] == "suricata_dns"


def test_missing_eve_file_returns_empty_list(tmp_path):
    eve_file = tmp_path / "missing.json"

    assert read_suricata_events(eve_file) == []


def test_event_without_timestamp_is_ignored():
    event = {
        "event_type": "dns",
        "src_ip": "192.168.1.10",
    }

    assert normalize_suricata_event(event) is None


def test_incremental_reader_reads_only_new_events(tmp_path):
    from collectors.suricata_collector import SuricataEVEReader

    eve_file = tmp_path / "eve.json"

    first_event = {
        "timestamp": "2026-11-25T10:00:00+0100",
        "event_type": "dns",
        "dns": {"type": "request"},
    }

    second_event = {
        "timestamp": "2026-11-25T10:00:01+0100",
        "event_type": "http",
        "http": {"url": "/login"},
    }

    eve_file.write_text(json.dumps(first_event) + "\n")

    reader = SuricataEVEReader(eve_file)

    first_result = reader.read_new_events()

    assert len(first_result) == 1
    assert first_result[0]["event_type"] == "suricata_dns"

    with eve_file.open("a", encoding="utf-8") as file:
        file.write(json.dumps(second_event) + "\n")

    second_result = reader.read_new_events()

    assert len(second_result) == 1
    assert second_result[0]["event_type"] == "suricata_http"

    assert reader.read_new_events() == []


def test_incremental_reader_handles_incomplete_line(tmp_path):
    from collectors.suricata_collector import SuricataEVEReader

    eve_file = tmp_path / "eve.json"

    event = {
        "timestamp": "2026-11-25T10:00:00+0100",
        "event_type": "dns",
        "dns": {"type": "request"},
    }

    serialized = json.dumps(event)

    eve_file.write_text(serialized[:20])

    reader = SuricataEVEReader(eve_file)

    assert reader.read_new_events() == []

    with eve_file.open("a", encoding="utf-8") as file:
        file.write(serialized[20:] + "\n")

    result = reader.read_new_events()

    assert len(result) == 1
    assert result[0]["event_type"] == "suricata_dns"


def test_incremental_reader_handles_log_rotation(tmp_path):
    from collectors.suricata_collector import SuricataEVEReader

    eve_file = tmp_path / "eve.json"
    rotated_file = tmp_path / "eve.json.old"

    first_event = {
        "timestamp": "2026-11-25T10:00:00+0100",
        "event_type": "dns",
        "dns": {"type": "request"},
    }

    second_event = {
        "timestamp": "2026-11-25T10:00:01+0100",
        "event_type": "http",
        "http": {"url": "/"},
    }

    eve_file.write_text(json.dumps(first_event) + "\n")

    reader = SuricataEVEReader(eve_file)

    assert len(reader.read_new_events()) == 1

    eve_file.rename(rotated_file)
    eve_file.write_text(json.dumps(second_event) + "\n")

    result = reader.read_new_events()

    assert len(result) == 1
    assert result[0]["event_type"] == "suricata_http"


def test_incremental_reader_handles_truncation(tmp_path):
    from collectors.suricata_collector import SuricataEVEReader

    eve_file = tmp_path / "eve.json"

    first_event = {
        "timestamp": "2026-11-25T10:00:00+0100",
        "event_type": "dns",
        "padding": "x" * 300,
        "dns": {"type": "request"},
    }

    second_event = {
        "timestamp": "2026-11-25T10:00:01+0100",
        "event_type": "http",
        "http": {"url": "/"},
    }

    eve_file.write_text(json.dumps(first_event) + "\n")

    reader = SuricataEVEReader(eve_file)

    assert len(reader.read_new_events()) == 1

    eve_file.write_text(json.dumps(second_event) + "\n")

    result = reader.read_new_events()

    assert len(result) == 1
    assert result[0]["event_type"] == "suricata_http"


def test_incremental_reader_can_start_at_end(tmp_path):
    from collectors.suricata_collector import SuricataEVEReader

    eve_file = tmp_path / "eve.json"

    existing_event = {
        "timestamp": "2026-11-25T10:00:00+0100",
        "event_type": "dns",
        "dns": {"type": "request"},
    }

    new_event = {
        "timestamp": "2026-11-25T10:00:01+0100",
        "event_type": "http",
        "http": {"url": "/"},
    }

    eve_file.write_text(json.dumps(existing_event) + "\n")

    reader = SuricataEVEReader(eve_file, start_at_end=True)

    assert reader.read_new_events() == []

    with eve_file.open("a", encoding="utf-8") as file:
        file.write(json.dumps(new_event) + "\n")

    result = reader.read_new_events()

    assert len(result) == 1
    assert result[0]["event_type"] == "suricata_http"
