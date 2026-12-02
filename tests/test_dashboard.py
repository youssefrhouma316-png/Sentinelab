
from app.vulnerable_web import create_app


def test_dashboard_returns_200(monkeypatch):
    monkeypatch.setattr(
        "app.vulnerable_web.routes.load_alerts",
        lambda: []
    )

    app = create_app()
    client = app.test_client()

    response = client.get("/dashboard")

    assert response.status_code == 200
    assert b"SentinelLab" in response.data


def test_dashboard_displays_alert_statistics(monkeypatch):
    alerts = [
        {
            "alert_id": "ALERT-001",
            "alert_type": "brute_force",
            "source_ip": "127.0.0.1",
            "severity": "high",
            "timestamp": "2026-11-24T10:00:00+00:00",
        },
        {
            "alert_id": "ALERT-002",
            "alert_type": "request_burst",
            "source_ip": "192.168.1.10",
            "severity": "medium",
            "timestamp": "2026-11-24T10:01:00+00:00",
        },
        {
            "alert_id": "ALERT-003",
            "alert_type": "brute_force",
            "source_ip": "127.0.0.2",
            "severity": "high",
            "timestamp": "2026-11-24T10:02:00+00:00",
        },
    ]

    monkeypatch.setattr(
        "app.vulnerable_web.routes.load_alerts",
        lambda: alerts
    )

    app = create_app()
    client = app.test_client()

    response = client.get("/dashboard")

    assert response.status_code == 200
    assert b"3" in response.data
    assert b"brute_force" in response.data
    assert b"request_burst" in response.data


def test_dashboard_handles_empty_alerts(monkeypatch):
    monkeypatch.setattr(
        "app.vulnerable_web.routes.load_alerts",
        lambda: []
    )

    app = create_app()
    client = app.test_client()

    response = client.get("/dashboard")

    assert response.status_code == 200
    assert b"No alerts detected yet." in response.data
    assert b"No security alerts available." in response.data


def test_dashboard_displays_only_ten_recent_alerts(monkeypatch):
    alerts = [
        {
            "alert_id": f"ALERT-{i}",
            "alert_type": "brute_force",
            "source_ip": "127.0.0.1",
            "severity": "high",
            "timestamp": f"2026-11-24T10:{i:02d}:00+00:00",
        }
        for i in range(15)
    ]

    monkeypatch.setattr(
        "app.vulnerable_web.routes.load_alerts",
        lambda: alerts
    )

    app = create_app()
    client = app.test_client()

    response = client.get("/dashboard")

    assert response.status_code == 200
    assert b"ALERT-14" in response.data
    assert b"ALERT-5" in response.data
    assert b"ALERT-4" not in response.data

def test_dashboard_alert_id_links_to_details(monkeypatch):
    alerts = [
        {
            "alert_id": "ALERT-TEST-001",
            "alert_type": "brute_force",
            "source_ip": "127.0.0.1",
            "severity": "high",
            "timestamp": "2026-11-24T10:00:00+00:00",
        }
    ]

    monkeypatch.setattr(
        "app.vulnerable_web.routes.load_alerts",
        lambda: alerts
    )

    app = create_app()
    client = app.test_client()

    response = client.get("/dashboard")

    assert response.status_code == 200
    assert b'href="/alerts/ALERT-TEST-001"' in response.data
    assert b"ALERT-TEST-001" in response.data