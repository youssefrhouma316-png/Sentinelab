from app.vulnerable_web import create_app


def test_alert_details_displays_alert(monkeypatch):
    alert = {
        "alert_id": "ALERT-TEST-001",
        "alert_type": "brute_force",
        "source_ip": "192.168.1.10",
        "severity": "high",
        "timestamp": "2026-11-24T10:00:00+00:00",
        "description": "Multiple failed authentication attempts detected.",
        "evidence": {
            "attempts": 5
        },
        "fingerprint": "test-fingerprint",
    }

    monkeypatch.setattr(
        "app.vulnerable_web.routes.load_alerts",
        lambda: [alert]
    )

    app = create_app()
    client = app.test_client()

    response = client.get("/alerts/ALERT-TEST-001")

    assert response.status_code == 200
    assert b"ALERT-TEST-001" in response.data
    assert b"brute_force" in response.data
    assert b"192.168.1.10" in response.data
    assert b"Multiple failed authentication attempts detected." in response.data
    assert b"attempts" in response.data
    assert b"5" in response.data


def test_alert_details_returns_404_for_unknown_alert(monkeypatch):
    monkeypatch.setattr(
        "app.vulnerable_web.routes.load_alerts",
        lambda: []
    )

    app = create_app()
    client = app.test_client()

    response = client.get("/alerts/ALERT-NONEXISTENT")

    assert response.status_code == 404
