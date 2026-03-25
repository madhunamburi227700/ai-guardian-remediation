"""Tests for ai_guardian_remediation.main"""
import pytest


class TestMainApp:
    def test_healthz(self, mocker):
        mocker.patch("ai_guardian_remediation.main.schedule_tasks", return_value=mocker.MagicMock())
        from ai_guardian_remediation.main import app
        from fastapi.testclient import TestClient
        with TestClient(app) as c:
            response = c.get("/healthz")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"
        assert "message" in data

    def test_lifespan_starts_and_stops_scheduler(self, mocker):
        mock_scheduler = mocker.MagicMock()
        mock_schedule_tasks = mocker.patch(
            "ai_guardian_remediation.main.schedule_tasks",
            return_value=mock_scheduler,
        )
        from ai_guardian_remediation.main import app
        from fastapi.testclient import TestClient
        with TestClient(app) as c:
            c.get("/healthz")
        mock_schedule_tasks.assert_called_once()
        mock_scheduler.stop.assert_called_once()

    def test_routers_registered(self, mocker):
        mocker.patch("ai_guardian_remediation.main.schedule_tasks", return_value=mocker.MagicMock())
        from ai_guardian_remediation.main import app
        routes = [r.path for r in app.routes]
        assert "/healthz" in routes
        assert any(r.startswith("/sast-remediation") for r in routes)
        assert any(r.startswith("/cve-remediation") for r in routes)
