import importlib

import pytest

import ai_guardian_remediation.config as config


@pytest.fixture(autouse=True)
def restore_config(monkeypatch):
    yield
    monkeypatch.undo()  # restore the env first
    importlib.reload(config)  # then reload so later tests see the real settings


@pytest.mark.parametrize("bad", ["abc", "0", "-1", "inf", "nan"])
def test_invalid_heartbeat_interval_fails_at_import(monkeypatch, bad):
    monkeypatch.setenv("REMEDIATION_HEARTBEAT_INTERVAL", bad)
    with pytest.raises(RuntimeError, match="REMEDIATION_HEARTBEAT_INTERVAL"):
        importlib.reload(config)


def test_fractional_heartbeat_interval_accepted(monkeypatch):
    monkeypatch.setenv("REMEDIATION_HEARTBEAT_INTERVAL", "0.5")
    importlib.reload(config)
    assert config.settings.REMEDIATION_HEARTBEAT_INTERVAL == 0.5


def test_default_heartbeat_interval(monkeypatch):
    monkeypatch.delenv("REMEDIATION_HEARTBEAT_INTERVAL", raising=False)
    importlib.reload(config)
    assert config.settings.REMEDIATION_HEARTBEAT_INTERVAL == 30
