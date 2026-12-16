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


@pytest.mark.parametrize("value", [None, "", "   "])
def test_a_blank_commit_author_setting_falls_back_to_the_default(monkeypatch, value):
    from ai_guardian_remediation.config import _text_env

    if value is None:
        monkeypatch.delenv("X_AUTHOR", raising=False)
    else:
        monkeypatch.setenv("X_AUTHOR", value)
    assert _text_env("X_AUTHOR", "default name") == "default name"


def test_a_set_commit_author_setting_is_used_without_surrounding_spaces(monkeypatch):
    from ai_guardian_remediation.config import _text_env

    monkeypatch.setenv("X_AUTHOR", "  Release Bot ")
    assert _text_env("X_AUTHOR", "default name") == "Release Bot"
