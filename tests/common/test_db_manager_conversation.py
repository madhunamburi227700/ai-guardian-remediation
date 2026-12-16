"""DatabaseManager.get_conversation: the stream events stored for the bound session (AR-947)."""
from unittest.mock import MagicMock

from ai_guardian_remediation.common.db_manager import DatabaseManager, NoOpDatabaseManager


def _manager(remediation):
    manager = DatabaseManager.__new__(DatabaseManager)  # skip building the real storage objects
    manager.remediation = remediation
    manager._row_id = None
    manager._session_id = None
    return manager


def test_reads_the_conversation_of_the_bound_session():
    remediation = MagicMock()
    remediation.get_remediation_by_session_id.return_value = {"conversation": ['{"type":"content"}']}
    manager = _manager(remediation)
    manager.bind_session("123e4567-e89b-12d3-a456-426614174000")

    assert manager.get_conversation() == ['{"type":"content"}']
    remediation.get_remediation_by_session_id.assert_called_once_with("123e4567-e89b-12d3-a456-426614174000")


def test_a_known_row_is_read_by_its_id_first():
    remediation = MagicMock()
    remediation.get_remediation_by_id.return_value = {"conversation": ["a", "b"]}
    manager = _manager(remediation)
    manager._row_id = "row-1"
    manager.bind_session("ignored")

    assert manager.get_conversation() == ["a", "b"]
    remediation.get_remediation_by_session_id.assert_not_called()


def test_no_session_means_no_conversation():
    assert _manager(MagicMock()).get_conversation() == []


def test_a_missing_row_or_an_empty_conversation_is_empty():
    remediation = MagicMock()
    manager = _manager(remediation)
    manager.bind_session("s")
    remediation.get_remediation_by_session_id.return_value = None
    assert manager.get_conversation() == []
    remediation.get_remediation_by_session_id.return_value = {"conversation": None}
    assert manager.get_conversation() == []


def test_a_storage_error_gives_an_empty_conversation():
    remediation = MagicMock()
    remediation.get_remediation_by_session_id.side_effect = RuntimeError("db down")
    manager = _manager(remediation)
    manager.bind_session("s")
    assert manager.get_conversation() == []


def test_the_no_op_manager_has_no_conversation():
    assert NoOpDatabaseManager().get_conversation() == []
