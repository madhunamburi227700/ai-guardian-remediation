"""Unit tests for ai_guardian_remediation.common.db_manager"""
import pytest
from ai_guardian_remediation.common.db_manager import DatabaseManager, NoOpDatabaseManager
from ai_guardian_remediation.storage.db.remediation import Status


# ── NoOpDatabaseManager ───────────────────────────────────────────────────────

class TestNoOpDatabaseManager:
    @pytest.mark.asyncio
    async def test_save_returns_none(self):
        mgr = NoOpDatabaseManager()
        result = await mgr.save_remediation("rem-1", "vuln-1", "hub-1", Status.STARTED)
        assert result is None

    @pytest.mark.asyncio
    async def test_accepts_any_args(self):
        mgr = NoOpDatabaseManager()
        await mgr.save_remediation(None, None, None, None, {"extra": "data"})


# ── DatabaseManager ───────────────────────────────────────────────────────────

@pytest.fixture
def mock_sql_remediation(mocker):
    return mocker.MagicMock()


@pytest.fixture
def db_manager(mocker, mock_sql_remediation):
    mocker.patch(
        "ai_guardian_remediation.common.db_manager.SQLRemediation",
        return_value=mock_sql_remediation,
    )
    session = mocker.MagicMock()
    mgr = DatabaseManager(session)
    mgr.remediation = mock_sql_remediation
    return mgr, mock_sql_remediation


class TestDatabaseManagerSaveRemediation:
    @pytest.mark.asyncio
    async def test_creates_remediation_on_started_with_id(self, db_manager):
        mgr, sql_rem = db_manager
        sql_rem.get_remediation_by_id.return_value = {"id": "rem-1"}

        await mgr.save_remediation("rem-1", "vuln-1", "hub-1", Status.STARTED)

        sql_rem.create_remediation.assert_called_once_with(id="rem-1", vulnerability_id="vuln-1", hub_id="hub-1")

    @pytest.mark.asyncio
    async def test_updates_remediation_on_non_started_with_id(self, db_manager):
        mgr, sql_rem = db_manager
        sql_rem.get_remediation_by_id.return_value = {"id": "rem-1", "status": "STARTED"}

        await mgr.save_remediation("rem-1", "vuln-1", "hub-1", Status.FIX_GENERATED)

        sql_rem.update_remediation.assert_called_once()

    @pytest.mark.asyncio
    async def test_logs_error_when_remediation_not_found(self, db_manager):
        mgr, sql_rem = db_manager
        sql_rem.get_remediation_by_id.return_value = None

        await mgr.save_remediation("missing-id", "vuln-1", "hub-1", Status.FIX_GENERATED)

        sql_rem.update_remediation.assert_not_called()

    @pytest.mark.asyncio
    async def test_creates_via_vulnerability_id_when_no_remediation_id(self, db_manager):
        mgr, sql_rem = db_manager
        sql_rem.get_remediations_by_vulnerability_id.return_value = []

        await mgr.save_remediation(None, "vuln-1", "hub-1", Status.STARTED)

        sql_rem.create_remediation.assert_called_once_with(id=None, vulnerability_id="vuln-1", hub_id="hub-1")

    @pytest.mark.asyncio
    async def test_updates_via_vulnerability_id_when_existing_found(self, db_manager):
        mgr, sql_rem = db_manager
        sql_rem.get_remediations_by_vulnerability_id.return_value = [{"id": "rem-99"}]

        await mgr.save_remediation(None, "vuln-1", "hub-1", Status.PR_RAISED)

        sql_rem.update_remediation.assert_called_once()

    @pytest.mark.asyncio
    async def test_no_update_when_no_data_and_not_started(self, db_manager):
        mgr, sql_rem = db_manager
        sql_rem.get_remediations_by_vulnerability_id.return_value = []

        await mgr.save_remediation(None, "vuln-1", "hub-1", Status.PR_RAISED)

        sql_rem.create_remediation.assert_not_called()
        sql_rem.update_remediation.assert_not_called()

    @pytest.mark.asyncio
    async def test_completed_status_sets_completed_at(self, db_manager):
        mgr, sql_rem = db_manager
        sql_rem.get_remediation_by_id.return_value = {"id": "rem-1"}

        await mgr.save_remediation("rem-1", "vuln-1", "hub-1", Status.COMPLETED)

        call_kwargs = sql_rem.update_remediation.call_args[1]
        update_data = call_kwargs["update_data"]
        assert "completed_at" in update_data
        assert update_data["status"] == Status.COMPLETED

    @pytest.mark.asyncio
    async def test_extra_fields_passed_to_update(self, db_manager):
        mgr, sql_rem = db_manager
        sql_rem.get_remediation_by_id.return_value = {"id": "rem-1"}

        extra = {"pr_link": "https://github.com/org/repo/pull/1", "fix_branch": "fix/rule-10"}
        await mgr.save_remediation("rem-1", "vuln-1", "hub-1", Status.PR_RAISED, extra)

        call_kwargs = sql_rem.update_remediation.call_args
        update_data = call_kwargs[1]["update_data"]
        assert update_data["pr_link"] == "https://github.com/org/repo/pull/1"
        assert update_data["fix_branch"] == "fix/rule-10"
        assert update_data["status"] == Status.PR_RAISED
