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
    mgr.vulnerability = mocker.MagicMock()
    # By default resolve a finding id to itself so create/lookup assertions can
    # stay written in terms of the value the caller passed in.
    mgr.vulnerability.get_latest_id.side_effect = lambda vulnerability_id: vulnerability_id
    return mgr, mock_sql_remediation


class TestDatabaseManagerSaveRemediation:
    @pytest.mark.asyncio
    async def test_creates_remediation_on_started_with_id(self, db_manager):
        mgr, sql_rem = db_manager
        sql_rem.get_remediation_by_id.return_value = {"id": "rem-1"}

        await mgr.save_remediation("rem-1", "vuln-1", "hub-1", Status.STARTED)

        sql_rem.create_remediation.assert_called_once_with(
            id="rem-1", vulnerability_id="vuln-1", team_id="hub-1",
            context_type=None, started_by=None, integrator_account_id=None,
        )

    @pytest.mark.asyncio
    async def test_context_type_and_started_by_passed_through_on_create(self, db_manager):
        mgr, sql_rem = db_manager
        sql_rem.get_remediation_by_id.return_value = {"id": "rem-1"}

        await mgr.save_remediation(
            "rem-1", "vuln-1", "team-1", Status.STARTED,
            context_type="cloud", started_by="alice@example.com",
            integrator_account_id="integrator-1",
        )

        sql_rem.create_remediation.assert_called_once_with(
            id="rem-1", vulnerability_id="vuln-1", team_id="team-1",
            context_type="cloud", started_by="alice@example.com",
            integrator_account_id="integrator-1",
        )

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

        sql_rem.create_remediation.assert_called_once_with(
            id=None, vulnerability_id="vuln-1", team_id="hub-1",
            context_type=None, started_by=None, integrator_account_id=None,
        )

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

    @pytest.mark.asyncio
    async def test_started_resolves_finding_id_to_vulnerabilities_row_id(self, db_manager):
        mgr, sql_rem = db_manager
        mgr.vulnerability.get_latest_id.side_effect = None
        mgr.vulnerability.get_latest_id.return_value = "vrow-42"

        await mgr.save_remediation("rem-1", "finding-1", "team-1", Status.STARTED)

        mgr.vulnerability.get_latest_id.assert_called_once_with("finding-1")
        sql_rem.create_remediation.assert_called_once_with(
            id="rem-1", vulnerability_id="vrow-42", team_id="team-1",
            context_type=None, started_by=None, integrator_account_id=None,
        )

    @pytest.mark.asyncio
    async def test_started_skipped_when_no_vulnerabilities_row(self, db_manager):
        mgr, sql_rem = db_manager
        mgr.vulnerability.get_latest_id.side_effect = None
        mgr.vulnerability.get_latest_id.return_value = None

        result = await mgr.save_remediation("rem-1", "finding-1", "team-1", Status.STARTED)

        assert result == "rem-1"
        sql_rem.create_remediation.assert_not_called()


class TestDatabaseManagerSaveVulnerability:
    @pytest.fixture
    def db_manager(self, mocker):
        session = mocker.MagicMock()
        mgr = DatabaseManager(session)
        mgr.vulnerability = mocker.MagicMock()
        mgr.scan = mocker.MagicMock()
        mgr.project = mocker.MagicMock()
        return mgr

    @pytest.mark.asyncio
    async def test_fans_out_to_project_scan_and_vulnerability(self, db_manager):
        await db_manager.save_vulnerability(
            vulnerability_id="vuln-1",
            scan_id="scan-1",
            rule_name="B105",
            rule_message="hardcoded password",
            severity="HIGH",
            vulnerability_details={"file_path": "app.py"},
            scan_type="sast",
            project_id="proj-1",
            project_name="payments",
        )

        db_manager.project.create_project.assert_called_once_with(
            project_id="proj-1", project_name="payments"
        )
        db_manager.scan.create_scan.assert_called_once_with(
            scan_id="scan-1", project_id="proj-1"
        )
        db_manager.vulnerability.create_vulnerability.assert_called_once_with(
            vulnerability_id="vuln-1",
            scan_id="scan-1",
            rule_name="B105",
            rule_message="hardcoded password",
            severity="HIGH",
            vulnerability_details={"file_path": "app.py"},
            vulnerability_description=None,
            type="sast",
        )

    @pytest.mark.asyncio
    async def test_vulnerability_description_passed_through(self, db_manager):
        await db_manager.save_vulnerability(
            vulnerability_id="vuln-1",
            rule_name="B105",
            vulnerability_description="hardcoded credentials in source",
        )

        _, kwargs = db_manager.vulnerability.create_vulnerability.call_args
        assert kwargs["vulnerability_description"] == "hardcoded credentials in source"

    @pytest.mark.asyncio
    async def test_skips_parents_when_ids_absent(self, db_manager):
        await db_manager.save_vulnerability(vulnerability_id="vuln-1", rule_name="CVE-1")

        db_manager.project.create_project.assert_not_called()
        db_manager.scan.create_scan.assert_not_called()
        db_manager.vulnerability.create_vulnerability.assert_called_once()

    @pytest.mark.asyncio
    async def test_no_op_without_vulnerability_id(self, db_manager):
        await db_manager.save_vulnerability(vulnerability_id=None, scan_id="scan-1")

        db_manager.scan.create_scan.assert_not_called()
        db_manager.vulnerability.create_vulnerability.assert_not_called()
