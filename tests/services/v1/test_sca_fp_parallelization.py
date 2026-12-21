"""SCA false-positive pipeline — bounded parallel fan-out semantics.

Covers ``_run_sca_pipeline``:
  * concurrency is capped at ``FP_MAX_CONCURRENCY``;
  * every verdict is written to the DB exactly once;
  * per-unit DB writes are kept when the run fails (partial persistence), while
    the enriched S3 report is all-or-nothing;
  * a single stalled component times out without hanging the run;
  * the file-based incremental skip still only dispatches un-analyzed components;
  * prior-run verdicts are reused ONLY for the same commit, and reused findings
    are still recorded for the new run;
  * ``FP_MAX_CONCURRENCY=1`` reproduces the old sequential behavior.

The test data is built by passing flat rows through the real
``group_vulnerabilities_by_component``, so it has the exact shape production uses
(the ``vulnerability`` key, hashed ``detection_id``) — the grouping/DAO/write-back
seams are mocked so the tests exercise concurrency and error semantics, not I/O.
"""
import asyncio
from types import SimpleNamespace

import pytest

from ai_guardian_remediation.services.v1 import false_positive
from ai_guardian_remediation.false_positive_detection.sca.group_vulnerabilities_by_component import (
    group_vulnerabilities_by_component,
    make_detection_id,
)

_SERVICE = "ai_guardian_remediation.services.v1.false_positive"
_TRACK = "t1"


def _did(i, j=0):
    """The detection_id the pipeline computes for comp-i / CVE-i-j in track t1."""
    return make_detection_id(_TRACK, f"comp-{i}", f"CVE-{i}-{j}")


class _FakeScaDAO:
    """Records insert/update calls across every instance via a shared sink.

    ``prior`` seeds the reuse lookup; the DAO is created once on the run's session.
    """

    def __init__(self, sink, prior):
        self._sink = sink
        self._prior = prior

    def insert_detections(self, track_id, detections, scan_type):
        self._sink["inserted"].extend(detections)

    def update_verdict(self, detection_id, **kwargs):
        self._sink["updated"].append(detection_id)
        return object()

    def get_verdicts_by_file(self, findings_file_path, commit_sha, exclude_track_id=None):
        return dict(self._prior)


def _make_agent(behavior, tracker):
    """Fake SCA agent whose ``analyze_component`` tracks live concurrency and
    runs the per-test ``behavior`` before returning verdicts keyed like the real
    agent (``cve`` taken from the grouped ``vulnerability`` field)."""

    class _Agent:
        async def analyze_component(self, component, installed, ecosystem, pend):
            tracker["active"] += 1
            tracker["max"] = max(tracker["max"], tracker["active"])
            try:
                await behavior(component, pend)
            finally:
                tracker["active"] -= 1
            return [
                {
                    "detection_id": v["detection_id"],
                    "cve": v["vulnerability"],
                    "false_positive": False,
                    "fp_reason": None,
                    "fp_reasoning": "reachable",
                    "fp_confidence": "high",
                    "exploitation_evidence": "evidence",
                    "app_source": None,
                }
                for v in pend
            ]

    return _Agent()


def _flat_rows(n_components, vulns_per):
    rows = []
    for i in range(n_components):
        for j in range(vulns_per):
            rows.append(
                {
                    "component": [f"comp-{i}"],
                    "installedVersion": ["1.0"],
                    "fixedVersion": ["2.0"],
                    "vulnerability": f"CVE-{i}-{j}",
                    "title": "advisory",
                    "severity": "high",
                }
            )
    return rows


def _grouped(n_components, vulns_per=1, analyzed_comps=()):
    """Production-shaped grouped data: flat rows run through the real grouping.

    Components in ``analyzed_comps`` get the ``affects`` marker on each vuln to
    simulate a finding already enriched into the file by a prior successful run.
    """
    grouped = group_vulnerabilities_by_component(
        _flat_rows(n_components, vulns_per), track_id=_TRACK
    )
    for idx in analyzed_comps:
        for v in grouped["components"][idx]["vulnerabilities"]:
            v["affects"] = []
    return grouped


@pytest.fixture
def run_sca(mocker):
    """Factory: wire the mocks and return a handle whose ``.coro`` runs the
    SCA pipeline. Await it inside the test (so exceptions surface there)."""

    def _run(grouped, behavior=None, concurrency=5, timeout_s=300, prior=None,
             commit="commit-a"):
        sink = {"inserted": [], "updated": []}
        tracker = {"active": 0, "max": 0}
        prior = prior or {}

        if behavior is None:
            async def behavior(component, pend):  # noqa: E306 - local default
                await asyncio.sleep(0.03)

        mocker.patch(f"{_SERVICE}.is_component_wise", return_value=False)
        mocker.patch(
            f"{_SERVICE}.group_vulnerabilities_by_component", return_value=grouped
        )
        mocker.patch(
            f"{_SERVICE}.SQLFPScaDetection",
            side_effect=lambda _sess: _FakeScaDAO(sink, prior),
        )
        mocker.patch(f"{_SERVICE}.Session", return_value=mocker.MagicMock())
        # The concurrency gate is a module-level semaphore shared by all runs, so
        # patch the semaphore itself rather than the setting it was built from.
        mocker.patch(f"{_SERVICE}._FP_SEMAPHORE", asyncio.Semaphore(concurrency))
        mocker.patch.object(
            false_positive.settings, "FP_SCA_COMPONENT_TIMEOUT_S", timeout_s
        )
        mocker.patch(
            f"{_SERVICE}.get_sca_false_positive_agent",
            return_value=_make_agent(behavior, tracker),
        )
        mocker.patch.object(
            false_positive.FalsePositiveService,
            "_to_sca_detection_row",
            lambda self, comp, vuln: {"detection_id": vuln["detection_id"]},
        )

        service = false_positive.FalsePositiveService(
            track_id=_TRACK,
            repository_url="https://example/repo",
            branch="main",
            commit=commit,
            token=None,
            aws_access_key_id="k",
            aws_secret_access_key="s",
            s3_endpoint_url="http://s3",
            file_path="bucket/findings-sca.json",
            scan_type="sca",
        )
        service._download_findings_list = mocker.MagicMock(return_value=[{"flat": True}])
        service._write_back_sca = mocker.MagicMock()
        service._write_back_sca_component_wise = mocker.MagicMock()
        service._upload_sca_envelope = mocker.MagicMock()

        coro = service._run_sca_pipeline(mocker.MagicMock(), mocker.MagicMock())
        return SimpleNamespace(service=service, coro=coro, sink=sink, tracker=tracker)

    return _run


async def test_caps_concurrency_and_writes_every_verdict_once(run_sca):
    h = run_sca(_grouped(6), concurrency=2)

    total = await h.coro

    assert total == 6
    assert h.tracker["max"] == 2  # never more than FP_MAX_CONCURRENCY in flight
    assert sorted(h.sink["updated"]) == sorted(_did(i) for i in range(6))
    assert len(h.sink["updated"]) == 6  # each verdict written exactly once
    h.service._write_back_sca.assert_called_once()
    verdict_by_key = h.service._write_back_sca.call_args.args[1]
    assert len(verdict_by_key) == 6
    assert ("comp-3", "CVE-3-0") in verdict_by_key


async def test_sequential_regression_when_concurrency_is_one(run_sca):
    h = run_sca(_grouped(4), concurrency=1)

    total = await h.coro

    assert total == 4
    assert h.tracker["max"] == 1  # one at a time, exactly like the old loop
    assert sorted(h.sink["updated"]) == sorted(_did(i) for i in range(4))
    h.service._write_back_sca.assert_called_once()


async def test_timeout_keeps_finished_units_but_skips_s3_report(run_sca):
    async def behavior(component, pend):
        # comp-0 stalls past the timeout; the others finish well before it fires.
        await asyncio.sleep(5 if component == "comp-0" else 0.01)

    h = run_sca(_grouped(3), behavior=behavior, concurrency=3, timeout_s=0.1)

    with pytest.raises(RuntimeError, match="timed out"):
        await h.coro

    # finished units persisted their verdicts; the stalled unit did not.
    assert _did(1) in h.sink["updated"]
    assert _did(2) in h.sink["updated"]
    assert _did(0) not in h.sink["updated"]
    # the enriched S3 report is NOT written; the error envelope is.
    h.service._write_back_sca.assert_not_called()
    h.service._upload_sca_envelope.assert_called_once()


async def test_unit_error_fails_run_without_writing_report(run_sca):
    async def behavior(component, pend):
        if component == "comp-1":
            raise ValueError("boom")
        await asyncio.sleep(0.05)

    h = run_sca(_grouped(3), behavior=behavior, concurrency=3)

    with pytest.raises(ValueError, match="boom"):
        await h.coro

    h.service._write_back_sca.assert_not_called()
    h.service._upload_sca_envelope.assert_called_once()


async def test_incremental_skips_already_analyzed_components(run_sca):
    dispatched = []

    async def behavior(component, pend):
        dispatched.append(component)
        await asyncio.sleep(0.01)

    # comp-0 already enriched in the file (affects) → skipped; comp-1 and comp-2 run.
    h = run_sca(_grouped(3, analyzed_comps=(0,)), behavior=behavior, concurrency=3)

    total = await h.coro

    assert total == 3  # totalFindings is unchanged by the skip
    assert set(dispatched) == {"comp-1", "comp-2"}
    assert _did(0) not in h.sink["updated"]
    assert len(h.sink["inserted"]) == 2  # rows inserted for pending only
    h.service._write_back_sca.assert_called_once()


async def test_reuses_prior_verdicts_records_them_and_seeds_writeback(run_sca):
    # A retry of the SAME commit reuses the prior run's verdict for comp-0: it is
    # not re-analyzed, but it IS recorded for this run (so /status counts the full
    # report) and seeded into the enriched report.
    dispatched = []

    async def behavior(component, pend):
        dispatched.append(component)
        await asyncio.sleep(0.01)

    prior = {
        ("comp-0", "CVE-0-0"): {
            "cve": "CVE-0-0", "detection_id": "old-d0",
            "false_positive": True, "fp_reason": "a",
            "fp_reasoning": "reused from prior run",
            "fp_confidence": "high", "exploitation_evidence": "none", "app_source": None,
        }
    }

    h = run_sca(_grouped(3), behavior=behavior, concurrency=3, prior=prior)

    total = await h.coro

    assert total == 3
    assert set(dispatched) == {"comp-1", "comp-2"}        # comp-0 not re-analyzed
    # comp-0 IS recorded for this run — as a single insert carrying its verdict,
    # not an insert + separate update.
    assert len(h.sink["inserted"]) == 3                   # 2 pending + 1 reused
    reused_row = next(r for r in h.sink["inserted"] if r["detection_id"] == _did(0))
    assert reused_row["false_positive"] is True
    assert reused_row["fp_reasoning"] == "reused from prior run"
    assert _did(0) not in h.sink["updated"]               # no per-row update for it
    assert len(h.sink["updated"]) == 2                    # only the two fanned-out units
    # enriched report includes comp-0 (seeded) + the two fresh verdicts.
    h.service._write_back_sca.assert_called_once()
    verdict_by_key = h.service._write_back_sca.call_args.args[1]
    assert verdict_by_key[("comp-0", "CVE-0-0")]["fp_reasoning"] == "reused from prior run"
    assert len(verdict_by_key) == 3


async def test_reuse_skipped_when_request_has_no_commit(run_sca):
    # Without a commit we cannot prove the code is unchanged, so reuse is skipped
    # and every component is analyzed — even one that has a saved prior verdict.
    dispatched = []

    async def behavior(component, pend):
        dispatched.append(component)
        await asyncio.sleep(0.01)

    prior = {
        ("comp-0", "CVE-0-0"): {
            "cve": "CVE-0-0", "detection_id": "old-d0", "false_positive": True,
            "fp_reason": "a", "fp_reasoning": "stale", "fp_confidence": "high",
            "exploitation_evidence": "none", "app_source": None,
        }
    }

    h = run_sca(_grouped(3), behavior=behavior, concurrency=3, prior=prior, commit=None)

    total = await h.coro

    assert total == 3
    assert set(dispatched) == {"comp-0", "comp-1", "comp-2"}  # comp-0 re-analyzed
    assert len(h.sink["inserted"]) == 3                       # all three analyzed


def test_get_verdicts_by_file_query_scopes_to_commit_and_terminal_runs(mocker):
    # The commit filter is the fix for the original blocker — assert the real query
    # actually filters on commit_sha and the run status (the pipeline tests use a
    # fake DAO that can't catch a regression here). Compile the query for Postgres
    # and inspect the SQL, without touching a database.
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Query, sessionmaker
    from sqlalchemy.dialects import postgresql

    from ai_guardian_remediation.storage.db.v1.fp_sca_detection import SQLFPScaDetection

    captured = {}

    def _capture(self):  # intercept .all() before it executes
        captured["query"] = self
        return []

    mocker.patch.object(Query, "all", _capture)

    session = sessionmaker(bind=create_engine("sqlite://"))()
    dao = SQLFPScaDetection(session)
    dao.get_verdicts_by_file("bucket/f.json", commit_sha="abc123", exclude_track_id="t1")

    sql = str(
        captured["query"].statement.compile(
            dialect=postgresql.dialect(),
            compile_kwargs={"literal_binds": True},
        )
    )
    assert "commit_sha" in sql
    assert "abc123" in sql                 # the commit value is bound into the filter
    assert "status IN" in sql              # only terminal runs
    assert "'completed'" in sql and "'failed'" in sql
    assert "DISTINCT ON" in sql            # newest row per (component, cve) in SQL
