#!/usr/bin/env python3
"""Group Semgrep findings by source file.

Usage:
    python -m ai_guardian_remediation.false_positive_detection.sast.group_findings_by_file \
        input_findings.json output_grouped.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


def base_key_parts(track_id: str | None, finding: dict[str, Any]) -> list[str]:
    """The identifying parts of a finding WITHOUT the occurrence index.

    Single source of truth for the key structure so occurrence-counting logic can
    build the base key directly, instead of reconstructing the full key and stripping
    the occurrence back off (which was fragile: it assumed occurrence is always one
    character and that the field layout never changes).
    """
    location = finding.get("location") or {}
    return [
        str(track_id or ""),
        str(finding.get("rule_name") or ""),
        str(location.get("file_path") or ""),
        str(location.get("line") or ""),
    ]


def make_finding_key(
    track_id: str | None, finding: dict[str, Any], occurrence: int = 0
) -> str:
    """Deterministic key for a finding, unique per run (track_id) and occurrence.

    Includes ``track_id`` (the unique FP-run id) so the same finding in different
    runs does not collide, and ``occurrence`` so the same rule firing twice on the
    same file+line does not collide within a run.
    """
    return "|".join(base_key_parts(track_id, finding) + [str(occurrence)])


def make_finding_id(
    track_id: str | None, finding: dict[str, Any], occurrence: int = 0
) -> str:
    key = make_finding_key(track_id, finding, occurrence)
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def group_findings_by_file(report: dict[str, Any], track_id: str | None = None) -> dict[str, Any]:
    findings = report.get("findings")
    if not isinstance(findings, list):
        raise ValueError("Input JSON must contain a top-level 'findings' list")

    grouped: dict[str, dict[str, Any]] = {}
    # Track how many times each (track, rule, file, line) has been seen so repeats
    # get a distinct occurrence index -> distinct finding_id.
    occurrences: dict[str, int] = {}

    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            raise ValueError(f"Finding at index {index} must be an object")

        location = finding.get("location") or {}
        if not isinstance(location, dict):
            raise ValueError(f"Finding at index {index} has invalid 'location'")

        file_path = location.get("file_path")
        if not file_path:
            raise ValueError(f"Finding at index {index} is missing location.file_path")
        # fp_detection.line is NOT NULL; validate here for a clear error instead of a
        # cryptic DB insert failure downstream.
        if location.get("line") in (None, ""):
            raise ValueError(f"Finding at index {index} is missing location.line")

        base_key = "|".join(base_key_parts(track_id, finding))
        occ = occurrences.get(base_key, 0)
        occurrences[base_key] = occ + 1

        file_path = str(file_path)
        finding_with_id = {
            "finding_id": make_finding_id(track_id, finding, occ),
            **finding,
        }

        if file_path not in grouped:
            grouped[file_path] = {
                "file_path": file_path,
                "total_findings": 0,
                "findings": [],
            }

        grouped[file_path]["findings"].append(finding_with_id)
        grouped[file_path]["total_findings"] += 1

    output = {key: value for key, value in report.items() if key != "findings"}
    output["totalFindings"] = len(findings)
    output["totalFiles"] = len(grouped)
    output["files"] = list(grouped.values())
    return output


def load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as file:
        data = json.load(file)
    if not isinstance(data, dict):
        raise ValueError("Input JSON must be an object")
    return data


def write_json(path: Path, data: dict[str, Any], pretty: bool) -> None:
    with path.open("w", encoding="utf-8") as file:
        if pretty:
            json.dump(data, file, indent=2)
        else:
            json.dump(data, file, separators=(",", ":"))
        file.write("\n")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Group Semgrep findings by location.file_path."
    )
    parser.add_argument("input", type=Path, help="Path to the input findings JSON file")
    parser.add_argument("output", type=Path, help="Path for the grouped output JSON file")
    parser.add_argument(
        "--track-id",
        default=None,
        help="Run/track id woven into every finding_id so ids don't collide across "
             "runs. The production service always supplies this; pass it here too "
             "when grouping real data, otherwise ids only differ by rule+file+line.",
    )
    parser.add_argument(
        "--pretty",
        action="store_true",
        help="Write formatted JSON instead of compact JSON",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    report = load_json(args.input)
    grouped_report = group_findings_by_file(report, track_id=args.track_id)
    write_json(args.output, grouped_report, args.pretty)
    print(
        "Grouped "
        f"{grouped_report['totalFindings']} findings into "
        f"{grouped_report['totalFiles']} files: {args.output}"
    )


if __name__ == "__main__":
    main()
