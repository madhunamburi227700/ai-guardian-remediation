#!/usr/bin/env python3
"""Normalize a flat SCA vulnerability report and group it by component.

The SCA scanner (grype/trivy) hands us a FLAT list — one row per (component,
CVE) — with ``component`` / ``installedVersion`` / ``fixedVersion`` /
``Artifacts`` as single-element arrays. This module normalizes those rows and
groups them by ``(component, installedVersion)`` so the agent can analyze one
component per call. The grouping is an internal, transient step only; the
verdicts are written back to the ORIGINAL flat rows (matched by component+cve).

Mirrors ``group_findings_by_file`` (SAST), which groups Semgrep findings by file.

Usage:
    python -m ai_guardian_remediation.false_positive_detection.sca.group_vulnerabilities_by_component \
        input_report.json output_grouped.json --track-id RUN123
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


def _unwrap(value: Any) -> Any:
    """Single-element arrays -> scalar; pass scalars/None through."""
    return value[0] if isinstance(value, list) and value else value


def _as_list(value: Any) -> list[Any]:
    """Coerce a scalar/None/list into a list (used for multi-valued fixedVersion)."""
    if value is None:
        return []
    return list(value) if isinstance(value, list) else [value]


def base_key_parts(track_id: str | None, component: Any, cve: Any) -> list[str]:
    """Identifying parts of a detection: run + component + cve.

    Single source of truth for the detection_id key so the same (component, cve)
    in different runs does not collide, and the same cve on different components
    does not collide within a run.
    """
    return [str(track_id or ""), str(component or ""), str(cve or "")]


def make_detection_id(track_id: str | None, component: Any, cve: Any) -> str:
    key = "|".join(base_key_parts(track_id, component, cve))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def derive_ecosystem(component: str | None) -> str | None:
    """Best-effort ecosystem from the component name (agent still reads the repo)."""
    if not component:
        return None
    c = component.lower()
    if c.startswith(("golang.org/", "github.com/", "gopkg.in/", "go.opentelemetry.io/")):
        return "golang"
    if ":" in component:  # Maven coordinates group:artifact
        return "maven"
    return None  # pypi/npm are ambiguous from the name alone; leave for the agent


# Per-CVE fields carried into the grouped structure (advisory + reachability inputs).
_VULN_FIELDS = (
    "vulnerability",   # CVE / GHSA id
    "title",           # advisory summary — primary vulnerable-unit source
    "severity",
    "cvssScore",
    "epssScore",
    "cweList",
    "attackVector",
    "priority",
    "publishedAt",
)


def group_vulnerabilities_by_component(
    report: list[dict[str, Any]], track_id: str | None = None
) -> dict[str, Any]:
    """Group a flat vulnerability report by (component, installedVersion).

    Returns a dict shaped like ``group_findings_by_file`` output:
        {totalFindings, totalComponents, components: [
            {component, installedVersion, ecosystem, total_findings,
             vulnerabilities: [{detection_id, vulnerability, title, ...}]}
        ]}
    """
    if not isinstance(report, list):
        raise ValueError("Input JSON must be a top-level list of vulnerability rows")

    groups: dict[tuple, dict[str, Any]] = {}
    total = 0

    for index, row in enumerate(report):
        if not isinstance(row, dict):
            raise ValueError(f"Row at index {index} must be an object")

        # A single row may list multiple affected packages; emit one detection per
        # (component, cve) so a multi-component row is not silently collapsed.
        components = _as_list(row.get("component")) or [None]
        cve = row.get("vulnerability")
        installed = _unwrap(row.get("installedVersion"))
        fixed = _as_list(row.get("fixedVersion"))  # may be multi-valued (branch fixes)

        for component in components:
            key = (component, installed)
            if key not in groups:
                groups[key] = {
                    "component": component,
                    "installedVersion": installed,
                    "ecosystem": derive_ecosystem(component),
                    "Artifacts": _unwrap(row.get("Artifacts")),
                    "ArtifactSha": row.get("ArtifactSha"),
                    "Tool": row.get("Tool"),
                    "total_findings": 0,
                    "vulnerabilities": [],
                }

            vuln: dict[str, Any] = {
                "detection_id": make_detection_id(track_id, component, cve),
                **{f: row.get(f) for f in _VULN_FIELDS},
                "fixedVersion": fixed,
            }
            groups[key]["vulnerabilities"].append(vuln)
            groups[key]["total_findings"] += 1
            total += 1

    components_out = list(groups.values())
    for g in components_out:
        fixes: list[str] = []
        for v in g["vulnerabilities"]:
            for x in v.get("fixedVersion") or []:
                if x and x not in fixes:
                    fixes.append(x)
        g["finalFixedVersion"] = fixes

    return {
        "totalFindings": total,
        "totalComponents": len(components_out),
        "components": components_out,
    }


def is_component_wise(report: list[dict[str, Any]]) -> bool:
    """True if the report is ALREADY grouped by component.

    Component-wise entries carry a nested ``vulnerabilities`` list; flat entries
    are one row per (component, CVE) with a top-level ``vulnerability``.
    """
    if not isinstance(report, list) or not report:
        return False
    first = report[0]
    return isinstance(first, dict) and isinstance(first.get("vulnerabilities"), list)


def adapt_component_wise(
    report: list[dict[str, Any]], track_id: str | None = None
) -> dict[str, Any]:
    """Adapt an ALREADY component-wise report into the internal group structure.

    No re-grouping — the entries are already per component. We only add a
    ``detection_id`` per (component, CVE) and the ecosystem, and normalize the
    counts, so the pipeline can treat flat and component-wise inputs uniformly.
    """
    if not isinstance(report, list):
        raise ValueError("Input JSON must be a top-level list")

    components_out: list[dict[str, Any]] = []
    total = 0
    for comp in report:
        component = _unwrap(comp.get("component"))
        installed = _unwrap(comp.get("installedVersion"))
        vulns: list[dict[str, Any]] = []
        for v in comp.get("vulnerabilities") or []:
            cve = v.get("vulnerability")
            vulns.append({
                "detection_id": make_detection_id(track_id, component, cve),
                **v,  # keep every existing field (title, severity, fixedVersion, ...)
            })
            total += 1
        components_out.append({
            "component": component,
            "installedVersion": installed,
            "ecosystem": derive_ecosystem(component),
            "Artifacts": _unwrap(comp.get("Artifacts")),
            "ArtifactSha": comp.get("ArtifactSha"),
            "Tool": comp.get("Tool"),
            "total_findings": len(vulns),
            "vulnerabilities": vulns,
            "finalFixedVersion": comp.get("finalFixedVersion"),
        })

    return {
        "totalFindings": total,
        "totalComponents": len(components_out),
        "components": components_out,
    }


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def write_json(path: Path, data: Any, pretty: bool) -> None:
    with path.open("w", encoding="utf-8") as file:
        if pretty:
            json.dump(data, file, indent=2)
        else:
            json.dump(data, file, separators=(",", ":"))
        file.write("\n")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Normalize + group a flat SCA vulnerability report by component."
    )
    parser.add_argument("input", type=Path, help="Path to the flat report JSON")
    parser.add_argument("output", type=Path, help="Path for the grouped output JSON")
    parser.add_argument(
        "--track-id",
        default=None,
        help="Run/track id woven into every detection_id so ids don't collide "
             "across runs. The production service always supplies this.",
    )
    parser.add_argument("--pretty", action="store_true", help="Formatted JSON output")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    report = load_json(args.input)
    grouped = group_vulnerabilities_by_component(report, track_id=args.track_id)
    write_json(args.output, grouped, args.pretty)
    print(
        f"Grouped {grouped['totalFindings']} vulnerabilities into "
        f"{grouped['totalComponents']} components: {args.output}"
    )


if __name__ == "__main__":
    main()
