"""
Converts CSPM JSON into subject | predicate | object triples.

Supports two input formats:
  1. Network map    — data.deployments[].graph with childResources / connectionType
  2. Blast radius   — data.resources[] with depth/path/connectionType
"""

import base64
import json
import logging
import os
import re

logger = logging.getLogger(__name__)

_logger = logging.getLogger(__name__)


# ── Format 1: Network map (graph with childResources / connectionType) ─────────

def _networkmap_to_triples(data: dict) -> str:
    triples = []
    seen = set()

    def emit(subject, predicate, obj):
        triple = f"{subject} | {predicate} | {obj}"
        if triple not in seen:
            seen.add(triple)
            triples.append(triple)

    def _emit_path_data(name: str, node: dict):
        """Decode the last path entry to extract ARNs, VPC IDs, subnet IDs, DNS names."""
        path = node.get("path", [])
        if not path:
            return
        try:
            decoded = base64.b64decode(path[-1]).decode("utf-8")
            # Strip leading "account_name:" prefix
            rest = decoded.split(":", 1)[1] if ":" in decoded else decoded

            if rest.startswith("arn:"):
                emit(name, "arn", rest)
                # arn:aws:service:region:ACCOUNT_ID:resource
                arn_parts = rest.split(":")
                if len(arn_parts) >= 4 and arn_parts[3]:
                    emit(name, "region", arn_parts[3])
                if len(arn_parts) >= 5 and arn_parts[4]:
                    emit(name, "accountId", arn_parts[4])
                # Extract physical resource ID from last segment (e.g. subnet-xxx, sg-xxx)
                if len(arn_parts) >= 6:
                    resource_segment = arn_parts[5]
                    if "/" in resource_segment:
                        physical_id = resource_segment.split("/")[-1]
                        if physical_id and physical_id != name:
                            emit(name, "resourceId", physical_id)
            else:
                # Custom colon-separated: e.g. elbs:region:vpc_id:hash:dns
                parts = rest.split(":")
                for part in parts:
                    if part.startswith("vpc-"):
                        emit(name, "vpcId", part)
                    elif part.endswith(".amazonaws.com"):
                        emit(name, "dnsName", part)
                if len(parts) >= 2 and re.match(r'^[a-z]{2,}-[a-z]+-\d+$', parts[1]):
                    emit(name, "region", parts[1])
        except Exception:
            logger.debug("Best-effort triple enrichment skipped", exc_info=True)

    def traverse(node: dict, parent_name: str = None):
        name = node.get("name")
        resource_type = node.get("resourceType", "")
        if not name:
            return

        comment = f"\n# {resource_type.upper()}: {name}"
        if comment not in seen:
            seen.add(comment)
            triples.append(comment)

        emit(name, "type", resource_type)
        if parent_name:
            connection_type = node.get("connectionType", "connectedTo")
            emit(parent_name, connection_type, name)

        _emit_path_data(name, node)

        for assoc in node.get("associatedResources", []):
            assoc_name = assoc.get("name") or assoc.get("resourceId")
            if assoc_name:
                emit(name, "associatedWith", assoc_name)
                _emit_path_data(assoc_name, assoc)

        for child in node.get("childResources", []):
            traverse(child, parent_name=name)

    inner = data.get("data", data)
    # Handle double-nested: {"data": {"data": {"deployments": [...]}}}
    if isinstance(inner, dict) and "data" in inner and "deployments" not in inner:
        inner = inner["data"]
    artifact = inner.get("artifactName", "")
    if artifact:
        triples.append(f"# ARTIFACT: {artifact}")

    for deployment in inner.get("deployments", []):
        cloud = deployment.get("cloudProvider", "")
        account = deployment.get("cloudAccountName", "")
        graph = deployment.get("graph")
        if graph:
            root_name = graph.get("name")
            if root_name:
                if cloud:
                    emit(root_name, "cloudProvider", cloud)
                if account:
                    emit(root_name, "cloudAccountName", account)
            traverse(graph)

    return "\n".join(triples)


# ── Format 2: Blast radius (data.resources[] with depth/path/connectionType) ──

def _blast_radius_to_triples(data: dict, max_depth: int = 1) -> str:
    inner = data.get("data", data)
    triples = []
    seen = set()

    cloud = inner.get("cloudProvider", "")
    account = inner.get("cloudAccountName", "")
    resources = [r for r in inner.get("resources", []) if r.get("depth", 0) <= max_depth]

    def emit(subject, predicate, obj):
        triple = f"{subject} | {predicate} | {obj}"
        if triple not in seen:
            seen.add(triple)
            triples.append(triple)

    def _emit_id_data(name: str, raw_id: str):
        if not raw_id:
            return
        try:
            decoded = base64.b64decode(raw_id).decode("utf-8")
            rest = decoded.split(":", 1)[1] if ":" in decoded else decoded
            if rest.startswith("arn:"):
                emit(name, "arn", rest)
                parts = rest.split(":")
                if len(parts) >= 4 and parts[3]:
                    emit(name, "region", parts[3])
                if len(parts) >= 5 and parts[4]:
                    emit(name, "accountId", parts[4])
                if len(parts) >= 6:
                    segment = parts[5]
                    physical = segment.split("/")[-1] if "/" in segment else segment
                    if physical and physical != name:
                        emit(name, "resourceId", physical)
        except Exception:
            logger.debug("Best-effort triple enrichment skipped", exc_info=True)

    # Build id → name map for path resolution
    id_to_name = {}
    for entry in resources:
        r = entry.get("resource", {})
        rid = r.get("id")
        name = r.get("name") or r.get("resourceId")
        if rid and name:
            id_to_name[rid] = name

    start_id = inner.get("startResourceId", "")
    start_name = id_to_name.get(start_id, "")
    if start_name:
        triples.append(f"# BLAST RADIUS ROOT: {start_name}")

    for entry in resources:
        r = entry.get("resource", {})
        name = r.get("name") or r.get("resourceId")
        resource_type = r.get("resourceType", "")
        depth = entry.get("depth", 0)
        path = entry.get("path", [])
        connection_type = entry.get("connectionType", "")

        if not name:
            continue

        comment = f"\n# {resource_type.upper()}: {name} (depth={depth})"
        if comment not in seen:
            seen.add(comment)
            triples.append(comment)

        emit(name, "type", resource_type)
        if cloud:
            emit(name, "cloudProvider", cloud)
        if account:
            emit(name, "cloudAccountName", account)

        _emit_id_data(name, r.get("id", ""))

        # Link to parent via path
        if len(path) >= 2:
            parent_id = path[-2]
            parent_name = id_to_name.get(parent_id)
            if parent_name and connection_type:
                emit(parent_name, connection_type, name)

    return "\n".join(triples)


# ── Format detection ──────────────────────────────────────────────────────────

def _detect_format(data: dict) -> str:
    inner = data.get("data")
    if isinstance(inner, dict):
        check = inner.get("data", inner)
        if "deployments" in check:
            return "networkmap"
        if "resources" in inner and "startResourceId" in inner:
            return "blast_radius"
    return "networkmap"


# ── API envelope unwrapper ────────────────────────────────────────────────────

def _unwrap_envelope(data: dict) -> dict:
    """Strip the API response envelope {data, message, success} leaving only the inner payload."""
    if "success" in data and "message" in data and "data" in data:
        return data["data"]
    return data


# ── Public API ────────────────────────────────────────────────────────────────

def auto_to_triples(json_str: str) -> str:
    """Auto-detect format from a JSON string and convert to triples.
    Returns the original string unchanged if it is not valid JSON.
    """
    try:
        data = json.loads(json_str)
        if not isinstance(data, dict):
            return json_str
    except (json.JSONDecodeError, TypeError):
        logger.debug("Input is not a JSON object; returning it unchanged")
        return json_str

    data = _unwrap_envelope(data)

    fmt = _detect_format(data)
    if fmt == "blast_radius":
        return _blast_radius_to_triples(data, max_depth=1)
    return _networkmap_to_triples(data)


# ── Finding helpers ───────────────────────────────────────────────────────────

def process_file_path(file_path: str) -> str:
    """Strip the scanResult prefix from a file path returned by the scanner."""
    file_path = os.path.normpath(file_path)
    pattern = r"^/tools/scanResult/unzipped-\d+/"
    return re.sub(pattern, "", file_path)


def finding_to_triples(rule: str, rule_message: str, file_path: str, line_no) -> str:
    """Convert a vulnerability finding to subject | predicate | object triples."""
    triples = []
    fields = {
        "rule":         rule,
        "rule_message": rule_message,
        "file_path":    file_path,
        "line_no":      str(line_no) if line_no is not None else "",
    }
    for predicate, obj in fields.items():
        if obj:
            triples.append(f"finding | {predicate} | {obj}")
    return "\n".join(triples)
