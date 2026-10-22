from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import requests
from pydantic import BaseModel

from ai_guardian_remediation.config import settings

logger = logging.getLogger(__name__)


class CspmMcpClientError(Exception):
    """Raised when the CSPM MCP service returns an error or cannot be reached."""

    def __init__(
        self,
        message: str,
        *,
        status_code: Optional[int] = None,
        response_body: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.response_body = response_body


# ─── Query params─────────────────────────────────────────

@dataclass
class GetNetworkMapParams:
    """Either sha or name (+ optional tag) must be provided."""
    name: Optional[str] = None
    tag: Optional[str] = None
    sha: Optional[str] = None

    def to_query(self) -> Dict[str, str]:
        if self.sha:
            return {"sha": self.sha}
        if not self.name:
            raise ValueError("either sha or name must be provided")
        q: Dict[str, str] = {"name": self.name}
        if self.tag:
            q["tag"] = self.tag
        return q



@dataclass
class GetCSPMResourceBlastRadiusParams:
    id: Optional[str] = None
    maxDepth: Optional[int] = None
    cloudProvider: Optional[str] = None
    cloudAccountName: Optional[str] = None
    resourceType: Optional[str] = None

    def to_query(self) -> Dict[str, str]:
        q: Dict[str, str] = {}
        if self.id:
            q["id"] = self.id
        if self.maxDepth and self.maxDepth > 0:
            q["maxDepth"] = str(self.maxDepth)
        if self.cloudProvider:
            q["cloudProvider"] = self.cloudProvider
        if self.cloudAccountName:
            q["cloudAccountName"] = self.cloudAccountName
        if self.resourceType:
            q["resourceType"] = self.resourceType
        return q


# ─── Response models ───────────────────────────

class NetworkMapGraph(BaseModel):
    id: Optional[str] = None
    name: str
    resourceType: str
    path: List[str]
    connectionType: Optional[str] = None
    childResources: List["NetworkMapGraph"] = []
    associatedResources: List["NetworkMapGraph"] = []


class NetworkMapDeploymentInfo(BaseModel):
    deploymentId: str
    cloudProvider: str
    cloudAccountName: str
    graph: NetworkMapGraph


class NetworkMapData(BaseModel):
    artifactName: str
    artifactTag: str
    artifactSha: str
    deployments: List[NetworkMapDeploymentInfo]


class NetworkMapResponse(BaseModel):
    data: NetworkMapData



class BlastRadiusResource(BaseModel):
    id: str
    name: str
    resourceType: str
    networkResourceType: str


class BlastRadiusResourceEdge(BaseModel):
    resource: BlastRadiusResource
    depth: int
    path: List[str]
    connectionType: Optional[str] = None


class BlastRadiusData(BaseModel):
    startResourceId: str
    cloudProvider: str
    cloudAccountName: str
    maxDepth: int
    resources: List[BlastRadiusResourceEdge]
    totalFindings: int


class BlastRadiusResponse(BaseModel):
    data: BlastRadiusData


# ─── Client ─────────────────────────────────────────────────────────────────

class CspmMcpClient:
    def __init__(
        self,
        base_url: Optional[str] = None,
        timeout_seconds: Optional[int] = None,
        session: Optional[requests.Session] = None,
    ) -> None:
        self._base_url = (base_url or settings.CSPM_MCP_BASE_URL).rstrip("/")
        self._timeout = timeout_seconds or settings.CSPM_MCP_TIMEOUT_SECONDS
        self._session = session or requests.Session()
        self._session.headers.update({
            "Accept": "application/json",
            "Content-Type": "application/json",
        })

    def _get(self, path: str, query: Dict[str, str]) -> Dict[str, Any]:
        url = f"{self._base_url}{path}"
        started = time.monotonic()

        def call_fields(outcome: str, status=None) -> dict:
            return {
                "provider": "cspm_mcp",
                "method": "GET",
                "outcome": outcome,
                "status": status,
                "duration_ms": int((time.monotonic() - started) * 1000),
            }

        try:
            response = self._session.get(url, params=query, timeout=self._timeout)
        except requests.RequestException as exc:
            logger.error(
                "CSPM MCP API call failed: GET %s - %s", path, exc,
                extra=call_fields("failure"),
            )
            raise CspmMcpClientError(f"failed to call CSPM MCP at {url}: {exc}") from exc

        if not (200 <= response.status_code < 300):
            body = response.text
            logger.error(
                "CSPM MCP API call failed: GET %s status=%s body=%s",
                path, response.status_code, body,
                extra=call_fields("failure", response.status_code),
            )
            raise CspmMcpClientError(
                f"CSPM MCP request failed: status {response.status_code}",
                status_code=response.status_code,
                response_body=body,
            )
        try:
            data = response.json()
            logger.info(
                "CSPM MCP API call success: GET %s", path,
                extra=call_fields("success", response.status_code),
            )
            return data
        except ValueError as exc:
            logger.error(
                "CSPM MCP API call failed: GET %s - parse error: %s", path, exc,
                extra=call_fields("failure", response.status_code),
            )
            raise CspmMcpClientError(
                f"failed to parse JSON from {url}: {exc}",
                status_code=response.status_code,
                response_body=response.text,
            ) from exc

    def get_network_map(self, params: GetNetworkMapParams) -> NetworkMapResponse:
        """GET /api/v1/networkmap?sha=... or ?name=...&tag=..."""
        return NetworkMapResponse.model_validate(self._get("/api/v1/networkmap", params.to_query()))

    def get_cspm_resource_blast_radius(self, params: GetCSPMResourceBlastRadiusParams) -> BlastRadiusResponse:
        """GET /api/v1/cspm/resources/blast-radius"""
        return BlastRadiusResponse.model_validate(
            self._get("/api/v1/cspm/resources/blast-radius", params.to_query())
        )
