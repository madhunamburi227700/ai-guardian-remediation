import hashlib
import logging
from enum import Enum
from fastapi import APIRouter, Query
from fastapi.responses import StreamingResponse
from fastapi.exceptions import HTTPException
from typing import Annotated, Any, Dict, List, Optional, Literal

from ai_guardian_remediation.services.v1.hbom_remediation import (
    HBOMRemediationService,
)
from pydantic import BaseModel, field_validator, model_validator

from ai_guardian_remediation.telemetry.run_context import bind_track_id

logger = logging.getLogger(__name__)


class ModeFix(str, Enum):
    generate = "generate"


class HBOMVulnerability(BaseModel):
    """One firmware CVE on the asset. SSD sends camelCase; we also accept the
    snake_case spelling so either serialization works."""

    cve_id: Optional[str] = None
    component: Optional[str] = None
    affected_version: Optional[str] = None
    severity: Optional[str] = None
    cvss_score: Optional[float] = None
    state: Optional[str] = None
    source: Optional[str] = None
    source_url: Optional[str] = None
    description: Optional[str] = None

    @model_validator(mode="before")
    @classmethod
    def accept_camel_case(cls, data):
        if not isinstance(data, dict):
            return data
        aliases = {
            "cveId": "cve_id",
            "affectedVersion": "affected_version",
            "cvssScore": "cvss_score",
            "sourceUrl": "source_url",
        }
        out = dict(data)
        for camel, snake in aliases.items():
            if camel in out and out.get(snake) is None:
                out[snake] = out[camel]
        return out


class HBOMFixRequest(BaseModel):
    # --- Tracking / ownership (shared with the other remediation agents) ---
    id: Optional[str] = None                       # remediation id (auto-generated if absent)
    # HBOM finding id. The asset the UI holds has no id of its own, so this is
    # optional — when absent it is derived deterministically from the asset's own
    # fields (see derive_ids), so the same device always yields the same id
    # across generate/followup and re-scans.
    vulnerability_id: Optional[str] = None
    team_id: str
    session_id: Optional[str] = None
    scan_id: str
    scan_type: Optional[str] = None
    # project_id/project_name are optional for HBOM: hardware devices are not tied
    # to a source project. When absent, the finding is stored with a null project
    # (the same path CSPM cloud findings use).
    project_id: Optional[str] = None
    project_name: Optional[str] = None
    severity: Optional[str] = None
    vulnerability_description: Optional[str] = None
    context_type: Optional[str] = None
    started_by: Optional[str] = None
    integrator_account_id: Optional[str] = None
    # HBOM scan config the finding came from — carried through so the remediation
    # history can link back to it for UI navigation. Returned as config_id /
    # config_name by the history API.
    config_id: Optional[str] = None
    config_name: Optional[str] = None

    # --- The four HBOM blocks the UI sends for component-wise remediation ---
    # They are passed through from the HBOM scan report (SSD forwards them raw):
    #   asset           — device identity (name, manufacturer, serialNumber, firmwareVersion, ...)
    #   asset_information — SNMP/product detail (productVersion, ipAddress, manufacturerLocation, ...)
    #   component_tree  — the nested component breakdown (chassis -> firmware/modules/ports, with
    #                     per-node vulnerability counts). Context for the agent.
    #   vulnerabilities — the CVEs for the component being remediated.
    # The inner keys stay in the report's camelCase; we read them as-is.
    asset: Optional[Dict[str, Any]] = None
    asset_information: Optional[Dict[str, Any]] = None
    component_tree: Optional[Any] = None

    # Flattened device identity. Optional — derived from `asset` (and the CVEs'
    # shared component) when the caller doesn't send them explicitly.
    asset_name: Optional[str] = None               # device model, e.g. "C9300-48P"
    device_description: Optional[str] = None       # "Cisco Catalyst 9300-48P"
    manufacturer: Optional[str] = None             # "Cisco Systems, Inc."
    component: Optional[str] = None       # "Cisco IOS XE 17.6.4"
    component_version: Optional[str] = None         # "17.6.4"
    serial_number: Optional[str] = None            # "FOC2447L0AB"

    # --- Firmware vulnerabilities to remediate ---
    vulnerabilities: List[HBOMVulnerability] = []

    # --- Conversation control ---
    message_type: Literal["start_generate", "followup"]
    user_message: Optional[str] = None
    user_email: Optional[str] = None

    @field_validator("session_id")
    def empty_string_to_none(cls, v):
        if v == "":
            return None
        return v

    @model_validator(mode="before")
    @classmethod
    def accept_camel_case_blocks(cls, data):
        """SSD/UI may send the blocks camelCase (assetInformation/componentTree);
        accept both spellings."""
        if not isinstance(data, dict):
            return data
        out = dict(data)
        for camel, snake in (("assetInformation", "asset_information"),
                             ("componentTree", "component_tree")):
            if camel in out and out.get(snake) is None:
                out[snake] = out[camel]
        return out

    @model_validator(mode="after")
    def derive_ids(self):
        """Fill the flattened device identity from the `asset` block and the CVEs,
        then derive a stable vulnerability_id when the UI didn't send one.

        The remediation unit is one firmware component on a device, so the id is
        keyed per component: the NON-CHANGING device identity (manufacturer +
        model + serial number) PLUS the firmware component name. This keeps two
        firmware components on the same device in distinct history rows, while a
        given component keeps a stable id across scans. component_version, scan_id
        and the CVE set all move over time and are deliberately excluded."""
        a = self.asset or {}
        # Derive the flattened fields from the asset block when not sent explicitly.
        if not self.asset_name:
            self.asset_name = a.get("name")
        if not self.device_description:
            self.device_description = a.get("description")
        if not self.manufacturer:
            self.manufacturer = a.get("manufacturer")
        if not self.component_version:
            self.component_version = a.get("firmwareVersion")
        if not self.serial_number:
            self.serial_number = a.get("serialNumber")
        # The component being remediated is identified by the CVEs' shared
        # `component` field (e.g. "Cisco IOS XE 17.6.4"); fall back to the asset
        # firmware version when the rows don't carry it.
        if not self.component:
            for v in self.vulnerabilities:
                if v.component:
                    self.component = v.component
                    break
            if not self.component and self.component_version:
                self.component = self.component_version

        if not self.asset_name:
            raise ValueError(
                "asset_name is required (send it directly, or an `asset` block with a `name`)"
            )

        if not self.vulnerability_id:
            # Identify the physical device by its serial number; fall back to the
            # IP address (from assetInformation) when the serial is missing, so two
            # distinct devices of the same model don't collapse onto one history row.
            device_id = (
                self.serial_number
                or (self.asset_information or {}).get("ipAddress")
                or ""
            )
            if not device_id:
                logger.warning(
                    "HBOM: no serial_number or ipAddress for model %r; the derived "
                    "vulnerability_id may collide across distinct devices of this model.",
                    self.asset_name,
                )
            key = "|".join(
                str(part)
                for part in (
                    self.manufacturer or "",
                    self.asset_name,
                    device_id,
                    self.component or "",
                )
            )
            digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
            self.vulnerability_id = f"hbom-{digest}"
        return self

    def vulnerability_dicts(self) -> List[dict]:
        """The firmware CVEs as plain dicts for the service/agent layer."""
        return [v.model_dump(exclude_none=True) for v in self.vulnerabilities]


router = APIRouter(prefix="/hbom-remediation", tags=["hbom-remediation"])


@router.post("/v1/fix")
async def fix_hbom_remediation(
    input: HBOMFixRequest, mode: Annotated[ModeFix, Query()]
):
    bind_track_id(input.vulnerability_id)
    logger.info(
        "Received request to remediate HBOM asset %s (%s %s) with %d firmware CVE(s)",
        input.asset_name,
        input.component,
        input.component_version,
        len(input.vulnerabilities),
    )

    try:
        service = HBOMRemediationService(
            asset_name=input.asset_name,
            device_description=input.device_description,
            manufacturer=input.manufacturer,
            component=input.component,
            component_version=input.component_version,
            serial_number=input.serial_number,
            asset_information=input.asset_information,
            component_tree=input.component_tree,
            vulnerabilities=input.vulnerability_dicts(),
            vulnerability_id=input.vulnerability_id,
            remediation_id=input.id,
            team_id=input.team_id,
            scan_id=input.scan_id,
            scan_type=input.scan_type,
            project_id=input.project_id,
            project_name=input.project_name,
            severity=input.severity,
            vulnerability_description=input.vulnerability_description,
            context_type=input.context_type,
            started_by=input.started_by,
            integrator_account_id=input.integrator_account_id,
            config_id=input.config_id,
            config_name=input.config_name,
        )

        # HBOM remediation is advisory-only — generate (and followup, which
        # resumes the same generate session) are the only modes. There is no
        # apply/PR phase.
        match mode:
            case ModeFix.generate:
                return StreamingResponse(
                    service.generate_fix(
                        session_id=input.session_id,
                        message_type=input.message_type,
                        user_message=input.user_message,
                    ),
                    media_type="text/event-stream",
                )
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Request failed")
        raise HTTPException(status_code=500, detail=str(e))
