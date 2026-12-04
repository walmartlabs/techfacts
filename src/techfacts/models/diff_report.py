# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""

Pydantic models for SBOM diff reports.

These models represent the results of comparing two TechFacts artifacts to detect:
- Added/removed/updated components
- Vulnerability changes (new CVEs, fixed CVEs)
- Risk assessment for OTA updates
"""

from datetime import UTC, datetime
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, SerializationInfo, field_serializer


class DiffType(str, Enum):
    """Type of change detected in diff."""

    ADDED = "added"
    REMOVED = "removed"
    UPDATED = "updated"
    UNCHANGED = "unchanged"


class RiskLevel(str, Enum):
    """Risk level for OTA update based on diff analysis."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ComponentDiff(BaseModel):
    """Represents a component that changed between versions."""

    name: str = Field(..., description="Component name")
    diff_type: DiffType = Field(..., description="Type of change")
    old_version: str | None = Field(None, description="Previous version (if updated/removed)")
    new_version: str | None = Field(None, description="New version (if updated/added)")
    component_type: str | None = Field(None, description="Component type (OS, APP, FIRMWARE)")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "name": "openssl",
                "diff_type": "updated",
                "old_version": "1.1.1k",
                "new_version": "3.0.0",
                "component_type": "APPLICATION",
            }
        }
    )


class VulnerabilityDiff(BaseModel):
    """Represents a vulnerability change between versions."""

    cve_id: str = Field(..., description="CVE identifier")
    component_name: str = Field(..., description="Affected component")
    diff_type: DiffType = Field(..., description="added (new CVE) or removed (fixed CVE)")
    severity: str | None = Field(None, description="CVSS severity (CRITICAL, HIGH, MEDIUM, LOW)")
    is_kev: bool = Field(False, description="Is this in CISA KEV catalog?")
    cvss_score: float | None = Field(None, description="CVSS base score")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "cve_id": "CVE-2024-1234",
                "component_name": "openssl",
                "diff_type": "removed",
                "severity": "HIGH",
                "is_kev": False,
                "cvss_score": 7.5,
            }
        }
    )


class DiffSummary(BaseModel):
    """Statistical summary of diff analysis."""

    total_components_baseline: int = Field(..., description="Total components in baseline")
    total_components_updated: int = Field(..., description="Total components in updated artifact")
    added_count: int = Field(0, description="Number of added components")
    removed_count: int = Field(0, description="Number of removed components")
    updated_count: int = Field(0, description="Number of updated components")
    unchanged_count: int = Field(0, description="Number of unchanged components")

    new_vulnerabilities: int = Field(0, description="New CVEs introduced")
    fixed_vulnerabilities: int = Field(0, description="CVEs fixed")
    new_kev_vulnerabilities: int = Field(0, description="New KEV vulnerabilities (CRITICAL)")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "total_components_baseline": 150,
                "total_components_updated": 152,
                "added_count": 5,
                "removed_count": 3,
                "updated_count": 12,
                "unchanged_count": 135,
                "new_vulnerabilities": 2,
                "fixed_vulnerabilities": 8,
                "new_kev_vulnerabilities": 0,
            }
        }
    )


class DiffReport(BaseModel):
    """
    Complete SBOM diff report comparing two TechFacts artifacts.

    Used for OTA update validation to assess security impact of firmware updates.
    """

    baseline_artifact: str = Field(..., description="Path/name of baseline artifact")
    updated_artifact: str = Field(..., description="Path/name of updated artifact")

    baseline_version: str = Field(..., description="Baseline product version")
    updated_version: str = Field(..., description="Updated product version")

    comparison_timestamp: datetime = Field(
        default_factory=lambda: datetime.now(UTC), description="When the diff was generated"
    )

    summary: DiffSummary = Field(..., description="Statistical summary of changes")

    added_components: list[ComponentDiff] = Field(
        default_factory=list, description="Components added in updated version"
    )

    removed_components: list[ComponentDiff] = Field(
        default_factory=list, description="Components removed in updated version"
    )

    updated_components: list[ComponentDiff] = Field(
        default_factory=list, description="Components with version changes"
    )

    vulnerability_changes: list[VulnerabilityDiff] = Field(
        default_factory=list, description="CVE changes (added/fixed)"
    )

    risk_level: RiskLevel = Field(..., description="Overall risk assessment for update")
    risk_rationale: str = Field(..., description="Explanation of risk level")

    recommendations: list[str] = Field(
        default_factory=list, description="Actionable recommendations for update deployment"
    )

    @field_serializer("comparison_timestamp")
    def serialize_timestamp(self, value: datetime, _info: SerializationInfo) -> str:
        """Serialize datetime to ISO format string for JSON compatibility."""
        return value.isoformat()

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "baseline_artifact": "product-v1.0.0-artifact.json",
                "updated_artifact": "product-v1.1.0-artifact.json",
                "baseline_version": "1.0.0",
                "updated_version": "1.1.0",
                "comparison_timestamp": "2026-01-20T10:30:00Z",
                "summary": {
                    "total_components_baseline": 150,
                    "total_components_updated": 152,
                    "added_count": 5,
                    "removed_count": 3,
                    "updated_count": 12,
                    "unchanged_count": 135,
                    "new_vulnerabilities": 0,
                    "fixed_vulnerabilities": 8,
                    "new_kev_vulnerabilities": 0,
                },
                "risk_level": "LOW",
                "risk_rationale": "No new KEV vulnerabilities, 8 CVEs fixed",
                "recommendations": [
                    "✓ Safe to deploy - security posture improved",
                    "Monitor openssl upgrade from 1.1.1k → 3.0.0 for compatibility",
                ],
            }
        }
    )


class DiffReportCollection(BaseModel):
    """
    Collection of diff reports for tracking update history.

    Useful for regulatory compliance and audit trails.
    """

    product_name: str = Field(..., description="Product being tracked")
    reports: list[DiffReport] = Field(
        default_factory=list, description="Chronological diff reports"
    )

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "product_name": "Industrial IoT Gateway",
                "reports": [
                    {"baseline_version": "1.0.0", "updated_version": "1.1.0"},
                    {"baseline_version": "1.1.0", "updated_version": "1.2.0"},
                ],
            }
        }
    )
