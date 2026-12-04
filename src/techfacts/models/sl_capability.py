# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Pydantic models for IEC 62443 Security Level Capability scoring."""

from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class SLConfidence(str, Enum):
    """Confidence level for the SL-C assessment."""

    VERIFIED = "VERIFIED"  # Backed by passing baseline checker
    ATTESTED = "ATTESTED"  # Vendor self-declared, not independently verified
    NOT_ASSESSED = "NOT_ASSESSED"  # Insufficient data to evaluate


class FRScore(BaseModel):
    """Security Level score for a single Foundational Requirement."""

    fr_id: str = Field(..., description="Foundational Requirement ID (e.g., 'FR1')")
    fr_name: str = Field(
        ...,
        description="Human-readable FR name (e.g., 'Identification and Authentication Control')",
    )
    sl_achieved: int = Field(..., ge=0, le=4, description="Highest SL achieved for this FR (0-4)")
    cr_results: list[dict[str, Any]] = Field(
        default_factory=list, description="Per-CR results with sl_achieved, status, and evidence"
    )
    confidence: SLConfidence = Field(
        default=SLConfidence.ATTESTED, description="Confidence level for this FR assessment"
    )
    gap_to_next: str | None = Field(
        None, description="Description of what is needed to reach the next SL"
    )


# Human-readable names for the 7 Foundational Requirements
FR_NAMES = {
    "FR1": "Identification and Authentication Control",
    "FR2": "Use Control",
    "FR3": "System Integrity",
    "FR4": "Data Confidentiality",
    "FR5": "Restricted Data Flow",
    "FR6": "Timely Response to Events",
    "FR7": "Resource Availability",
}


class IEC62443SLScore(BaseModel):
    """Complete IEC 62443-4-2 Security Level Capability assessment."""

    standard: str = Field(default="IEC 62443-4-2:2019", description="Standard reference")
    assessment_type: str = Field(
        default="MODIFIED_SL_CAPABILITY",
        description="Assessment type (MODIFIED indicates attestation-based, not lab-certified)",
    )
    overall_sl: int = Field(
        ..., ge=0, le=4, description="Overall SL-C: minimum SL across all 7 FRs"
    )
    per_fr: dict[str, FRScore] = Field(..., description="Per-FR SL capability scores")
    limiting_factor: str | None = Field(
        None, description="FR ID that limits the overall SL-C (lowest scorer)"
    )
    overall_confidence: SLConfidence = Field(
        default=SLConfidence.ATTESTED,
        description="Overall confidence level (lowest across all FRs)",
    )
    assessed_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC), description="Timestamp of SL-C assessment"
    )
    total_crs_evaluated: int = Field(
        default=0, description="Total Component Requirements evaluated"
    )
    total_crs_passed: int = Field(default=0, description="Total CRs that achieved at least SL 1")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "standard": "IEC 62443-4-2:2019",
                "assessment_type": "MODIFIED_SL_CAPABILITY",
                "overall_sl": 2,
                "per_fr": {
                    "FR1": {
                        "fr_id": "FR1",
                        "fr_name": "Identification and Authentication Control",
                        "sl_achieved": 2,
                        "confidence": "ATTESTED",
                    }
                },
                "limiting_factor": "FR6",
                "overall_confidence": "ATTESTED",
            }
        }
    )
