# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""IEC 62443-4-2 Security Level Capability scoring algorithm.

Computes a modified SL-C (Security Level Capability) score from TechFacts
validation results. The SL-C is attestation-based (not lab-certified).

Algorithm:
  1. Group checker results by Foundational Requirement (FR1-FR7).
  2. For each FR, the SL-C = minimum SL achieved across all CRs in that FR.
  3. Overall SL-C = minimum SL-C across all 7 FRs.
  4. Limiting factor = FR with the lowest SL-C.
"""

from __future__ import annotations

from techfacts.models.sl_capability import (
    FR_NAMES,
    FRScore,
    IEC62443SLScore,
    SLConfidence,
)
from techfacts.validation.engine import CheckResult, ControlCheckResult, ValidationResult


def compute_sl_capability(
    validation_result: ValidationResult,
) -> IEC62443SLScore:
    """
    Compute IEC 62443 SL-C from TechFacts validation results.

    Args:
        validation_result: ValidationResult from the IEC62443 baseline engine run.

    Returns:
        IEC62443SLScore with per-FR and overall SL-C scores.

    Example:
        >>> from techfacts.scoring.sl_capability import compute_sl_capability
        >>> sl_score = compute_sl_capability(validation_result)
        >>> print(f"Overall SL-C: SL {sl_score.overall_sl}")
        >>> for fr_id, fr in sl_score.per_fr.items():
        ...     print(f"  {fr_id}: SL {fr.sl_achieved} ({fr.fr_name})")
    """
    # Group results by FR
    fr_results: dict[str, list[ControlCheckResult]] = {}
    for result in validation_result.check_results:
        fr_id = result.details.get("fr", "UNKNOWN")
        if fr_id not in fr_results:
            fr_results[fr_id] = []
        fr_results[fr_id].append(result)

    # Compute per-FR scores
    per_fr: dict[str, FRScore] = {}
    total_crs = 0
    passed_crs = 0

    for fr_id in sorted(FR_NAMES.keys()):
        results = fr_results.get(fr_id, [])
        total_crs += len(results)

        if not results:
            # No CRs evaluated for this FR
            per_fr[fr_id] = FRScore(
                fr_id=fr_id,
                fr_name=FR_NAMES[fr_id],
                sl_achieved=0,
                cr_results=[],
                confidence=SLConfidence.NOT_ASSESSED,
                gap_to_next=f"No data available. Provide security profile data for {FR_NAMES[fr_id]}.",
            )
            continue

        # SL for each CR in this FR
        cr_details = []
        for r in results:
            cr_sl = r.details.get("sl_achieved", 0)
            cr_id = r.details.get("cr", "unknown")
            cr_details.append(
                {
                    "cr": cr_id,
                    "sl_achieved": cr_sl,
                    "status": r.status.value,
                    "evidence": r.details.get("evidence", []),
                    "missing": r.details.get("missing", []),
                    "message": r.message,
                }
            )
            if cr_sl > 0:
                passed_crs += 1

        # FR SL-C = minimum SL across all CRs in this FR
        cr_sls = [r.details.get("sl_achieved", 0) for r in results]
        fr_sl = min(cr_sls) if cr_sls else 0

        # Determine confidence based on check statuses
        has_manual = any(r.status == CheckResult.MANUAL for r in results)
        has_error = any(r.status == CheckResult.ERROR for r in results)
        if has_error:
            confidence = SLConfidence.NOT_ASSESSED
        elif has_manual:
            confidence = SLConfidence.ATTESTED
        else:
            confidence = SLConfidence.VERIFIED

        # Gap analysis: what's needed for the next SL?
        gap = _compute_gap(fr_id, fr_sl, cr_details)

        per_fr[fr_id] = FRScore(
            fr_id=fr_id,
            fr_name=FR_NAMES[fr_id],
            sl_achieved=fr_sl,
            cr_results=cr_details,
            confidence=confidence,
            gap_to_next=gap,
        )

    # Overall SL-C = minimum across all FRs
    fr_sls = [fr.sl_achieved for fr in per_fr.values()]
    overall_sl = min(fr_sls) if fr_sls else 0

    # Limiting factor
    limiting_fr = None
    if per_fr:
        limiting_fr = min(per_fr, key=lambda k: per_fr[k].sl_achieved)

    # Overall confidence = lowest confidence across FRs
    confidence_order = {
        SLConfidence.NOT_ASSESSED: 0,
        SLConfidence.ATTESTED: 1,
        SLConfidence.VERIFIED: 2,
    }
    overall_confidence = min(
        (fr.confidence for fr in per_fr.values()),
        key=lambda c: confidence_order.get(c, 0),
    )

    return IEC62443SLScore(
        overall_sl=overall_sl,
        per_fr=per_fr,
        limiting_factor=limiting_fr,
        overall_confidence=overall_confidence,
        total_crs_evaluated=total_crs,
        total_crs_passed=passed_crs,
    )


def _compute_gap(fr_id: str, current_sl: int, cr_details: list[dict]) -> str | None:
    """Generate gap description for reaching the next SL.

    Uses per-CR ``missing`` lists (emitted by checkers) to produce
    actionable guidance instead of generic "improve CRx.y" text.
    """
    if current_sl >= 4:
        return None  # Already at max

    target_sl = current_sl + 1

    # Find CRs that are below the target SL
    blocking_crs = [cr for cr in cr_details if cr.get("sl_achieved", 0) < target_sl]

    if not blocking_crs:
        return None

    gap_items = []
    for cr in blocking_crs:
        cr_id = cr.get("cr", "unknown")
        cr_missing = cr.get("missing", [])
        if cr_missing:
            # Use the first missing item — it's the blocker for the next SL
            gap_items.append(f"{cr_id}: {cr_missing[0]}")
        else:
            cr_sl = cr.get("sl_achieved", 0)
            gap_items.append(f"{cr_id} (currently SL {cr_sl})")

    fr_name = FR_NAMES.get(fr_id, fr_id)
    return f"To reach SL {target_sl} for {fr_name}: " + "; ".join(gap_items)


def format_sl_report(sl_score: IEC62443SLScore) -> str:
    """
    Format SL-C score as a human-readable text report.

    Args:
        sl_score: Computed IEC62443SLScore

    Returns:
        Formatted multi-line string report
    """
    lines = [
        "=" * 56,
        "  IEC 62443-4-2 SL Capability Assessment",
        f"  Overall SL-C: SL {sl_score.overall_sl}",
        f"  Confidence: {sl_score.overall_confidence.value}",
        f"  Assessment: {sl_score.assessment_type}",
        "=" * 56,
    ]

    bar_chars = {
        0: "░░░░░░░░░░",
        1: "██░░░░░░░░",
        2: "████░░░░░░",
        3: "██████░░░░",
        4: "████████░░",
    }

    for fr_id in sorted(sl_score.per_fr.keys()):
        fr = sl_score.per_fr[fr_id]
        bar = bar_chars.get(fr.sl_achieved, "??????????")
        conf_tag = f" [{fr.confidence.value}]" if fr.confidence != SLConfidence.VERIFIED else ""
        lines.append(f"  {fr_id} ({fr.fr_name[:30]:<30}) {bar} SL {fr.sl_achieved}{conf_tag}")

    lines.append("-" * 56)

    if sl_score.limiting_factor and sl_score.limiting_factor in sl_score.per_fr:
        lf = sl_score.per_fr[sl_score.limiting_factor]
        lines.append(f"  Limiting Factor: {lf.fr_id} ({lf.fr_name})")
        if lf.gap_to_next:
            lines.append(f"  Gap: {lf.gap_to_next}")

    lines.append(
        f"  CRs Evaluated: {sl_score.total_crs_evaluated}, Passed: {sl_score.total_crs_passed}"
    )
    lines.append("=" * 56)

    return "\n".join(lines)
