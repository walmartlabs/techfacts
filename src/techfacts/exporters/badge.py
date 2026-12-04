# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
TechFacts Compliance Badge Generator

Generates shields.io-style badges for:
- Overall compliance scores
- Baseline-specific compliance
- Vulnerability counts
- Certificate status

Output formats:
- SVG (for web, README.md)
- PNG (for PDFs, presentations)
- Multiple sizes (small, medium, large)

Usage:
    tf export badge artifact.json --baseline TF_CORE_V1 --format svg
    tf export badge artifact.json --format png --size large --output badge.png
"""

import json
from datetime import timedelta
from html import escape
from pathlib import Path
from typing import Literal

from rich.console import Console

from techfacts.exporters.artifact_facts import certificate_status, vulnerability_counts

console = Console()


class BadgeGenerator:
    """Generate compliance badges in shields.io style."""

    # Color schemes based on compliance score
    COLORS = {
        "excellent": "#44cc11",  # Green (90%+)
        "good": "#97ca00",  # Yellow-green (70-89%)
        "fair": "#dfb317",  # Yellow (50-69%)
        "poor": "#fe7d37",  # Orange (30-49%)
        "critical": "#e05d44",  # Red (<30%)
        "unknown": "#9f9f9f",  # Grey: the artifact carries no data
    }

    # Badge templates
    SVG_TEMPLATE = """<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="{width}" height="20">
  <linearGradient id="b" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="a">
    <rect width="{width}" height="20" rx="3" fill="#fff"/>
  </clipPath>
  <g clip-path="url(#a)">
    <path fill="#555" d="M0 0h{label_width}v20H0z"/>
    <path fill="{color}" d="M{label_width} 0h{value_width}v20H{label_width}z"/>
    <path fill="url(#b)" d="M0 0h{width}v20H0z"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="DejaVu Sans,Verdana,Geneva,sans-serif" font-size="110">
    <text x="{label_x}" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)" textLength="{label_text_length}">{label}</text>
    <text x="{label_x}" y="140" transform="scale(.1)" textLength="{label_text_length}">{label}</text>
    <text x="{value_x}" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)" textLength="{value_text_length}">{value}</text>
    <text x="{value_x}" y="140" transform="scale(.1)" textLength="{value_text_length}">{value}</text>
  </g>
</svg>"""

    def __init__(self, artifact_path: Path):
        """Initialize badge generator with artifact.

        Args:
            artifact_path: Path to TechFacts artifact JSON
        """
        self.artifact_path = artifact_path
        with open(artifact_path) as f:
            self.artifact = json.load(f)

    def generate_compliance_badge(
        self,
        baseline_id: str | None = None,
        format: Literal["svg", "png"] = "svg",
        size: Literal["small", "medium", "large"] = "medium",
    ) -> str | bytes:
        """Generate compliance badge for artifact.

        Args:
            baseline_id: Specific baseline ID (e.g., 'TF_CORE_V1') or None for overall
            format: Output format ('svg' or 'png')
            size: Badge size (for PNG only)

        Returns:
            Badge content (SVG string or PNG bytes)
        """
        if baseline_id:
            score = self._get_baseline_compliance_score(baseline_id)
            label = baseline_id.replace("_", " ").title().replace(" V", " v")
        else:
            score = self._get_overall_compliance_score()
            label = "TechFacts Compliance"

        # Format score as percentage
        value = f"{score:.1f}%"

        # Determine color based on score
        color = self._get_color_for_score(score)

        # Generate SVG
        svg = self._create_svg_badge(label, value, color)

        if format == "svg":
            return svg
        else:
            # Convert to PNG (requires cairosvg)
            try:
                import cairosvg

                scale = {"small": 1.0, "medium": 1.5, "large": 2.0}[size]
                png_bytes: bytes = cairosvg.svg2png(bytestring=svg.encode("utf-8"), scale=scale)
                return png_bytes
            except ImportError:
                console.print(
                    "[yellow]Warning: cairosvg not installed. Install with: pip install cairosvg[/yellow]"
                )
                return svg

    def generate_vulnerability_badge(
        self,
        format: Literal["svg", "png"] = "svg",
        size: Literal["small", "medium", "large"] = "medium",
    ) -> str | bytes:
        """Generate vulnerability count badge.

        Args:
            format: Output format
            size: Badge size (for PNG only)

        Returns:
            Badge content
        """
        vuln_count = vulnerability_counts(self.artifact)

        label = "Vulnerabilities"
        if vuln_count is None:
            value = "Not reported"
            color = self.COLORS["unknown"]
        elif vuln_count["critical"] > 0:
            value = f"{vuln_count['critical']} Critical"
            color = self.COLORS["critical"]
        elif vuln_count["high"] > 0:
            value = f"{vuln_count['high']} High"
            color = self.COLORS["poor"]
        elif vuln_count["medium"] > 0:
            value = f"{vuln_count['medium']} Medium"
            color = self.COLORS["fair"]
        else:
            value = "None Critical"
            color = self.COLORS["excellent"]

        svg = self._create_svg_badge(label, value, color)

        if format == "svg":
            return svg
        else:
            try:
                import cairosvg

                scale = {"small": 1.0, "medium": 1.5, "large": 2.0}[size]
                png_bytes: bytes = cairosvg.svg2png(bytestring=svg.encode("utf-8"), scale=scale)
                return png_bytes
            except ImportError:
                return svg

    def generate_certificate_badge(
        self,
        format: Literal["svg", "png"] = "svg",
        size: Literal["small", "medium", "large"] = "medium",
    ) -> str | bytes:
        """Generate certificate status badge.

        Args:
            format: Output format
            size: Badge size

        Returns:
            Badge content
        """
        cert_status = certificate_status(self.artifact, expiring_within=timedelta(days=30))

        label = "Certificates"

        if cert_status is None:
            value = "None listed"
            color = self.COLORS["unknown"]
        elif cert_status["expired"] > 0:
            value = f"{cert_status['expired']} Expired"
            color = self.COLORS["critical"]
        elif cert_status["expiring_soon"] > 0:
            value = f"{cert_status['expiring_soon']} Expiring"
            color = self.COLORS["fair"]
        elif cert_status["undated"] > 0:
            value = f"{cert_status['undated']} Undated"
            color = self.COLORS["unknown"]
        elif cert_status["valid"] > 0:
            value = f"{cert_status['valid']} Valid"
            color = self.COLORS["excellent"]
        else:
            value = "None listed"
            color = self.COLORS["unknown"]

        svg = self._create_svg_badge(label, value, color)

        if format == "svg":
            return svg
        else:
            try:
                import cairosvg

                scale = {"small": 1.0, "medium": 1.5, "large": 2.0}[size]
                png_bytes: bytes = cairosvg.svg2png(bytestring=svg.encode("utf-8"), scale=scale)
                return png_bytes
            except ImportError:
                return svg

    def _create_svg_badge(self, label: str, value: str, color: str) -> str:
        """Create SVG badge with label and value.

        Args:
            label: Left side text (e.g., 'TechFacts Compliance')
            value: Right side text (e.g., '95.3%')
            color: Badge color (hex code)

        Returns:
            SVG string
        """
        # Calculate text widths (approximate, 6px per char)
        label_chars = len(label)
        value_chars = len(value)

        label_width = label_chars * 6 + 10
        value_width = value_chars * 6 + 10
        total_width = label_width + value_width

        # Calculate text positions (centered)
        label_x = (label_width * 10) // 2
        value_x = label_width * 10 + (value_width * 10) // 2

        # Text length for SVG (approximate)
        label_text_length = label_chars * 60
        value_text_length = value_chars * 60

        return self.SVG_TEMPLATE.format(
            width=total_width,
            label_width=label_width,
            value_width=value_width,
            color=color,
            label=escape(label),
            value=escape(value),
            label_x=label_x,
            value_x=value_x,
            label_text_length=label_text_length,
            value_text_length=value_text_length,
        )

    def _get_overall_compliance_score(self) -> float:
        """Calculate overall compliance score across all baselines.

        Returns:
            Compliance score (0-100)
        """
        scores = [score for _, score in self._baseline_scores() if isinstance(score, (int, float))]
        return sum(scores) / len(scores) if scores else 0.0

    def _baseline_scores(self) -> list[tuple[str, float]]:
        """(baseline ID, compliance %) pairs from every component's baseline_compliance.

        tf-generate computes these percentages from the validation results;
        an artifact without them reports 0.0 (unvalidated), not 100.
        """
        return [
            (baseline_id, score)
            for component in self.artifact.get("components", [])
            for baseline_id, score in (component.get("baseline_compliance") or {}).items()
        ]

    def _get_baseline_compliance_score(self, baseline_id: str) -> float:
        """Calculate compliance score for specific baseline.

        Args:
            baseline_id: Baseline ID (e.g., 'TF_CORE_V1')

        Returns:
            Compliance score (0-100)
        """
        scores = [
            score
            for bid, score in self._baseline_scores()
            if bid == baseline_id and isinstance(score, (int, float))
        ]
        return sum(scores) / len(scores) if scores else 0.0

    def _get_color_for_score(self, score: float) -> str:
        """Get color based on compliance score.

        Args:
            score: Compliance score (0-100)

        Returns:
            Hex color code
        """
        if score >= 90:
            return self.COLORS["excellent"]
        elif score >= 70:
            return self.COLORS["good"]
        elif score >= 50:
            return self.COLORS["fair"]
        elif score >= 30:
            return self.COLORS["poor"]
        else:
            return self.COLORS["critical"]
