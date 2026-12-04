# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

#!/usr/bin/env python3
"""
Batch TechFacts Artifact Generation & Validation

Tests all auto-generated vendor templates against their corresponding SBOMs.
Generates comprehensive comparison matrix showing TechFacts value across products.
"""

import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from techfacts.baselines.registry import BaselineRegistry
from techfacts.bom.types import BomFile
from techfacts.models.artifact import (
    Component,
    Meta,
    ProductIdentity,
    SecurityProfiles,
    TechFactsArtifact,
    VendorGovernance,
)
from techfacts.validation.checkers.iot_core import (
    UpdateMechanismChecker,
    VulnerabilityDisclosureChecker,
)
from techfacts.validation.checkers.network_intent import (
    DocumentedBusinessPurposeChecker,
    ExplicitIngressDeclarationChecker,
    NoAnySourceManagementChecker,
    NoWildcardEgressChecker,
    ProtocolValidityChecker,
)
from techfacts.validation.engine import ValidationEngine
from techfacts.validation.file_loaders import build_inventory_from_multiple_boms


def _register_checkers_for_baseline(
    engine, baseline, baseline_id: str, vendor_template: dict[str, Any]
):
    """Register appropriate checkers for the baseline."""
    controls = baseline.get_all_controls()

    # IoT Core checkers
    iot_checkers = {
        "TF-CORE-007": UpdateMechanismChecker,
        "TF-CORE-009": VulnerabilityDisclosureChecker,
    }

    # Register IoT checkers
    for control_id, checker_class in iot_checkers.items():
        if control_id in controls:
            engine.register_checker(control_id, checker_class(controls[control_id]))

    # Register network intent checkers
    if baseline_id == "TF_NETWORK_INTENT_V1":
        net_checker_classes = {
            "TF-NET-001": ExplicitIngressDeclarationChecker,
            "TF-NET-002": NoAnySourceManagementChecker,
            "TF-NET-003": NoWildcardEgressChecker,
            "TF-NET-004": DocumentedBusinessPurposeChecker,
            "TF-NET-005": ProtocolValidityChecker,
        }

        # Inject vendor template data into control params
        network_intent = vendor_template.get("network_intent", {})
        for control_id, checker_class in net_checker_classes.items():
            if control_id in controls:
                control = controls[control_id]
                control.params["declared_ingress_rules"] = network_intent.get("ingress_rules", [])
                control.params["declared_egress_rules"] = network_intent.get("egress_rules", [])
                engine.register_checker(control_id, checker_class(control))


def validate_product(
    product_name: str,
    template_path: Path,
    sbom_path: Path,
    vex_path: Path = None,
    baseline_ids: list[str] = None,
) -> dict[str, Any]:
    """Validate a single product and return results."""

    if baseline_ids is None:
        baseline_ids = ["TF_IOT_CORE_V1", "TF_NETWORK_INTENT_V1"]

    print(f"\n{'─' * 80}")
    print(f"Validating: {product_name}")
    print(f"{'─' * 80}")

    result = {
        "product_name": product_name,
        "template_path": str(template_path),
        "sbom_path": str(sbom_path),
        "vex_path": str(vex_path) if vex_path else None,
        "baselines_tested": baseline_ids,
        "success": False,
        "error": None,
        "validation_results": {},
        "artifact_path": None,
        "metadata": {},
    }

    try:
        # Load vendor template
        print("📄 Loading vendor template...")
        with open(template_path) as f:
            vendor_template = json.load(f)

        product_id = vendor_template["product_identity"]
        print(f"   ✓ {product_id['vendor']} {product_id['product_name']} v{product_id['version']}")

        # Build inventory from BOMs
        print("📊 Building SystemInventory from BOMs...")

        # Build BOM files list
        bom_files: list[BomFile] = [
            {"path": str(sbom_path), "type": None}  # Auto-detect type
        ]

        # Add VEX if present
        if vex_path and vex_path.exists():
            bom_files.append({"path": str(vex_path), "type": "VEX"})

        inventory = build_inventory_from_multiple_boms(
            bom_files=bom_files, vendor_template=vendor_template
        )

        # Extract component count from SBOM summary
        component_count = 0
        if inventory.sbom_summary:
            component_count = inventory.sbom_summary.get("total_components", 0)

        print(f"   ✓ SBOM: {inventory.sbom_format}, Components: {component_count}")
        if inventory.bom_types:
            print(f"   ✓ BOM Types Detected: {', '.join(inventory.bom_types)}")
        if vex_path and vex_path.exists():
            print(f"   ✓ VEX: {len(inventory.vex_statements)} statements")

        result["metadata"]["sbom_format"] = inventory.sbom_format
        result["metadata"]["sbom_components"] = component_count
        result["metadata"]["bom_types"] = inventory.bom_types
        result["metadata"]["vex_statements"] = len(inventory.vex_statements)

        # Validate against baselines
        print("🔒 Validating against baselines...")
        registry = BaselineRegistry()
        baseline_results = {}

        for baseline_id in baseline_ids:
            print(f"\n   → {baseline_id}")
            baseline = registry.get_baseline(baseline_id)
            engine = ValidationEngine(baseline)

            # Register checkers for this baseline
            _register_checkers_for_baseline(engine, baseline, baseline_id, vendor_template)

            validation_result = engine.validate(inventory)

            print(f"      Controls: {validation_result.total_controls}")
            print(
                f"      Passed: {validation_result.passed} | Failed: {validation_result.failed} | Manual: {validation_result.manual}"
            )
            print(f"      Compliance: {validation_result.compliance_percentage:.1f}%")

            baseline_results[baseline_id] = {
                "baseline_name": baseline.name,
                "total_controls": validation_result.total_controls,
                "passed": validation_result.passed,
                "failed": validation_result.failed,
                "manual": validation_result.manual,
                "errors": validation_result.errors,
                "compliance_percentage": validation_result.compliance_percentage,
                "deviations": len(validation_result.get_deviations()),
            }

        result["validation_results"] = baseline_results

        # Calculate aggregate metrics
        total_controls = sum(r["total_controls"] for r in baseline_results.values())
        total_passed = sum(r["passed"] for r in baseline_results.values())
        total_failed = sum(r["failed"] for r in baseline_results.values())
        total_manual = sum(r["manual"] for r in baseline_results.values())
        total_deviations = sum(r["deviations"] for r in baseline_results.values())

        aggregate_compliance = (total_passed / total_controls * 100) if total_controls > 0 else 0.0

        result["metadata"]["aggregate_compliance"] = aggregate_compliance
        result["metadata"]["total_controls"] = total_controls
        result["metadata"]["total_passed"] = total_passed
        result["metadata"]["total_failed"] = total_failed
        result["metadata"]["total_manual"] = total_manual
        result["metadata"]["total_deviations"] = total_deviations

        # Create minimal artifact (optional - just for testing)
        print("\n📦 Creating TechFacts artifact...")
        product_identity = ProductIdentity(**vendor_template["product_identity"])
        vendor_governance = VendorGovernance(**vendor_template["vendor_governance"])

        component = Component(
            name=product_identity.product_name,
            version=product_identity.version,
            type="APPLICATION",
            inheritance=list(baseline_ids),
            security_profiles=SecurityProfiles(),
            deviations=[],
            subcomponents=[],
        )

        artifact = TechFactsArtifact(
            schema_="https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json",
            meta=Meta(
                assurance_level="SELF_ATTESTED",
                baseline_standards=baseline_ids,
                source_image=vendor_template.get("_metadata", {}).get("generated_from_sbom", ""),
            ),
            product_identity=product_identity,
            vendor_governance=vendor_governance,
            components=[component],
        )

        # Export artifact
        output_dir = Path("tests/output/batch-validation")
        output_dir.mkdir(parents=True, exist_ok=True)

        artifact_filename = product_name.lower().replace(" ", "-") + "-artifact.json"
        artifact_path = output_dir / artifact_filename

        with open(artifact_path, "w") as f:
            artifact_dict = artifact.model_dump(by_alias=True, exclude_none=True)
            json.dump(artifact_dict, f, indent=2, default=str)

        artifact_size_kb = artifact_path.stat().st_size / 1024
        result["artifact_path"] = str(artifact_path)
        result["metadata"]["artifact_size_kb"] = round(artifact_size_kb, 1)

        print(f"   ✓ Artifact: {artifact_path.name} ({artifact_size_kb:.1f} KB)")
        print(f"   ✓ Aggregate Compliance: {aggregate_compliance:.1f}%")

        result["success"] = True

    except Exception as e:
        print(f"\n❌ Error: {e}")
        result["error"] = str(e)
        import traceback

        traceback.print_exc()

    return result


def generate_comparison_matrix(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Generate comparison matrix from validation results."""

    matrix = {
        "generated_at": datetime.utcnow().isoformat(),
        "total_products_tested": len(results),
        "successful_validations": sum(1 for r in results if r["success"]),
        "failed_validations": sum(1 for r in results if not r["success"]),
        "products": [],
    }

    for result in sorted(
        results, key=lambda r: r.get("metadata", {}).get("aggregate_compliance", 0), reverse=True
    ):
        if not result["success"]:
            matrix["products"].append(
                {
                    "product_name": result["product_name"],
                    "status": "FAILED",
                    "error": result.get("error"),
                }
            )
            continue

        meta = result["metadata"]
        matrix["products"].append(
            {
                "product_name": result["product_name"],
                "status": "SUCCESS",
                "vendor": result.get("vendor", "Unknown"),
                "sbom_components": meta.get("sbom_components", 0),
                "vex_statements": meta.get("vex_statements", 0),
                "baselines_tested": result["baselines_tested"],
                "total_controls": meta.get("total_controls", 0),
                "passed": meta.get("total_passed", 0),
                "failed": meta.get("total_failed", 0),
                "manual": meta.get("total_manual", 0),
                "aggregate_compliance": round(meta.get("aggregate_compliance", 0), 1),
                "deviations": meta.get("total_deviations", 0),
                "artifact_size_kb": meta.get("artifact_size_kb", 0),
                "validation_by_baseline": result.get("validation_results", {}),
            }
        )

    # Calculate summary statistics
    successful = [p for p in matrix["products"] if p["status"] == "SUCCESS"]
    if successful:
        matrix["summary_statistics"] = {
            "avg_compliance": round(
                sum(p["aggregate_compliance"] for p in successful) / len(successful), 1
            ),
            "avg_components": round(
                sum(p["sbom_components"] for p in successful) / len(successful), 0
            ),
            "avg_controls_passed": round(sum(p["passed"] for p in successful) / len(successful), 1),
            "avg_deviations": round(sum(p["deviations"] for p in successful) / len(successful), 1),
            "total_controls_tested": sum(p["total_controls"] for p in successful),
            "total_passed": sum(p["passed"] for p in successful),
            "total_failed": sum(p["failed"] for p in successful),
            "total_manual": sum(p["manual"] for p in successful),
        }

    return matrix


def main():
    """Main execution."""
    print("=" * 80)
    print("TechFacts Batch Validation & Comparison Matrix")
    print("=" * 80)

    # Find all auto-generated templates
    template_dir = Path("tests/fixtures/vendor-templates/auto-generated")
    if not template_dir.exists():
        print(f"\n❌ Template directory not found: {template_dir}")
        print("   Run: python scripts/generate_vendor_templates.py")
        return

    # Load inventory summary to get SBOM paths
    inventory_path = template_dir / "_INVENTORY_SUMMARY.json"
    if not inventory_path.exists():
        print(f"\n❌ Inventory summary not found: {inventory_path}")
        return

    with open(inventory_path) as f:
        inventory = json.load(f)

    print(f"\n📂 Found {len(inventory['selected_products'])} products to validate\n")

    results = []

    for product_info in inventory["selected_products"]:
        product_name = product_info["name"]
        sbom_path = Path(product_info["sbom_path"])

        # Find corresponding template
        template_name = product_name.lower().replace(" ", "-") + "-template.json"
        template_path = template_dir / template_name

        if not template_path.exists():
            print(f"⚠️  Template not found for {product_name}: {template_path}")
            continue

        if not sbom_path.exists():
            print(f"⚠️  SBOM not found for {product_name}: {sbom_path}")
            continue

        # Check for synthetic VEX file
        vex_filename = sbom_path.stem + "-mostly_not_affected.json"
        vex_path = Path("tests/fixtures/vex/synthetic") / vex_filename

        result = validate_product(
            product_name=product_name,
            template_path=template_path,
            sbom_path=sbom_path,
            vex_path=vex_path,
            baseline_ids=["TF_IOT_CORE_V1", "TF_NETWORK_INTENT_V1"],
        )
        results.append(result)

    # Generate comparison matrix
    print(f"\n{'=' * 80}")
    print("Generating Comparison Matrix")
    print(f"{'=' * 80}\n")

    matrix = generate_comparison_matrix(results)

    matrix_path = Path("tests/output/batch-validation/comparison-matrix.json")
    with open(matrix_path, "w") as f:
        json.dump(matrix, f, indent=2)

    print(f"✅ Comparison matrix saved: {matrix_path}")

    # Print summary table
    print(f"\n{'=' * 80}")
    print("Validation Summary")
    print(f"{'=' * 80}\n")

    print(f"Products Tested: {matrix['total_products_tested']}")
    print(f"Successful: {matrix['successful_validations']}")
    print(f"Failed: {matrix['failed_validations']}")

    if "summary_statistics" in matrix:
        stats = matrix["summary_statistics"]
        print("\nAggregate Statistics:")
        print(f"  Average Compliance: {stats['avg_compliance']}%")
        print(f"  Average Components: {stats['avg_components']}")
        print(f"  Average Controls Passed: {stats['avg_controls_passed']}")
        print(f"  Total Controls Tested: {stats['total_controls_tested']}")
        print(f"  Total Passed: {stats['total_passed']}")
        print(f"  Total Failed: {stats['total_failed']}")
        print(f"  Total Manual: {stats['total_manual']}")

    print(f"\n{'=' * 80}")
    print("Product Comparison Table")
    print(f"{'=' * 80}\n")
    print(f"{'Product':<30} {'Components':<12} {'Compliance':<12} {'P/F/M':<12} {'Deviations'}")
    print(f"{'-' * 30} {'-' * 12} {'-' * 12} {'-' * 12} {'-' * 10}")

    for product in matrix["products"]:
        if product["status"] == "SUCCESS":
            name = product["product_name"][:28]
            components = product["sbom_components"]
            compliance = f"{product['aggregate_compliance']:.1f}%"
            pfm = f"{product['passed']}/{product['failed']}/{product['manual']}"
            deviations = product["deviations"]
            print(f"{name:<30} {components:<12} {compliance:<12} {pfm:<12} {deviations}")
        else:
            name = product["product_name"][:28]
            print(f"{name:<30} {'ERROR':>50}")

    print(f"\n{'=' * 80}\n")

    return matrix["successful_validations"] == matrix["total_products_tested"]


if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)
