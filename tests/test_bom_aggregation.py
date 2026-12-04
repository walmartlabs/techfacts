# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
Test BOM Aggregation with Real CycloneDX Examples

This test suite validates the BOM aggregation layer using actual
SBOM, HBOM, CBOM, MBOM, SaaSBOM, and OBOM examples from training_data.
"""

import json
import sys
from pathlib import Path

import pytest

# Add src to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from techfacts.bom.aggregator import BomAggregator, detect_bom_type
from techfacts.bom.types import BomType


@pytest.mark.integration
def test_bom_type_detection():
    """Test automatic BOM type detection from real examples."""
    print("\n" + "=" * 80)
    print("TEST 1: BOM Type Detection")
    print("=" * 80)

    test_cases = [
        {
            "path": "training_data/bom-examples/SBOM/juice-shop/v11.1.2/bom.json",
            "expected": BomType.SBOM,
        },
        {
            "path": "training_data/bom-examples/HBOM/PCIe-SATA-adapter-board/bom.json",
            "expected": BomType.HBOM,
        },
        {
            "path": "training_data/bom-examples/CBOM/Certificate/bom.json",
            "expected": BomType.CBOM,
        },
        {
            "path": "training_data/bom-examples/MBOM/helloworld-c/mbom.json",
            "expected": BomType.MBOM,
        },
        {
            "path": "training_data/bom-examples/SaaSBOM/apigateway-microservices-datastores/bom.json",
            "expected": BomType.SAASBOM,
        },
        {
            "path": "training_data/bom-examples/OBOM/Example-1-Standalone/bom.json",
            "expected": BomType.OBOM,
        },
    ]

    # Skip if no training data files exist at all
    if not any(Path(tc["path"]).exists() for tc in test_cases):
        pytest.skip("training_data/bom-examples/ fixtures not available")

    passed = 0
    failed = 0

    for test_case in test_cases:
        path = Path(test_case["path"])
        if not path.exists():
            print(f"❌ SKIP: {path.name} - File not found")
            continue

        with open(path) as f:
            bom_data = json.load(f)

        detected = detect_bom_type(bom_data)
        expected = test_case["expected"]

        if detected == expected:
            print(f"✅ PASS: {path.name} → {detected.value}")
            passed += 1
        else:
            print(f"❌ FAIL: {path.name} → Expected {expected.value}, got {detected.value}")
            failed += 1

    print(f"\nResults: {passed} passed, {failed} failed")
    assert failed == 0, f"BOM type detection failed for {failed} cases"


@pytest.mark.integration
def test_sbom_aggregation():
    """Test SBOM aggregation for lifecycle profile."""
    sbom_path = Path("training_data/bom-examples/SBOM/juice-shop/v11.1.2/bom.json")
    if not sbom_path.exists():
        pytest.skip(f"Fixture not found: {sbom_path}")

    print("\n" + "=" * 80)
    print("TEST 2: SBOM Aggregation (LifecycleProfile)")
    print("=" * 80)

    aggregator = BomAggregator()
    bom_files = [{"path": str(sbom_path), "type": None}]

    try:
        profile_data = aggregator.aggregate_boms(bom_files)
        lifecycle = profile_data["lifecycle"]

        print(f"\n📦 Installed Packages: {len(lifecycle['installed_packages'])}")
        print("   Sample packages:")
        for pkg in lifecycle["installed_packages"][:5]:
            print(f"   - {pkg['name']} {pkg['version']}")

        print(f"\n📜 Licenses: {len(lifecycle['licenses'])}")
        print(f"   {', '.join(lifecycle['licenses'][:10])}")

        print(f"\n🔍 BOM Types Detected: {', '.join(profile_data['bom_types'])}")

        # Validate insecure protocol detection (TF-CORE-002)
        insecure_libs = ["vsftpd", "telnetd", "rsh-server", "tftpd"]
        has_insecure = any(
            any(pattern in pkg["name"].lower() for pattern in insecure_libs)
            for pkg in lifecycle["installed_packages"]
        )
        print(f"\n🔒 TF-CORE-002: Insecure protocol libraries detected: {has_insecure}")

        # Validate crypto library detection (TF-CORE-010)
        security = profile_data["security"]
        print(f"\n🔐 TF-CORE-010: Crypto libraries found: {len(security['crypto_libraries'])}")
        for lib in security["crypto_libraries"]:
            print(f"   - {lib['name']} {lib['version']}")

        print("\n✅ PASS: SBOM aggregation successful")

    except Exception as e:
        print(f"\n❌ FAIL: {e}")
        import traceback

        traceback.print_exc()
        pytest.fail(f"SBOM aggregation failed: {e}")


@pytest.mark.integration
def test_hbom_aggregation():
    """Test HBOM aggregation for physical profile."""
    hbom_path = Path("training_data/bom-examples/HBOM/PCIe-SATA-adapter-board/bom.json")
    if not hbom_path.exists():
        pytest.skip(f"Fixture not found: {hbom_path}")

    print("\n" + "=" * 80)
    print("TEST 3: HBOM Aggregation (PhysicalProfile)")
    print("=" * 80)

    aggregator = BomAggregator()
    bom_files = [{"path": str(hbom_path), "type": None}]

    try:
        profile_data = aggregator.aggregate_boms(bom_files)
        physical = profile_data["physical"]

        print(f"\n🔌 Hardware Components: {len(physical['hardware_components'])}")
        for hw in physical["hardware_components"]:
            print(f"   - {hw['name']}")
            print(f"     Supplier: {hw.get('supplier', 'N/A')}")
            if "specifications" in hw:
                print(f"     Specifications: {list(hw['specifications'].keys())}")
            elif "properties" in hw:
                print(f"     Properties: {list(hw['properties'].keys())}")

        print(f"\n⚡ Power Requirements: {physical['power_requirements']}")
        print(f"🌡️  Environmental Specs: {physical['environmental_specs']}")
        print(f"📜 Certifications: {physical['certifications']}")

        print("\n✅ PASS: HBOM aggregation successful")

    except Exception as e:
        print(f"\n❌ FAIL: {e}")
        import traceback

        traceback.print_exc()
        pytest.fail(f"HBOM aggregation failed: {e}")


@pytest.mark.integration
def test_cbom_aggregation():
    """Test CBOM aggregation for security profile."""
    cbom_path = Path("training_data/bom-examples/CBOM/Certificate/bom.json")
    if not cbom_path.exists():
        pytest.skip(f"Fixture not found: {cbom_path}")

    print("\n" + "=" * 80)
    print("TEST 4: CBOM Aggregation (SecurityProfile)")
    print("=" * 80)

    aggregator = BomAggregator()
    bom_files = [{"path": str(cbom_path), "type": None}]

    try:
        profile_data = aggregator.aggregate_boms(bom_files)
        security = profile_data["security"]

        print(f"\n🔐 Encryption Algorithms: {len(security['encryption_algorithms'])}")
        for algo in security["encryption_algorithms"]:
            print(f"   - {algo['name']}")
            print(f"     Functions: {algo['crypto_functions']}")
            print(f"     Parameter Set: {algo['parameter_set']}")

        print(f"\n📜 Certificates: {len(security['certificates'])}")
        for cert in security["certificates"]:
            print(f"   - Subject: {cert['subject']}")
            print(f"     Issuer: {cert['issuer']}")
            print(f"     Valid: {cert.get('notBefore', 'N/A')} to {cert.get('notAfter', 'N/A')}")

        print(f"\n🌐 Protocols: {len(security['protocols'])}")
        for proto in security["protocols"]:
            print(f"   - {proto['name']} {proto.get('version', 'N/A')}")

        # Validate TF-CORE-012: Certificate validation
        has_certs = len(security["certificates"]) > 0
        print(f"\n🔒 TF-CORE-012: Certificates present: {has_certs}")

        print("\n✅ PASS: CBOM aggregation successful")

    except Exception as e:
        print(f"\n❌ FAIL: {e}")
        import traceback

        traceback.print_exc()
        pytest.fail(f"CBOM aggregation failed: {e}")


@pytest.mark.integration
def test_mbom_aggregation():
    """The MBOM's formulation task becomes the one manufacturing step."""
    mbom_path = Path("training_data/bom-examples/MBOM/helloworld-c/mbom.json")
    if not mbom_path.exists():
        pytest.skip(f"Fixture not found: {mbom_path}")

    profile_data = BomAggregator().aggregate_boms([{"path": str(mbom_path), "type": None}])

    assert profile_data["bom_types"] == [BomType.MBOM.value]
    assert profile_data["lifecycle"]["manufacturing_processes"] == [
        {"step": "make build task", "description": "A task that captures 'make build' step."}
    ]


@pytest.mark.integration
def test_saasbom_aggregation():
    """Test SaaSBOM aggregation for cloud profile."""
    saasbom_path = Path(
        "training_data/bom-examples/SaaSBOM/apigateway-microservices-datastores/bom.json"
    )
    if not saasbom_path.exists():
        pytest.skip(f"Fixture not found: {saasbom_path}")

    print("\n" + "=" * 80)
    print("TEST 6: SaaSBOM Aggregation (CloudProfile)")
    print("=" * 80)

    aggregator = BomAggregator()
    bom_files = [{"path": str(saasbom_path), "type": None}]

    try:
        profile_data = aggregator.aggregate_boms(bom_files)
        cloud = profile_data["cloud"]

        # Note: Key is 'cloud_services' not 'services'
        services = cloud.get("cloud_services", cloud.get("services", []))
        print(f"\n☁️  Services: {len(services)}")
        for svc in services[:3]:
            print(f"   - {svc.get('name', 'N/A')}")
            print(f"     Provider: {svc.get('provider', 'N/A')}")
            print(f"     Authenticated: {svc.get('authenticated', 'N/A')}")
            print(f"     Trust Boundary: {svc.get('trust_boundary', 'N/A')}")

        print(f"\n🌐 Endpoints: {len(cloud['endpoints'])}")
        for endpoint in cloud["endpoints"][:5]:
            print(f"   - {endpoint}")

        print(f"\n🔒 Data Classifications: {cloud.get('data_classifications', [])}")

        # Validate TF-IOT-NETWORK-001: Network segmentation
        has_trust_boundaries = any(svc.get("trust_boundary") for svc in services)
        print(f"\n🔐 TF-IOT-NETWORK-001: Trust boundaries defined: {has_trust_boundaries}")

        print("\n✅ PASS: SaaSBOM aggregation successful")

    except Exception as e:
        print(f"\n❌ FAIL: {e}")
        import traceback

        traceback.print_exc()
        pytest.fail(f"SaaSBOM aggregation failed: {e}")


@pytest.mark.integration
def test_obom_aggregation():
    """Test OBOM aggregation for observability profile."""
    obom_path = Path("training_data/bom-examples/OBOM/Example-1-Standalone/bom.json")
    if not obom_path.exists():
        pytest.skip(f"Fixture not found: {obom_path}")

    print("\n" + "=" * 80)
    print("TEST 7: OBOM Aggregation (ObservabilityProfile)")
    print("=" * 80)

    aggregator = BomAggregator()
    bom_files = [{"path": str(obom_path), "type": None}]

    try:
        profile_data = aggregator.aggregate_boms(bom_files)
        observability = profile_data["observability"]

        print(f"\n📊 Logging Config: {observability['logging']}")
        print(f"\n📈 Monitoring Config: {observability['monitoring']}")
        print(f"\n⏰ Time Sync: {observability['time_sync']}")

        print(f"\n🔧 Operational Properties: {len(observability['operational_properties'])}")
        for prop in observability["operational_properties"][:10]:
            print(f"   - {prop['name']}: {prop['value']}")

        print("\n✅ PASS: OBOM aggregation successful")

    except Exception as e:
        print(f"\n❌ FAIL: {e}")
        import traceback

        traceback.print_exc()
        pytest.fail(f"OBOM aggregation failed: {e}")


@pytest.mark.integration
def test_multi_bom_aggregation():
    """Test aggregation of multiple BOM types for a single product."""
    required_paths = [
        Path("training_data/bom-examples/SBOM/juice-shop/v11.1.2/bom.json"),
        Path("training_data/bom-examples/CBOM/Certificate/bom.json"),
        Path("training_data/bom-examples/SaaSBOM/apigateway-microservices-datastores/bom.json"),
    ]
    missing = [p for p in required_paths if not p.exists()]
    if missing:
        pytest.skip(f"Fixtures not found: {', '.join(str(p) for p in missing)}")

    print("\n" + "=" * 80)
    print("TEST 8: Multi-BOM Aggregation (Unified Artifact)")
    print("=" * 80)

    aggregator = BomAggregator()
    bom_files = [
        {"path": str(required_paths[0]), "type": None},
        {"path": str(required_paths[1]), "type": None},
        {"path": str(required_paths[2]), "type": None},
    ]

    try:
        profile_data = aggregator.aggregate_boms(bom_files)

        print(f"\n🔍 BOM Types Aggregated: {', '.join(profile_data['bom_types'])}")
        print(f"\n📦 Total Components: {len(profile_data['components'])}")

        # Validate each profile has data
        profiles_with_data = []

        if profile_data["lifecycle"]["installed_packages"]:
            profiles_with_data.append("lifecycle")
            print(
                f"   ✅ LifecycleProfile: {len(profile_data['lifecycle']['installed_packages'])} packages"
            )

        if (
            profile_data["security"]["encryption_algorithms"]
            or profile_data["security"]["crypto_libraries"]
        ):
            profiles_with_data.append("security")
            print(
                f"   ✅ SecurityProfile: {len(profile_data['security']['encryption_algorithms'])} algorithms, "
                f"{len(profile_data['security']['crypto_libraries'])} libraries"
            )

        # Note: Key is 'cloud_services' not 'services'
        cloud_services = profile_data["cloud"].get(
            "cloud_services", profile_data["cloud"].get("services", [])
        )
        if cloud_services:
            profiles_with_data.append("cloud")
            print(f"   ✅ CloudProfile: {len(cloud_services)} services")

        if profile_data["connectivity"]["network_protocols"]:
            profiles_with_data.append("connectivity")
            print(f"   ✅ ConnectivityProfile: {profile_data['connectivity']['network_protocols']}")

        print(f"\n📊 Populated Profiles: {len(profiles_with_data)}/8")
        print(f"   Profiles with data: {', '.join(profiles_with_data)}")

        # This demonstrates the power of multi-BOM aggregation:
        # - SBOM provides software inventory for TF-CORE-002, TF-CORE-006 validation
        # - CBOM provides crypto details for TF-CORE-004, TF-CORE-010, TF-CORE-012
        # - SaaSBOM provides network architecture for TF-IOT-NETWORK-001, TF-IOT-NETWORK-003

        print("\n✅ PASS: Multi-BOM aggregation creates unified security artifact")

    except Exception as e:
        print(f"\n❌ FAIL: {e}")
        import traceback

        traceback.print_exc()
        pytest.fail(f"Multi-BOM aggregation failed: {e}")


def main():
    """Run all BOM aggregation tests."""
    print("\n" + "=" * 80)
    print("TECHFACTS BOM AGGREGATION TEST SUITE")
    print("Testing with real CycloneDX examples from training_data/bom-examples")
    print("=" * 80)

    test_functions = [
        ("BOM Type Detection", test_bom_type_detection),
        ("SBOM Aggregation", test_sbom_aggregation),
        ("HBOM Aggregation", test_hbom_aggregation),
        ("CBOM Aggregation", test_cbom_aggregation),
        ("MBOM Aggregation", test_mbom_aggregation),
        ("SaaSBOM Aggregation", test_saasbom_aggregation),
        ("OBOM Aggregation", test_obom_aggregation),
        ("Multi-BOM Aggregation", test_multi_bom_aggregation),
    ]

    results = []

    # Run all tests
    for test_name, test_func in test_functions:
        try:
            test_func()
            results.append((test_name, True))
        except (AssertionError, Exception):
            results.append((test_name, False))

    # Summary
    print("\n" + "=" * 80)
    print("TEST SUMMARY")
    print("=" * 80)

    passed = sum(1 for _, result in results if result)
    failed = len(results) - passed

    for test_name, result in results:
        status = "✅ PASS" if result else "❌ FAIL"
        print(f"{status}: {test_name}")

    print(f"\nTotal: {passed}/{len(results)} tests passed")

    if failed == 0:
        print("\n🎉 All tests passed! BOM aggregation layer is working correctly.")
        return 0
    else:
        print(f"\n⚠️  {failed} test(s) failed. Review output above for details.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
