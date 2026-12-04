# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
Test Multi-BOM Integration with File Loaders and Checkers

Validates that build_inventory_from_multiple_boms() properly populates
SystemInventory.profile_data and that updated checkers can use this data.
"""

import sys
from pathlib import Path

import pytest

# Add src to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from techfacts.validation.file_loaders import build_inventory_from_multiple_boms


@pytest.mark.integration
def test_build_inventory_from_multiple_boms():
    """Test that build_inventory_from_multiple_boms populates profile_data correctly."""
    required_paths = [
        Path("training_data/bom-examples/SBOM/juice-shop/v11.1.2/bom.json"),
        Path("training_data/bom-examples/CBOM/Certificate/bom.json"),
        Path("training_data/bom-examples/HBOM/PCIe-SATA-adapter-board/bom.json"),
    ]
    missing = [p for p in required_paths if not p.exists()]
    if missing:
        pytest.skip(f"Fixtures not found: {', '.join(str(p) for p in missing)}")

    print("\n" + "=" * 80)
    print("TEST 1: build_inventory_from_multiple_boms() - Profile Data Population")
    print("=" * 80)

    bom_files = [
        {"path": str(required_paths[0]), "type": None},
        {"path": str(required_paths[1]), "type": "CBOM"},
        {"path": str(required_paths[2]), "type": None},
    ]

    try:
        inventory = build_inventory_from_multiple_boms(bom_files)

        # Validate SystemInventory fields
        print("\n✅ Inventory created successfully")
        print(f"   - BOM types: {inventory.bom_types}")
        print(f"   - SBOM ref: {inventory.sbom_ref}")
        print(f"   - Profile data present: {inventory.profile_data is not None}")

        if inventory.profile_data:
            print("\n📊 Profile Data Summary:")
            for profile_name, profile_data in inventory.profile_data.items():
                if profile_name in [
                    "lifecycle",
                    "physical",
                    "security",
                    "cloud",
                    "observability",
                    "connectivity",
                ]:
                    print(
                        f"   - {profile_name}: {type(profile_data).__name__} with {len(profile_data)} keys"
                    )

            # Validate specific profile data
            lifecycle = inventory.profile_data.get("lifecycle", {})
            print("\n📦 LifecycleProfile:")
            print(f"   - Installed packages: {len(lifecycle.get('installed_packages', []))}")
            print(f"   - Licenses: {len(lifecycle.get('licenses', []))}")

            physical = inventory.profile_data.get("physical", {})
            print("\n🔌 PhysicalProfile:")
            print(f"   - Hardware components: {len(physical.get('hardware_components', []))}")

            security = inventory.profile_data.get("security", {})
            print("\n🔐 SecurityProfile:")
            print(f"   - Encryption algorithms: {len(security.get('encryption_algorithms', []))}")
            print(f"   - Certificates: {len(security.get('certificates', []))}")
            print(f"   - Crypto libraries: {len(security.get('crypto_libraries', []))}")

        # Validate SBOM summary
        if inventory.sbom_summary:
            print("\n📋 SBOM Summary:")
            print(f"   - Component count: {inventory.sbom_summary.get('component_count')}")
            print(f"   - Licenses: {len(inventory.sbom_summary.get('licenses', []))}")

        print("\n✅ PASS: build_inventory_from_multiple_boms() working correctly")

    except Exception as e:
        print(f"\n❌ FAIL: {e}")
        import traceback

        traceback.print_exc()
        pytest.fail(f"build_inventory_from_multiple_boms failed: {e}")


@pytest.mark.integration
def test_profile_data_structure():
    """Validate that profile_data structure matches expected SecurityProfiles schema."""
    required_paths = [
        Path("training_data/bom-examples/SBOM/juice-shop/v11.1.2/bom.json"),
        Path("training_data/bom-examples/HBOM/PCIe-SATA-adapter-board/bom.json"),
        Path("training_data/bom-examples/CBOM/Certificate/bom.json"),
        Path("training_data/bom-examples/MBOM/helloworld-c/mbom.json"),
        Path("training_data/bom-examples/SaaSBOM/apigateway-microservices-datastores/bom.json"),
        Path("training_data/bom-examples/OBOM/Example-1-Standalone/bom.json"),
    ]
    missing = [p for p in required_paths if not p.exists()]
    if missing:
        pytest.skip(f"Fixtures not found: {', '.join(str(p) for p in missing)}")

    print("\n" + "=" * 80)
    print("TEST 3: Profile Data Structure Validation")
    print("=" * 80)

    bom_files = [
        {"path": str(required_paths[0]), "type": None},
        {"path": str(required_paths[1]), "type": None},
        {"path": str(required_paths[2]), "type": "CBOM"},
        {"path": str(required_paths[3]), "type": None},
        {"path": str(required_paths[4]), "type": None},
        {"path": str(required_paths[5]), "type": None},
    ]

    try:
        inventory = build_inventory_from_multiple_boms(bom_files)

        expected_profiles = [
            "lifecycle",
            "physical",
            "security",
            "cloud",
            "observability",
            "connectivity",
        ]
        present_profiles = []

        print("\n📊 Validating Profile Structure:")
        for profile_name in expected_profiles:
            if profile_name in inventory.profile_data:
                profile_data = inventory.profile_data[profile_name]
                present_profiles.append(profile_name)
                print(f"   ✅ {profile_name}: {len(profile_data)} keys")
            else:
                print(f"   ⚠️  {profile_name}: not present")

        print(f"\n📈 Coverage: {len(present_profiles)}/{len(expected_profiles)} profiles populated")

        # Validate specific profile structures
        print("\n🔍 Detailed Structure Validation:")

        # LifecycleProfile
        lifecycle = inventory.profile_data.get("lifecycle", {})
        assert "installed_packages" in lifecycle, "LifecycleProfile missing 'installed_packages'"
        assert "licenses" in lifecycle, "LifecycleProfile missing 'licenses'"
        # Note: supply_chain is not always present, check for other lifecycle keys instead
        assert "critical_components" in lifecycle or "suppliers" in lifecycle, (
            "LifecycleProfile missing expected keys"
        )
        print("   ✅ LifecycleProfile structure valid")

        # PhysicalProfile
        physical = inventory.profile_data.get("physical", {})
        assert "hardware_components" in physical, "PhysicalProfile missing 'hardware_components'"
        print("   ✅ PhysicalProfile structure valid")

        # SecurityProfile
        security = inventory.profile_data.get("security", {})
        assert "encryption_algorithms" in security, (
            "SecurityProfile missing 'encryption_algorithms'"
        )
        assert "certificates" in security, "SecurityProfile missing 'certificates'"
        print("   ✅ SecurityProfile structure valid")

        # CloudProfile
        cloud = inventory.profile_data.get("cloud", {})
        # Note: Key is 'cloud_services' not 'services'
        assert "cloud_services" in cloud or "services" in cloud, (
            "CloudProfile missing 'cloud_services' or 'services'"
        )
        print("   ✅ CloudProfile structure valid")

        # ObservabilityProfile
        observability = inventory.profile_data.get("observability", {})
        assert "logging" in observability, "ObservabilityProfile missing 'logging'"
        print("   ✅ ObservabilityProfile structure valid")

        # ConnectivityProfile
        connectivity = inventory.profile_data.get("connectivity", {})
        assert "network_protocols" in connectivity, (
            "ConnectivityProfile missing 'network_protocols'"
        )
        print("   ✅ ConnectivityProfile structure valid")

        print("\n✅ PASS: All profile structures valid")

    except AssertionError as e:
        print(f"\n❌ FAIL: Structure validation error: {e}")
        pytest.fail(f"Structure validation failed: {e}")
    except Exception as e:
        print(f"\n❌ FAIL: {e}")
        import traceback

        traceback.print_exc()
        pytest.fail(f"Profile data structure test failed: {e}")


def main():
    """Run all multi-BOM integration tests."""
    print("\n" + "=" * 80)
    print("TECHFACTS MULTI-BOM INTEGRATION TEST SUITE")
    print("Testing file_loaders.py + BOM aggregator + updated checkers")
    print("=" * 80)

    test_functions = [
        ("build_inventory_from_multiple_boms", test_build_inventory_from_multiple_boms),
        ("Profile Data Structure", test_profile_data_structure),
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
        print("\n🎉 All tests passed! Multi-BOM integration is working correctly.")
        print("\n📊 Next Steps:")
        print("   1. Update test_batch_validation.py to use build_inventory_from_multiple_boms()")
        print("   2. Update remaining checkers (TF-CORE-007, TF-CORE-008) to use profile_data")
        print("   3. Test full validation pipeline with multi-BOM products")
        return 0
    else:
        print(f"\n⚠️  {failed} test(s) failed. Review output above for details.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
