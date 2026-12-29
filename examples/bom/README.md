# Example BOM Files

This directory holds the Bill of Materials (BOM) files for the four example products. Each product has seven files, one of each BOM type, named `<product>-<type>.json`. The product's template in `examples/templates/` names the files in its `bom_references`, and `tf-generate` loads them from there. [`../README.md`](../README.md#products) lists the template, artifact and label for each product.

`minimal-cyclonedx-sbom.json` and `minimal-spdx-sbom.json` belong to no product. Each is the smallest SBOM in its format, CycloneDX 1.5 and SPDX 2.3, that TechFacts loads and that passes the SBOM presence check, with one component and one license. The [SBOM intake guide](https://walmartlabs.github.io/techfacts/bom-intake.html) describes both, and `tests/unit/validation/test_sbom_presence_checker.py` runs them.

The example products and their data are illustrative. They are not security statements by the named vendors. Some CVE IDs in the VEX files, such as CVE-2024-12345, are placeholders.

## Products

| Product | Vendor | File prefix | Platform, from the SBOM and HBOM |
| :--- | :--- | :--- | :--- |
| EdgeGuard X9 Industrial Edge Controller | Acme Industrial Systems | `acme-edgeguard-x9` | Ubuntu 22.04 LTS, K3s and Docker on an ARM Cortex-A72 (Broadcom BCM2711), with a TPM 2.0 and a 5G modem |
| ThingsPro Gateway UC-8112A | Moxa Inc. | `moxa-thingspro-gateway` | Debian 11 on an ARM Cortex-A7 (NXP i.MX6 UltraLite), with an LTE modem, Modbus, MQTT and OpenVPN |
| SIMATIC S7-1500 PLC | Siemens AG | `siemens-s7-1500` | VxWorks 7.0 on a CPU 1515-2 PN, with a PROFINET ASIC and a TPM 2.0 |
| FactoryTalk View SE HMI Server | Rockwell Automation | `rockwell-factorytalk-view-se` | FactoryTalk View SE 13.00 and SQL Server 2019 on Windows Server 2022, on an Intel Xeon E-2278GE industrial PC |

## BOM types

| Type | What the example files list | Format |
| :--- | :--- | :--- |
| SBOM | Software: operating system, libraries and firmware | CycloneDX 1.5; SPDX 2.3 for Rockwell |
| CBOM | Certificates, keys, algorithms and protocols, such as TLS 1.3 and AES-256-GCM | CycloneDX 1.6 |
| HBOM | Processors, memory, radios, TPMs and other parts | CycloneDX 1.6; 1.5 for Acme |
| MBOM | PCB assemblies, coating, tests and certifications | CycloneDX 1.6; 1.5 for Acme |
| OBOM | Network, protocol, security and logging settings, and the services the device runs | CycloneDX 1.6; 1.5 for Acme |
| SaaSBOM | Cloud and network services with their endpoints, such as Siemens MindSphere and AWS IoT Core | CycloneDX 1.6; 1.5 for Acme |
| VEX | Vulnerabilities, each with a status for the product: `fixed`, `known_not_affected`, `known_affected` or `under_investigation` | CSAF 2.0 |

## Name the files in a template

A template names one file of each BOM type. In a Markdown template, each file gets a line in the Lifecycle section:

```markdown
## Lifecycle

- **SBOM:** ../bom/siemens-s7-1500-sbom.json
- **CBOM:** ../bom/siemens-s7-1500-cbom.json
- **HBOM:** ../bom/siemens-s7-1500-hbom.json
- **MBOM:** ../bom/siemens-s7-1500-mbom.json
- **OBOM:** ../bom/siemens-s7-1500-obom.json
- **SaaSBOM:** ../bom/siemens-s7-1500-saasbom.json
- **VEX:** ../bom/siemens-s7-1500-vex.json
```

A JSON template holds the same paths in `security_profiles.lifecycle.bom_references`:

```json
{
  "security_profiles": {
    "lifecycle": {
      "bom_references": {
        "sbom": {"path": "../bom/siemens-s7-1500-sbom.json"},
        "cbom": {"path": "../bom/siemens-s7-1500-cbom.json"},
        "hbom": {"path": "../bom/siemens-s7-1500-hbom.json"},
        "mbom": {"path": "../bom/siemens-s7-1500-mbom.json"},
        "obom": {"path": "../bom/siemens-s7-1500-obom.json"},
        "saasbom": {"path": "../bom/siemens-s7-1500-saasbom.json"},
        "vex": {"path": "../bom/siemens-s7-1500-vex.json"}
      }
    }
  }
}
```

A path is relative to the template, or absolute. tf-generate reads one file of each type, and stops with an error when the template or the command line names two files of one type. For a product built from parts that each have their own BOM files, generate a separate artifact for each part.

## Generate an artifact

Run this from the repository root. `tf-generate` reads BOM paths from the template and accepts them only under the current directory or the template's directory.

```bash
tf-generate \
  --input examples/templates/ot-siemens-s7-1500-plc-intent-only.md \
  --all-baselines \
  --no-interactive \
  --no-sign \
  --output /tmp/siemens-artifact.json \
  --export-label /tmp/siemens-label.html
```

tf-generate loads the seven files the template names, and the artifact keeps their paths in `lifecycle.bom_references`. To rebuild the shipped artifacts and labels, run `./examples/regenerate_templates.sh`, which [`../README.md`](../README.md#regenerate-the-examples) describes.
