# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Product archetype templates for template generation.

Each archetype provides pre-configured defaults for common product types,
reducing vendor effort by 80% through intelligent defaults.

Archetypes:
- IoTGatewayArchetype: Industrial IoT gateways (Moxa, Advantech, Dell Edge)
- PLCArchetype: Programmable Logic Controllers (Siemens, Rockwell, Schneider)
- HMIArchetype: Human-Machine Interface servers (Wonderware, Ignition, FactoryTalk)
- MedicalDeviceArchetype: Medical devices (Philips, GE Healthcare, Medtronic)
- CloudServiceArchetype: Cloud-native services (AWS, Azure, microservices)
"""

from dataclasses import dataclass
from typing import Any

# The source of an inbound rule in a starter template. Only the vendor knows
# which addresses reach a port, and "*" (any address) fails TF-NET-002 on a
# management port, so the template asks instead of answering.
SOURCE_HINT = "TODO: Source IP, CIDR or hostname"


@dataclass
class ProductArchetype:
    """Base class for product archetypes."""

    name: str
    description: str
    typical_vendors: list[str]
    default_template: dict[str, Any]

    def get_template(self) -> dict[str, Any]:
        """Return the default template with metadata."""
        return {
            "_metadata": {
                "template_version": "2.0",
                "template_purpose": f"Intent-Only Template for {self.name}",
                "philosophy": "TechFacts Artifact = Human-Declared Intent + Machine-Discovered Facts (BOMs)",
                "archetype": self.name,
            },
            **self.default_template,
        }


class IoTGatewayArchetype(ProductArchetype):
    """Industrial IoT Gateway (Edge Computing, Protocol Translation)."""

    def __init__(self) -> None:
        super().__init__(
            name="IoT Gateway",
            description="Industrial IoT edge gateway with multi-protocol support (Modbus, MQTT, OPC UA)",
            typical_vendors=["Moxa", "Advantech", "Dell Edge Gateway", "Siemens IoT2040"],
            default_template={
                "product_identity": {
                    "vendor": "",  # To be filled by vendor
                    "product_name": "",
                    "version": "",
                    "cpe": "",
                    "swid": "",
                },
                "vendor_governance": {
                    "certifications": [
                        "IEC 62443-4-1 (Secure Product Development)",
                        "IEC 62443-4-2 SL 2 (Technical Security Requirements)",
                    ],
                    "privacy_policy": "",
                    "sdlc_attestation": True,
                    "background_checks": True,
                },
                "security_profiles": {
                    "compliance": {
                        "iso_29147_compliant": True,
                    },
                    "connectivity": {
                        "wireless_capabilities": [
                            {
                                "technology": "wifi_2.4ghz",
                                "enabled": True,
                                "frequency_bands": ["2.4GHz", "5GHz"],
                                "security_modes": ["wpa2_enterprise", "wpa3_personal"],
                                "notes": "Local sensor connectivity and AP mode for field access",
                            }
                        ],
                        "supports_802_1x": True,
                        "supports_ipsec": True,
                        "industrial_protocols": [
                            {
                                "protocol": "Modbus TCP",
                                "enabled": True,
                                "role": "both",
                                "security_enabled": False,
                                "authentication_required": False,
                                "notes": "Dual role: Client for polling PLCs, Server for SCADA",
                            },
                            {
                                "protocol": "MQTT (industrial)",
                                "enabled": True,
                                "role": "both",
                                "security_enabled": True,
                                "authentication_required": True,
                                "notes": "Broker + Client. MQTT v3.1.1. QoS 0/1/2. TLS 1.2/1.3.",
                            },
                            {
                                "protocol": "OPC UA",
                                "enabled": True,
                                "role": "client",
                                "security_enabled": True,
                                "authentication_required": True,
                                "notes": "Security policy: Basic256Sha256. X.509 certificate authentication.",
                            },
                        ],
                        "network_requirements": [
                            {
                                "direction": "inbound",
                                "port_range": "22",
                                "protocol": "TCP",
                                "remote_endpoint": SOURCE_HINT,
                                "purpose": "SSH administrative access for gateway configuration",
                                "business_critical": True,
                                "frequency": "CONTINUOUS",
                                "behavior_type": "MANAGEMENT",
                            },
                            {
                                "direction": "inbound",
                                "port_range": "443",
                                "protocol": "TCP",
                                "remote_endpoint": SOURCE_HINT,
                                "purpose": "HTTPS web server for management GUI and REST API",
                                "business_critical": True,
                                "frequency": "CONTINUOUS",
                                "behavior_type": "WEB_SERVICE",
                                "encryption_method": "TLS",
                            },
                            {
                                "direction": "inbound",
                                "port_range": "1883",
                                "protocol": "TCP",
                                "remote_endpoint": SOURCE_HINT,
                                "purpose": "MQTT broker for sensor data ingestion",
                                "business_critical": True,
                                "frequency": "CONTINUOUS",
                                "behavior_type": "TELEMETRY",
                            },
                            {
                                "direction": "outbound",
                                "port_range": "123",
                                "protocol": "UDP",
                                "remote_endpoint": "pool.ntp.org",
                                "purpose": "NTP time synchronization for accurate timestamping",
                                "business_critical": True,
                                "frequency": "PERIODIC",
                                "behavior_type": "TIME_SYNC",
                            },
                            {
                                "direction": "outbound",
                                "port_range": "443",
                                "protocol": "TCP",
                                "remote_endpoint": "*.amazonaws.com",
                                "purpose": "Cloud telemetry and remote management",
                                "business_critical": False,
                                "frequency": "CONTINUOUS",
                                "behavior_type": "TELEMETRY",
                            },
                        ],
                    },
                    "security": {
                        "authentication_required": True,
                        "default_credentials_present": False,
                        "session_timeout_minutes": 15,
                        "tls_enforced": True,
                        "tls_versions": ["TLSv1.2", "TLSv1.3"],
                        "firewall_enabled": True,
                        "secure_boot_enabled": True,
                    },
                    "physical": {"has_tpm": True},
                    "observability": {
                        "supports_remote_logging": True,
                        "time_sync_config": {
                            "protocol": "ntp",
                            "required_for_operation": True,
                            "external_time_source": "pool.ntp.org",
                        },
                    },
                    "lifecycle": {
                        "update_mechanism": "automatic_update",
                        "rollback_supported": True,
                        "bom_references": {
                            "sbom": "./bom/product-sbom.json",
                            "cbom": "./bom/product-cbom.json",
                            "hbom": "./bom/product-hbom.json",
                            "vex": "./bom/product-vex.json",
                        },
                        "eol_date": "2032-12-31",
                    },
                    "cloud": {"requires_cloud_connectivity": False},
                    "network_infrastructure": {"ip_assignment_method": "DHCP"},
                },
            },
        )


class PLCArchetype(ProductArchetype):
    """Programmable Logic Controller (Industrial Automation)."""

    def __init__(self) -> None:
        super().__init__(
            name="PLC (Programmable Logic Controller)",
            description="Industrial control system for manufacturing automation",
            typical_vendors=["Siemens", "Rockwell Automation", "Schneider Electric", "ABB"],
            default_template={
                "product_identity": {
                    "vendor": "",
                    "product_name": "",
                    "version": "",
                    "cpe": "",
                    "swid": "",
                },
                "vendor_governance": {
                    "certifications": [
                        "IEC 62443-4-1 (Secure Product Development)",
                        "IEC 62443-4-2 (Technical Security Requirements)",
                        "ISO 27001:2022",
                    ],
                    "privacy_policy": "",
                    "sdlc_attestation": True,
                    "background_checks": True,
                },
                "security_profiles": {
                    "compliance": {
                        "iso_29147_compliant": True,
                    },
                    "connectivity": {
                        "industrial_protocols": [
                            {
                                "protocol": "PROFINET IO",
                                "enabled": True,
                                "role": "io_controller",
                                "security_enabled": False,
                                "authentication_required": False,
                                "notes": "Realtime I/O communication with field devices",
                            },
                            {
                                "protocol": "Modbus TCP",
                                "enabled": True,
                                "role": "server",
                                "security_enabled": False,
                                "authentication_required": False,
                                "notes": "SCADA integration for tag read/write",
                            },
                            {
                                "protocol": "OPC UA",
                                "enabled": True,
                                "role": "server",
                                "security_enabled": True,
                                "authentication_required": True,
                                "notes": "Security policy: Basic256Sha256. X.509 certificate authentication.",
                            },
                        ],
                        "network_requirements": [
                            {
                                "direction": "inbound",
                                "port_range": "102",
                                "protocol": "TCP",
                                "remote_endpoint": SOURCE_HINT,
                                "purpose": "Proprietary PLC programming protocol",
                                "business_critical": True,
                                "frequency": "CONTINUOUS",
                                "behavior_type": "INDUSTRIAL_PROTOCOL",
                            },
                            {
                                "direction": "inbound",
                                "port_range": "443",
                                "protocol": "TCP",
                                "remote_endpoint": SOURCE_HINT,
                                "purpose": "HTTPS web server for HMI and configuration",
                                "business_critical": True,
                                "frequency": "CONTINUOUS",
                                "behavior_type": "WEB_SERVICE",
                                "encryption_method": "TLS",
                            },
                            {
                                "direction": "inbound",
                                "port_range": "502",
                                "protocol": "TCP",
                                "remote_endpoint": SOURCE_HINT,
                                "purpose": "Modbus TCP for SCADA integration",
                                "business_critical": False,
                                "frequency": "CONTINUOUS",
                                "behavior_type": "INDUSTRIAL_PROTOCOL",
                            },
                            {
                                "direction": "outbound",
                                "port_range": "123",
                                "protocol": "UDP",
                                "remote_endpoint": "time.example.com",
                                "purpose": "NTP time synchronization for PLC timestamping",
                                "business_critical": True,
                                "frequency": "PERIODIC",
                                "behavior_type": "TIME_SYNC",
                            },
                        ],
                    },
                    "security": {
                        "authentication_required": True,
                        "default_credentials_present": False,
                        "session_timeout_minutes": 15,
                        "tls_enforced": True,
                        "tls_versions": ["TLSv1.2", "TLSv1.3"],
                        "firewall_enabled": True,
                        "secure_boot_enabled": True,
                    },
                    "physical": {"has_tpm": True},
                    "observability": {
                        "supports_remote_logging": True,
                        "time_sync_config": {
                            "protocol": "ptp",
                            "required_for_operation": True,
                            "external_time_source": "time.example.com",
                        },
                    },
                    "lifecycle": {
                        "update_mechanism": "manual_update",
                        "rollback_supported": True,
                        "bom_references": {
                            "sbom": "./bom/product-sbom.json",
                            "cbom": "./bom/product-cbom.json",
                            "hbom": "./bom/product-hbom.json",
                            "vex": "./bom/product-vex.json",
                        },
                        "eol_date": "2035-12-31",
                    },
                    "cloud": {"requires_cloud_connectivity": False},
                    "network_infrastructure": {"ip_assignment_method": "DHCP"},
                },
            },
        )


class HMIArchetype(ProductArchetype):
    """Human-Machine Interface / SCADA Server."""

    def __init__(self) -> None:
        super().__init__(
            name="HMI/SCADA Server",
            description="Supervisory control and data acquisition system for industrial visualization",
            typical_vendors=[
                "AVEVA Wonderware",
                "Ignition",
                "Rockwell FactoryTalk",
                "Siemens WinCC",
            ],
            default_template={
                "product_identity": {
                    "vendor": "",
                    "product_name": "",
                    "version": "",
                    "cpe": "",
                    "swid": "",
                },
                "vendor_governance": {
                    "certifications": [
                        "IEC 62443-4-1 (Secure Product Development)",
                        "ISO 27001:2022",
                    ],
                    "privacy_policy": "",
                    "sdlc_attestation": True,
                    "background_checks": True,
                },
                "security_profiles": {
                    "compliance": {
                        "iso_29147_compliant": True,
                    },
                    "connectivity": {
                        "industrial_protocols": [
                            {
                                "protocol": "OPC UA",
                                "enabled": True,
                                "role": "server",
                                "security_enabled": True,
                                "authentication_required": True,
                                "notes": "Security policy: Basic256Sha256. X.509 certificate authentication.",
                            },
                            {
                                "protocol": "OPC DA (Classic)",
                                "enabled": True,
                                "role": "server",
                                "security_enabled": False,
                                "authentication_required": True,
                                "notes": "Legacy protocol. DCOM required. Windows authentication. Deprecated.",
                            },
                            {
                                "protocol": "Modbus TCP",
                                "enabled": True,
                                "role": "client",
                                "security_enabled": False,
                                "authentication_required": False,
                                "notes": "Polling third-party devices",
                            },
                        ],
                        "network_requirements": [
                            {
                                "direction": "inbound",
                                "port_range": "443",
                                "protocol": "TCP",
                                "remote_endpoint": SOURCE_HINT,
                                "purpose": "HTTPS web server for web-based HMI clients",
                                "business_critical": True,
                                "frequency": "CONTINUOUS",
                                "behavior_type": "WEB_SERVICE",
                                "encryption_method": "TLS",
                            },
                            {
                                "direction": "inbound",
                                "port_range": "4840",
                                "protocol": "TCP",
                                "remote_endpoint": SOURCE_HINT,
                                "purpose": "OPC UA server for SCADA/MES integration",
                                "business_critical": True,
                                "frequency": "CONTINUOUS",
                                "behavior_type": "INDUSTRIAL_PROTOCOL",
                            },
                            {
                                "direction": "inbound",
                                "port_range": "3389",
                                "protocol": "TCP",
                                "remote_endpoint": SOURCE_HINT,
                                "purpose": "Remote Desktop Protocol for operator sessions",
                                "business_critical": True,
                                "frequency": "CONTINUOUS",
                                "behavior_type": "MANAGEMENT",
                            },
                            {
                                "direction": "inbound",
                                "port_range": "1433",
                                "protocol": "TCP",
                                "remote_endpoint": SOURCE_HINT,
                                "purpose": "SQL Server for historian data storage",
                                "business_critical": True,
                                "frequency": "CONTINUOUS",
                                "behavior_type": "DATABASE",
                            },
                            {
                                "direction": "outbound",
                                "port_range": "123",
                                "protocol": "UDP",
                                "remote_endpoint": "time.windows.com",
                                "purpose": "NTP time synchronization for event timestamping",
                                "business_critical": True,
                                "frequency": "PERIODIC",
                                "behavior_type": "TIME_SYNC",
                            },
                        ],
                    },
                    "security": {
                        "authentication_required": True,
                        "default_credentials_present": False,
                        "session_timeout_minutes": 30,
                        "tls_enforced": True,
                        "tls_versions": ["TLSv1.2", "TLSv1.3"],
                        "firewall_enabled": True,
                        "secure_boot_enabled": False,
                    },
                    "observability": {
                        "supports_remote_logging": True,
                        "time_sync_config": {
                            "protocol": "ntp",
                            "required_for_operation": True,
                            "external_time_source": "time.windows.com",
                        },
                    },
                    "lifecycle": {
                        "update_mechanism": "manual_update",
                        "rollback_supported": True,
                        "bom_references": {
                            "sbom": "./bom/product-sbom.json",
                            "cbom": "./bom/product-cbom.json",
                            "hbom": "./bom/product-hbom.json",
                            "vex": "./bom/product-vex.json",
                        },
                        "eol_date": "2030-12-31",
                    },
                    "cloud": {"requires_cloud_connectivity": False},
                    "network_infrastructure": {"ip_assignment_method": "STATIC"},
                },
            },
        )


class MedicalDeviceArchetype(ProductArchetype):
    """Medical Device (FDA/CE Marked)."""

    def __init__(self) -> None:
        super().__init__(
            name="Medical Device",
            description="FDA/CE marked medical equipment with patient data handling",
            typical_vendors=[
                "Philips Healthcare",
                "GE Healthcare",
                "Medtronic",
                "Siemens Healthineers",
            ],
            default_template={
                "product_identity": {
                    "vendor": "",
                    "product_name": "",
                    "version": "",
                    "cpe": "",
                    "swid": "",
                },
                "vendor_governance": {
                    "certifications": [
                        "ISO 13485 (Medical Devices Quality Management)",
                        "ISO 27001:2022 (Information Security)",
                        "ISO 14971 (Risk Management)",
                        "FDA 510(k) Cleared",
                    ],
                    "privacy_policy": "",
                    "sdlc_attestation": True,
                    "background_checks": True,
                },
                "security_profiles": {
                    "compliance": {
                        "iso_29147_compliant": True,
                    },
                    "connectivity": {
                        "network_requirements": [
                            {
                                "direction": "inbound",
                                "port_range": "443",
                                "protocol": "TCP",
                                "remote_endpoint": SOURCE_HINT,
                                "purpose": "HTTPS API for EMR/PACS integration",
                                "business_critical": True,
                                "frequency": "CONTINUOUS",
                                "behavior_type": "API",
                                "encryption_method": "TLS",
                            },
                            {
                                "direction": "inbound",
                                "port_range": "104",
                                "protocol": "TCP",
                                "remote_endpoint": SOURCE_HINT,
                                "purpose": "DICOM protocol for medical imaging",
                                "business_critical": True,
                                "frequency": "CONTINUOUS",
                                "behavior_type": "API",
                            },
                            {
                                "direction": "outbound",
                                "port_range": "123",
                                "protocol": "UDP",
                                "remote_endpoint": "time.nist.gov",
                                "purpose": "NTP time synchronization for audit logs",
                                "business_critical": True,
                                "frequency": "PERIODIC",
                                "behavior_type": "TIME_SYNC",
                            },
                            {
                                "direction": "outbound",
                                "port_range": "514",
                                "protocol": "UDP",
                                "remote_endpoint": "syslog.hospital.local",
                                "purpose": "Syslog forwarding for HIPAA audit trail",
                                "business_critical": True,
                                "frequency": "CONTINUOUS",
                                "behavior_type": "LOGGING",
                            },
                        ]
                    },
                    "security": {
                        "authentication_required": True,
                        "default_credentials_present": False,
                        "session_timeout_minutes": 10,
                        "tls_enforced": True,
                        "tls_versions": ["TLSv1.2", "TLSv1.3"],
                        "firewall_enabled": True,
                        "secure_boot_enabled": True,
                    },
                    "physical": {"has_tpm": True},
                    "observability": {
                        "supports_remote_logging": True,
                        "time_sync_config": {
                            "protocol": "ntp",
                            "required_for_operation": True,
                            "external_time_source": "time.nist.gov",
                        },
                    },
                    "lifecycle": {
                        "update_mechanism": "manual_update",
                        "rollback_supported": True,
                        "bom_references": {
                            "sbom": "./bom/product-sbom.json",
                            "cbom": "./bom/product-cbom.json",
                            "hbom": "./bom/product-hbom.json",
                            "vex": "./bom/product-vex.json",
                        },
                        "eol_date": "2028-12-31",
                    },
                    "cloud": {"requires_cloud_connectivity": False},
                    "network_infrastructure": {"ip_assignment_method": "STATIC"},
                },
            },
        )


class CloudServiceArchetype(ProductArchetype):
    """Cloud-Native Service / Microservice."""

    def __init__(self) -> None:
        super().__init__(
            name="Cloud Service",
            description="Cloud-native microservice or containerized application",
            typical_vendors=["AWS", "Azure", "Google Cloud", "Custom Microservices"],
            default_template={
                "product_identity": {
                    "vendor": "",
                    "product_name": "",
                    "version": "",
                    "cpe": "",
                    "swid": "",
                },
                "vendor_governance": {
                    "certifications": ["SOC 2 Type II", "ISO 27001:2022"],
                    "privacy_policy": "",
                    "sdlc_attestation": True,
                    "background_checks": True,
                },
                "security_profiles": {
                    "compliance": {
                        "iso_29147_compliant": True,
                    },
                    "connectivity": {
                        "network_requirements": [
                            {
                                "direction": "inbound",
                                "port_range": "443",
                                "protocol": "TCP",
                                "remote_endpoint": SOURCE_HINT,
                                "purpose": "HTTPS REST API for client requests",
                                "business_critical": True,
                                "frequency": "CONTINUOUS",
                                "behavior_type": "API",
                                "encryption_method": "TLS",
                            },
                            {
                                "direction": "inbound",
                                "port_range": "8080",
                                "protocol": "TCP",
                                "remote_endpoint": "10.0.0.0/8",
                                "purpose": "Internal health check endpoint (Kubernetes)",
                                "business_critical": True,
                                "frequency": "CONTINUOUS",
                                "behavior_type": "HEALTH_CHECK",
                            },
                            {
                                "direction": "outbound",
                                "port_range": "443",
                                "protocol": "TCP",
                                "remote_endpoint": "*.amazonaws.com",
                                "purpose": "AWS API calls (S3, DynamoDB, SQS)",
                                "business_critical": True,
                                "frequency": "CONTINUOUS",
                                "behavior_type": "API",
                            },
                            {
                                "direction": "outbound",
                                "port_range": "5432",
                                "protocol": "TCP",
                                "remote_endpoint": "postgres.internal",
                                "purpose": "PostgreSQL database connection",
                                "business_critical": True,
                                "frequency": "CONTINUOUS",
                                "behavior_type": "DATABASE",
                            },
                        ]
                    },
                    "security": {
                        "authentication_required": True,
                        "default_credentials_present": False,
                        "session_timeout_minutes": 60,
                        "tls_enforced": True,
                        "tls_versions": ["TLSv1.2", "TLSv1.3"],
                        "firewall_enabled": True,
                        "secure_boot_enabled": False,
                    },
                    "observability": {
                        "supports_remote_logging": True,
                        "time_sync_config": {
                            "protocol": "ntp",
                            "required_for_operation": False,
                            "external_time_source": "169.254.169.123",
                        },
                    },
                    "lifecycle": {
                        "update_mechanism": "automatic_update",
                        "rollback_supported": True,
                        "bom_references": {
                            "sbom": "./bom/product-sbom.json",
                            "cbom": "./bom/product-cbom.json",
                            "vex": "./bom/product-vex.json",
                        },
                        "eol_date": "2027-12-31",
                    },
                    "cloud": {"requires_cloud_connectivity": True},
                    "network_infrastructure": {"ip_assignment_method": "DHCP"},
                },
            },
        )


# Registry of available archetypes
ARCHETYPES: dict[str, ProductArchetype] = {
    "iot_gateway": IoTGatewayArchetype(),
    "plc": PLCArchetype(),
    "hmi": HMIArchetype(),
    "medical_device": MedicalDeviceArchetype(),
    "cloud_service": CloudServiceArchetype(),
}


def get_archetype(archetype_id: str) -> ProductArchetype | None:
    """Get archetype by ID."""
    return ARCHETYPES.get(archetype_id)


def list_archetypes() -> list[dict[str, str]]:
    """List all available archetypes with descriptions."""
    return [
        {
            "id": key,
            "name": archetype.name,
            "description": archetype.description,
            "typical_vendors": ", ".join(archetype.typical_vendors),
        }
        for key, archetype in ARCHETYPES.items()
    ]
