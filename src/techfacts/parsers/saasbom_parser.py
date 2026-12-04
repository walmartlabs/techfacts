# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""SaaSBOM (CycloneDX) parser for extracting cloud service details."""

import json
from pathlib import Path

from ..models.artifact import CloudService


class SaasBomParser:
    """Parse CycloneDX SaaSBOM files to extract cloud service data."""

    @staticmethod
    def parse_saasbom_file(saasbom_path: str) -> list[CloudService]:
        """
        Parse a CycloneDX SaaSBOM file and extract cloud services.

        Args:
            saasbom_path: Path to SaaSBOM JSON file (CycloneDX format)

        Returns:
            List of CloudService models
        """
        saasbom_file = Path(saasbom_path)
        if not saasbom_file.exists():
            return []

        try:
            with open(saasbom_file) as f:
                saasbom_data = json.load(f)
        except (OSError, json.JSONDecodeError):
            return []

        services = []

        # CycloneDX SaaSBOM has services array
        for service in saasbom_data.get("services", []):
            cloud_service = SaasBomParser._parse_cloud_service(service)
            if cloud_service:
                services.append(cloud_service)

        return services

    @staticmethod
    def _parse_cloud_service(service: dict) -> CloudService | None:
        """Parse a single cloud service from SaaSBOM."""
        name = service.get("name")
        if not name:
            return None

        # Extract provider
        provider = "unknown"
        if "provider" in service:
            provider_obj = service["provider"]
            provider = provider_obj.get("name", "unknown")

        # Extract endpoints
        endpoints = []
        for endpoint in service.get("endpoints", []):
            url = endpoint
            if isinstance(endpoint, dict):
                url = endpoint.get("url", "")
            if url:
                endpoints.append(url)

        # Determine if authenticated
        authenticated = False
        for prop in service.get("properties", []):
            prop_name = prop.get("name", "").lower()
            prop_value = prop.get("value", "").lower()

            if "auth" in prop_name:
                authenticated = prop_value in ["true", "yes", "required"]
                break

        # If no explicit auth property, assume authenticated if endpoints exist
        if not authenticated and endpoints:
            authenticated = True

        # Extract data types
        data_types = []
        data_prop = service.get("data", [])

        # Data can be array of data classifications
        if isinstance(data_prop, list):
            for data_item in data_prop:
                if isinstance(data_item, dict):
                    classification = data_item.get("classification", "")
                    if classification:
                        data_types.append(classification)
                elif isinstance(data_item, str):
                    data_types.append(data_item)

        # Also check properties for data types
        for prop in service.get("properties", []):
            prop_name = prop.get("name", "").lower()
            prop_value = prop.get("value", "")

            if "data" in prop_name and "type" in prop_name:
                if prop_value:
                    data_types.append(prop_value)

        # Default if no data types found
        if not data_types:
            data_types = ["operational-telemetry"]

        return CloudService(
            name=name,
            provider=provider,
            endpoints=endpoints,
            authenticated=authenticated,
            data_types=data_types,
        )
