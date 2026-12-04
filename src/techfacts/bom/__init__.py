# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
TechFacts BOM Aggregation Module

Supports parsing and aggregating multiple Bill of Materials types:
- SBOM: Software Bill of Materials
- HBOM: Hardware Bill of Materials
- CBOM: Cryptography Bill of Materials
- MBOM: Manufacturing Bill of Materials
- SaaSBOM: Software-as-a-Service Bill of Materials
- OBOM: Operations Bill of Materials
"""

from .aggregator import BomAggregator, detect_bom_type
from .types import BomFile, BomType, load_json_with_encoding

__all__ = ["BomAggregator", "detect_bom_type", "BomType", "BomFile", "load_json_with_encoding"]
