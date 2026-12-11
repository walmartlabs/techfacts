# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Custom exceptions for TechFacts framework."""


class TechFactsError(Exception):
    """Base exception for all TechFacts errors."""

    pass


class ValidationError(TechFactsError):
    """Raised when validation fails (schema, baseline, or control checks)."""

    pass


class SignatureError(TechFactsError):
    """Raised when cryptographic signature operations fail."""

    pass


class BaselineError(TechFactsError):
    """Raised when baseline loading or resolution fails."""

    pass


class SchemaError(TechFactsError):
    """Raised when JSON schema validation fails."""

    pass


class PlatformError(TechFactsError):
    """Raised when platform-specific operations are not supported."""

    pass


class ControlCheckError(TechFactsError):
    """Raised when a specific control check fails to execute."""

    pass


class TemplateError(TechFactsError, ValueError):
    """Raised when a vendor template lacks a required section, holds one of the wrong type,
    or names two files of one BOM type.

    Subclasses ValueError, which callers caught before this class existed.
    """


class BomError(TechFactsError, ValueError):
    """Raised when no BOM file is given, a BOM file cannot be read as a known BOM type,
    or a run gets two files of one BOM type.

    Subclasses ValueError, which callers caught before this class existed.
    """


class ComponentCountError(TechFactsError, ValueError):
    """Raised when an output that shows one component gets an artifact with none or several.

    Subclasses ValueError, which callers caught for an artifact without components.
    """


class NoAnswerError(TechFactsError):
    """Raised when a command asks a question and standard input is closed, as in a CI job."""
