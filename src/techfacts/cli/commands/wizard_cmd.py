# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""tf-wizard: Connected-mode web wizard for TechFacts template creation.

Starts a local HTTP server that serves the standalone wizard HTML with
connected-mode features enabled: live template validation, BOM upload
with metadata extraction, and one-click artifact generation.

Usage:
    tf-wizard                   # Start on default port, open browser
    tf-wizard --port 9000       # Custom port
    tf-wizard --no-browser      # Don't auto-open browser
"""

from __future__ import annotations

import hmac
import json
import logging
import re
import secrets
import socketserver
import tempfile
import webbrowser
from collections.abc import Mapping
from functools import partial
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import click
from rich.console import Console

from techfacts.cli.terminal import install_safe_diagnostics

logger = logging.getLogger(__name__)
console = Console()

# A copy of docs/wizard/index.html that ships in the package.
# wizard/build_techfacts_wheel.py refreshes it.
_WIZARD_HTML_PATH = Path(__file__).with_name("wizard.html")
_WIZARD_MISSING = (
    "The wizard page (techfacts/cli/commands/wizard.html) is missing from this "
    "installation. Reinstall techfacts."
)

# POST endpoints that read a JSON body. Requiring application/json makes a
# cross-origin fetch send a CORS preflight, which this server never answers.
_JSON_ENDPOINTS = {"/api/validate", "/api/generate", "/api/prefill-certifications"}

# The paths that serve the wizard page. They are the only ones a client
# without the token can GET.
_PAGE_PATHS = ("/", "/index.html")

# The page sends the token from the address tf-wizard printed in this header.
_TOKEN_HEADER = "X-TechFacts-Token"
_TOKEN_REFUSED = (
    "This request lacks the wizard's token. Open the address tf-wizard printed "
    "in the terminal, or restart tf-wizard."
)


def _upload_name(filename: str | None, default: str) -> str:
    """An upload's file name without its folders, or default when nothing is left.

    A client can send a name with folders in it, separated by / or by a
    backslash.
    """
    return re.split(r"[/\\]", filename or "")[-1] or default


def _client_message(
    error: BaseException | str, temp_names: Mapping[Path, str] | None = None
) -> str:
    """The text of an error for the page, without this server's temp paths.

    Parse and generation errors can quote the file they read, which the
    handler wrote under a temp name. temp_names maps each temp file the
    handler created to the name the user knows: the upload's file name, or
    "template". Any other path in the temp directory becomes "<temp file>".
    Each path counts as created and as resolved: on macOS the temp
    directory under /var resolves to /private/var.
    """
    message = str(error)
    names: dict[str, str] = {}
    for path, name in (temp_names or {}).items():
        names[str(path)] = name
        names[str(path.resolve())] = name
    # The longer form first: /var/folders/... is part of /private/var/folders/...
    for form in sorted(names, key=len, reverse=True):
        message = message.replace(form, names[form])
    temp_dir = tempfile.gettempdir()
    temp_dirs = sorted({temp_dir, str(Path(temp_dir).resolve())}, key=len, reverse=True)
    # A path runs to the next space or quote, without punctuation that ends it
    pattern = "(?:" + "|".join(map(re.escape, temp_dirs)) + r")[/\\][^\s'\"]*(?<![.,:;)\]])"
    return re.sub(pattern, "<temp file>", message)


class WizardHandler(BaseHTTPRequestHandler):
    """HTTP handler for the TechFacts wizard connected mode.

    The handler serves the wizard page and its API and nothing else. It does
    not derive from SimpleHTTPRequestHandler, whose HEAD and GET answer for
    files in the working directory.
    """

    def __init__(self, *args: Any, wizard_html: str = "", token: str = "", **kwargs: Any) -> None:
        self._wizard_html = wizard_html
        self._token = token
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        """Route access logs through Python logging."""
        logger.debug(format, *args)

    def parse_request(self) -> bool:
        """Read the request line and headers, then refuse other sites and clients.

        BaseHTTPRequestHandler calls this before it looks up the do_ method,
        so the checks cover every method, including ones the server lacks,
        and run before any handler reads the request body.
        """
        if not super().parse_request():
            return False
        reason = self._foreign_request_reason()
        if reason:
            self._refuse(HTTPStatus.FORBIDDEN, reason)
            return False
        if not self._is_page_request() and not self._has_token():
            self._refuse(HTTPStatus.UNAUTHORIZED, _TOKEN_REFUSED)
            return False
        return True

    def _refuse(self, status: HTTPStatus, reason: str) -> None:
        """Answer an error without reading the request body, then close the connection.

        On a kept-alive connection, BaseHTTPRequestHandler.handle would read
        the unread body as the next request.
        """
        self.close_connection = True
        self._send_json({"error": reason}, status=status, close=True)

    def _is_page_request(self) -> bool:
        """Whether the request asks for the wizard page, which needs no token.

        The browser loads the page from the address tf-wizard printed and
        never sends the #token=... fragment, so the page cannot carry it.
        """
        return self.command in ("GET", "HEAD") and self.path in _PAGE_PATHS

    def _has_token(self) -> bool:
        """Whether the request carries this run's token.

        Any local process, and any other user on the machine, can connect to
        127.0.0.1, and the Origin and Host checks stop only browsers.
        """
        sent = self.headers.get(_TOKEN_HEADER, "").encode("utf-8", errors="replace")
        expected = self._token.encode("utf-8")
        return bool(expected) and hmac.compare_digest(sent, expected)

    def do_GET(self) -> None:  # noqa: N802
        """Serve wizard HTML on GET / and answer GET /api/session."""
        if self.path in _PAGE_PATHS:
            self._send_html(self._wizard_html)
        elif self.path == "/api/session":
            self._handle_session()
        else:
            self.send_error(HTTPStatus.NOT_FOUND)

    def _handle_session(self) -> None:
        """GET /api/session: answer 204 to a request that carries this run's token.

        parse_request answers 401 to any other. The page asks after an API
        request fails with no answer: the server refuses an upload before
        it reads the body, and the browser can report the closed connection
        instead of the 401.
        """
        self.send_response(HTTPStatus.NO_CONTENT)
        self.end_headers()

    def _own_origins(self) -> set[str]:
        """Host values this server answers to: localhost or 127.0.0.1 on its port."""
        address = self.server.server_address
        if not isinstance(address, tuple):
            return set()
        port = address[1]
        return {f"localhost:{port}", f"127.0.0.1:{port}"}

    def _foreign_request_reason(self) -> str | None:
        """Why the request did not come from the wizard page, or None.

        A web page the user has open elsewhere can POST to this server: a
        form or a text/plain fetch needs no CORS preflight. The Origin
        header names that page, and a Host other than localhost means DNS
        rebinding, which also lets that page read the answers to GET and
        HEAD. Clients outside a browser (curl) send no Origin.
        """
        if self.headers.get("Host", "") not in self._own_origins():
            return "Host must be localhost or 127.0.0.1 on the wizard's port"
        origin = self.headers.get("Origin")
        if origin is not None and origin not in {f"http://{o}" for o in self._own_origins()}:
            return "Requests from other origins are not accepted"
        return None

    def do_POST(self) -> None:  # noqa: N802
        """Handle API endpoints."""
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if self.path in _JSON_ENDPOINTS and content_type != "application/json":
            self._refuse(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Content-Type must be application/json")
            return

        if self.path == "/api/validate":
            self._handle_validate()
        elif self.path == "/api/upload-bom":
            self._handle_upload_bom()
        elif self.path == "/api/generate":
            self._handle_generate()
        elif self.path == "/api/prefill-certifications":
            self._handle_prefill_certifications()
        elif self.path == "/api/ingest-mud":
            self._handle_ingest_mud()
        else:
            self.send_error(HTTPStatus.NOT_FOUND)

    def _read_json_body(self) -> dict[str, Any]:
        """Read and parse the JSON request body.

        Raises json.JSONDecodeError when the body is not a JSON object, so each
        handler answers it with the same 400 as for malformed JSON.
        """
        content_length = int(self.headers.get("Content-Length", 0))
        text = self.rfile.read(content_length).decode("utf-8")
        data = json.loads(text)
        if not isinstance(data, dict):
            raise json.JSONDecodeError("Request body must be a JSON object", text, 0)
        return data

    def _send_json(self, data: dict[str, Any], status: int = 200, *, close: bool = False) -> None:
        """Send a JSON response, without the body when answering HEAD.

        close tells the client that the server closes the connection after it.
        """
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if close:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_html(self, content: str) -> None:
        """Send an HTML response."""
        body = content.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle_validate(self) -> None:
        """POST /api/validate: validate a Markdown template."""
        try:
            data = self._read_json_body()
            template_md = data.get("template_md", "")

            if not template_md.strip():
                self._send_json(
                    {
                        "valid": False,
                        "errors": ["Template is empty"],
                        "warnings": [],
                    }
                )
                return

            errors: list[str] = []
            warnings: list[str] = []

            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".md", delete=False, encoding="utf-8"
            ) as f:
                f.write(template_md)
                temp_path = Path(f.name)

            try:
                from techfacts.cli.md_parser import parse_markdown_template

                parsed = parse_markdown_template(temp_path)

                identity = parsed.get("product_identity", {})
                if isinstance(identity, dict):
                    if not identity.get("vendor"):
                        errors.append("Product Identity: Vendor is required")
                    if not identity.get("product_name"):
                        errors.append("Product Identity: Product Name is required")
                    if not identity.get("version"):
                        errors.append("Product Identity: Version is required")
                else:
                    errors.append("Product Identity: The section must be an object of fields")

                _find_todos(parsed, "", warnings)

            except Exception as e:
                message = _client_message(e, {temp_path: "template"})
                errors.append(f"Parse error: {message}")
            finally:
                temp_path.unlink(missing_ok=True)

            self._send_json(
                {
                    "valid": len(errors) == 0,
                    "errors": errors,
                    "warnings": warnings,
                }
            )

        except json.JSONDecodeError:
            self._send_json(
                {
                    "valid": False,
                    "errors": ["Invalid JSON in request body"],
                    "warnings": [],
                },
                status=400,
            )

    def _handle_prefill_certifications(self) -> None:
        """POST /api/prefill-certifications: apply certification pre-fills.

        Request body: {"certifications": ["SOC 2 Type II", "ISO 27001", ...]}

        Response: {
            "matched": [...],
            "unrecognized": [...],
            "pre_fills": [{path, value, confidence, sources, basis}, ...],
            "list_appends": {...},
            "remaining_sections": [...],
            "warnings": [...],
            "summary": "..."
        }
        """
        try:
            data = self._read_json_body()
            certifications = data.get("certifications", [])

            if not isinstance(certifications, list):
                self._send_json(
                    {"error": "'certifications' must be a list of strings"},
                    status=400,
                )
                return

            from techfacts.cli.certification_prefill import build_prefill_summary_for_wizard

            result = build_prefill_summary_for_wizard(certifications)
            self._send_json(result)

        except json.JSONDecodeError:
            self._send_json(
                {"error": "Invalid JSON in request body"},
                status=400,
            )
        except Exception as exc:
            logger.exception("Error in prefill-certifications handler")
            self._send_json({"error": _client_message(exc)}, status=500)

    def _handle_upload_bom(self) -> None:
        """POST /api/upload-bom: upload and analyze a BOM file."""
        try:
            content_type = self.headers.get("Content-Type", "")
            if "multipart/form-data" not in content_type:
                self._refuse(HTTPStatus.BAD_REQUEST, "Expected multipart/form-data")
                return

            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length)

            try:
                parts = _parse_multipart_form(body, content_type)
            except ValueError as exc:
                self._send_json({"error": str(exc)}, status=400)
                return

            file_part = parts.get("file")
            if file_part is None:
                self._send_json({"error": "No file found in upload"}, status=400)
                return

            filename = file_part["filename"] or "unknown"

            try:
                bom_data = json.loads(file_part["content"])
            except json.JSONDecodeError:
                self._send_json({"error": "File is not valid JSON"}, status=400)
                return

            result = _analyze_bom(bom_data, filename)
            self._send_json(result)

        except Exception as e:
            logger.exception("Error in upload-bom handler")
            self._send_json({"error": _client_message(e)}, status=500)

    def _handle_ingest_mud(self) -> None:
        """Handle POST /api/ingest-mud: map a MUD file onto network requirements.

        Request: multipart/form-data with:
          - file: the MUD JSON file content.
          - template_md: the wizard's current template textarea content
            (used to extract already-declared network_requirements for
            conflict detection).

        Response: build_mud_summary_for_wizard's return shape:
        {network_requirements, metadata, conflicts, skipped, warnings,
        summary}. build_mud_summary_for_wizard never raises (every
        failure mode degrades to an empty result plus a warning), so
        this handler's try/except only covers the multipart- and
        template-parsing steps around it.
        """
        temp_names: dict[Path, str] = {}
        try:
            content_type = self.headers.get("Content-Type", "")
            if "multipart/form-data" not in content_type:
                self._refuse(HTTPStatus.BAD_REQUEST, "Expected multipart/form-data")
                return

            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length)

            try:
                parts = _parse_multipart_form(body, content_type)
            except ValueError as exc:
                self._send_json({"error": str(exc)}, status=400)
                return

            file_part = parts.get("file")
            if file_part is None:
                self._send_json({"error": "No MUD file found in upload"}, status=400)
                return

            template_md = ""
            template_part = parts.get("template_md")
            if template_part is not None:
                template_md = template_part["content"].decode("utf-8", errors="replace")

            existing_requirements: list[dict[str, Any]] = []
            if template_md.strip():
                from techfacts.cli.md_parser import parse_markdown_template
                from techfacts.validation.file_loaders import (
                    template_items,
                    template_profiles,
                    template_section,
                )

                with tempfile.NamedTemporaryFile(
                    mode="w", suffix=".md", delete=False, encoding="utf-8"
                ) as f:
                    f.write(template_md)
                    template_temp_path = Path(f.name)
                temp_names[template_temp_path] = "template"
                try:
                    parsed_template = parse_markdown_template(template_temp_path)
                    connectivity = template_section(
                        template_profiles(parsed_template), "connectivity"
                    )
                    existing_requirements = template_items(connectivity, "network_requirements")
                finally:
                    template_temp_path.unlink(missing_ok=True)

            with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
                f.write(file_part["content"])
                mud_temp_path = Path(f.name)
            temp_names[mud_temp_path] = _upload_name(file_part["filename"], "mud.json")

            try:
                from techfacts.cli.mud_ingestion import build_mud_summary_for_wizard

                result = build_mud_summary_for_wizard(str(mud_temp_path), existing_requirements)
                # The warnings name the file they read: show the upload's name,
                # not the server's temp path
                result["warnings"] = [
                    _client_message(warning, temp_names) for warning in result["warnings"]
                ]
                self._send_json(result)
            finally:
                mud_temp_path.unlink(missing_ok=True)

        except Exception as e:
            logger.exception("Error in ingest-mud handler")
            self._send_json({"error": _client_message(e, temp_names)}, status=500)

    def _handle_generate(self) -> None:
        """Handle POST /api/generate: generate artifact and HTML label.

        Request body (JSON): {"template_md": str, "bom_files":
        [{"filename": str, "content": str}, ...]}. At least one BOM file
        is required. BOMLoader.load_boms raises ValueError on an empty
        path list (bom_loader.py:82-83), and the wizard has no other way
        to supply inventory data (a template's own bom_references, if
        any, point at paths on the vendor's machine, not this server).
        Returns 400 if bom_files is missing or empty, rather than letting
        that ValueError surface as a 500 three calls down the stack.

        Response: {"artifact_json": {...}, "label_html": "<html>...",
        "compliance": {...}}.
        """
        temp_names: dict[Path, str] = {}
        try:
            data = self._read_json_body()
            template_md = data.get("template_md", "")
            bom_files_payload = data.get("bom_files", [])

            if not template_md.strip():
                self._send_json({"error": "Template is empty"}, status=400)
                return

            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".md", delete=False, encoding="utf-8"
            ) as f:
                f.write(template_md)
                template_temp_path = Path(f.name)
            temp_names[template_temp_path] = "template"

            bom_temp_paths: list[Path] = []
            try:
                from techfacts.cli.md_parser import parse_markdown_template
                from techfacts.cli.workflows.generate import check_required_sections
                from techfacts.exceptions import TemplateError

                try:
                    vendor_template = parse_markdown_template(template_temp_path)
                except ValueError:
                    # parse_markdown_template raises when the template has no
                    # recognized sections at all (md_parser.py:409). Treat that
                    # the same as "missing product_identity/vendor_governance"
                    # below, rather than letting it fall through to the
                    # generic 500 handler.
                    vendor_template = {}

                try:
                    check_required_sections(vendor_template)
                except TemplateError as exc:
                    self._send_json({"error": str(exc)}, status=400)
                    return

                if not bom_files_payload:
                    self._send_json(
                        {"error": "Upload at least one BOM file before generating a label"},
                        status=400,
                    )
                    return

                for bom_entry in bom_files_payload:
                    content = bom_entry.get("content", "")
                    # The temp name takes nothing from the upload's file name: every
                    # BOM loads as JSON whatever it is called, and the page only
                    # offers .json files
                    with tempfile.NamedTemporaryFile(
                        mode="w", suffix=".json", delete=False, encoding="utf-8"
                    ) as bf:
                        bf.write(content)
                        bom_temp_paths.append(Path(bf.name))
                    temp_names[bom_temp_paths[-1]] = _upload_name(
                        bom_entry.get("filename"), "bom.json"
                    )

                from techfacts.baselines.registry import BaselineRegistry
                from techfacts.cli.workflows.generate import generate_artifact

                registry = BaselineRegistry()
                baselines = tuple(
                    b
                    for b in registry.list_baselines()
                    if "DEPRECATED" not in b and "DISABLED" not in b
                )

                artifact, baseline_results = generate_artifact(
                    vendor_template=vendor_template,
                    bom_files=tuple(str(p) for p in bom_temp_paths),
                    sbom=None,
                    vex=None,
                    baselines=baselines,
                    interactive=False,
                    sbom_summary=False,
                )

                with tempfile.NamedTemporaryFile(suffix=".html", delete=False) as label_f:
                    label_temp_path = Path(label_f.name)
                try:
                    from techfacts.reporting.bom_breakdown import load_bom_documents
                    from techfacts.reporting.label_generator import generate_html_label

                    # The uploads sit under temp names that carry no BOM type, so
                    # the breakdown reads each file's content to classify it.
                    generate_html_label(
                        artifact,
                        baseline_results,
                        str(label_temp_path),
                        bom_documents=load_bom_documents(bom_temp_paths),
                    )
                    label_html = label_temp_path.read_text(encoding="utf-8")
                finally:
                    label_temp_path.unlink(missing_ok=True)

                compliance = {
                    "baselines_checked": len(baselines),
                    "note": "Generated via tf-wizard (connected mode); artifact is unsigned.",
                }

                self._send_json(
                    {
                        "artifact_json": artifact.model_dump(
                            mode="json", by_alias=True, exclude_none=True
                        ),
                        "label_html": label_html,
                        "compliance": compliance,
                    }
                )

            finally:
                template_temp_path.unlink(missing_ok=True)
                for p in bom_temp_paths:
                    p.unlink(missing_ok=True)

        except json.JSONDecodeError:
            self._send_json({"error": "Invalid JSON in request body"}, status=400)
        except Exception as e:
            logger.exception("Error in generate handler")
            self._send_json({"error": _client_message(e, temp_names)}, status=500)


def _parse_multipart_form(body: bytes, content_type: str) -> dict[str, dict[str, Any]]:
    """Parse a multipart/form-data body into named parts.

    Generalizes the boundary/part-splitting logic _handle_upload_bom used
    to hand-roll for a single "file" part, so a handler needing more than
    one named part (a file plus a text field, for /api/ingest-mud)
    doesn't duplicate it.

    Returns a dict keyed by each part's name="..." attribute. Each value
    is {"content": bytes, "filename": str | None}. filename is None for
    a plain text field and the original filename for a file part.

    Raises:
        ValueError: If content_type has no boundary, or no named part is
            found in the body.
    """
    boundary = None
    for segment in content_type.split(";"):
        segment = segment.strip()
        if segment.startswith("boundary="):
            boundary = segment.split("=", 1)[1].strip('"')
            break
    if not boundary:
        raise ValueError("Missing boundary in Content-Type")

    boundary_bytes = boundary.encode()
    parts: dict[str, dict[str, Any]] = {}

    for raw_part in body.split(b"--" + boundary_bytes):
        if b"Content-Disposition" not in raw_part:
            continue
        headers_end = raw_part.find(b"\r\n\r\n")
        if headers_end == -1:
            continue
        headers_raw = raw_part[:headers_end].decode("utf-8", errors="replace")

        name = None
        filename = None
        for h in headers_raw.split("\r\n"):
            if "name=" not in h:
                continue
            for token in h.split(";"):
                token = token.strip()
                if token.startswith("filename="):
                    fn_start = token.find('"') + 1
                    fn_end = token.find('"', fn_start)
                    if fn_end > fn_start:
                        filename = token[fn_start:fn_end]
                elif token.startswith("name="):
                    n_start = token.find('"') + 1
                    n_end = token.find('"', n_start)
                    if n_end > n_start:
                        name = token[n_start:n_end]

        if not name:
            continue

        content = raw_part[headers_end + 4 :]
        if content.endswith(b"\r\n"):
            content = content[:-2]

        parts[name] = {"content": content, "filename": filename}

    if not parts:
        raise ValueError("No named parts found in multipart body")

    return parts


def _find_todos(obj: Any, path: str, warnings: list[str]) -> None:
    """Recursively find TODO placeholders in parsed template data."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            _find_todos(value, f"{path}.{key}" if path else key, warnings)
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            _find_todos(item, f"{path}[{i}]", warnings)
    elif isinstance(obj, str) and obj.strip().upper().startswith("TODO"):
        warnings.append(f"{path}: Still contains TODO placeholder")


def _analyze_bom(bom_data: dict, filename: str) -> dict:
    """Analyze a BOM file and return metadata."""
    if bom_data.get("bomFormat") == "CycloneDX":
        components = bom_data.get("components", [])
        vulns = bom_data.get("vulnerabilities", [])
        return {
            "filename": filename,
            "format": "cyclonedx",
            "bom_type": "sbom" if not vulns else "vex",
            "components": len(components),
            "vulnerabilities": len(vulns),
        }

    if "spdxVersion" in bom_data:
        packages = bom_data.get("packages", [])
        return {
            "filename": filename,
            "format": "spdx",
            "bom_type": "sbom",
            "components": len(packages),
            "vulnerabilities": 0,
        }

    if bom_data.get("document", {}).get("category") == "csaf_vex":
        vulns = bom_data.get("vulnerabilities", [])
        return {
            "filename": filename,
            "format": "csaf",
            "bom_type": "vex",
            "components": 0,
            "vulnerabilities": len(vulns),
        }

    return {
        "filename": filename,
        "format": "unknown",
        "bom_type": "unknown",
        "components": 0,
        "vulnerabilities": 0,
    }


def _prepare_wizard_html(wizard_html_path: Path) -> str:
    """Read wizard HTML and inject connected-mode flag."""
    html = wizard_html_path.read_text(encoding="utf-8")
    inject = "window.TF_CONNECTED = true;\n"
    html = html.replace(
        "// === SECTION_DATA_START ===",
        f"{inject}// === SECTION_DATA_START ===",
    )
    return html


def find_wizard_html() -> Path | None:
    """Return the wizard page that ships in the package, or None if it is missing.

    The server never looks in the working directory: a page found there would
    run on the wizard's origin, with its stored drafts and its API.
    """
    return _WIZARD_HTML_PATH if _WIZARD_HTML_PATH.is_file() else None


class _WizardHTTPServer(HTTPServer):
    """HTTPServer that listens without a reverse DNS lookup.

    HTTPServer.server_bind sets server_name from socket.getfqdn() on the bind
    address, and the socket does not listen until that returns. On macOS the
    lookup of 127.0.0.1 is a DNS query: seconds on a cold cache, and the full
    DNS timeout on a machine with no network. Nothing here reads server_name.
    """

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        host, port = self.socket.getsockname()[:2]
        self.server_name = host
        self.server_port = port


def start_server(port: int = 8321, open_browser: bool = True) -> None:
    """Start the wizard HTTP server.

    Raises:
        click.ClickException: The wizard page is missing from the package.
            Click prints the message and exits with status 1.
    """
    wizard_html_path = find_wizard_html()
    if wizard_html_path is None:
        raise click.ClickException(_WIZARD_MISSING)

    wizard_html = _prepare_wizard_html(wizard_html_path)
    # The API answers only requests that carry this token. The address below
    # hands it to the page in the fragment, which the browser never sends,
    # so the page HTML and the server's access log never hold it.
    token = secrets.token_urlsafe(32)
    handler = partial(WizardHandler, wizard_html=wizard_html, token=token)
    server = _WizardHTTPServer(("127.0.0.1", port), handler)

    # The address the socket listens on. localhost can resolve to ::1 or to
    # another server, and the browser keeps drafts per address.
    url = f"http://127.0.0.1:{server.server_address[1]}/#token={token}"
    console.print(f"\n[bold cyan]TechFacts Wizard[/bold cyan] running at [link={url}]{url}[/link]")
    console.print("[dim]Press Ctrl+C to stop[/dim]\n")

    if open_browser:
        webbrowser.open(url)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        console.print("\n[yellow]Wizard server stopped.[/yellow]")
    finally:
        server.server_close()


@click.command("wizard")
@click.option(
    "--port",
    "-p",
    type=int,
    default=8321,
    show_default=True,
    help="Port for the local wizard server.",
)
@click.option(
    "--browser/--no-browser",
    default=True,
    show_default=True,
    help="Automatically open browser.",
)
def wizard(port: int, browser: bool) -> None:
    """Start the TechFacts template wizard in your browser.

    Launches a local web server that serves an interactive form for
    creating TechFacts vendor templates. The wizard guides you through
    each section with contextual help and validation.

    The wizard page ships in the techfacts package, and tf-wizard serves
    only that copy. To use the wizard without a server, open
    docs/wizard/index.html from a checkout of
    https://github.com/walmartlabs/techfacts in a browser.
    """
    # Generate requests log and warn about uploaded template text
    install_safe_diagnostics()
    start_server(port=port, open_browser=browser)
