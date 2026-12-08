# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for tf-wizard CLI command (connected mode)."""

import json
import re
import socket
import tempfile
import threading
import time
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from click.testing import CliRunner

from techfacts.cli.commands import wizard_cmd
from techfacts.cli.commands.wizard_cmd import wizard

_REPO_ROOT = Path(__file__).resolve().parents[3]
_FIXTURE_MUD_PATH = (
    Path(__file__).resolve().parents[2] / "fixtures" / "mud" / "sample-device-mud.json"
)
_TOKEN_HEADER = "X-TechFacts-Token"

# The address each wizard server opened, by port
_OPENED: dict[int, str] = {}


@pytest.fixture(autouse=True)
def _record_opened_addresses(monkeypatch):
    """Record the address tf-wizard opens instead of starting a browser."""

    def record(url: str) -> bool:
        port = urlsplit(url).port
        assert port is not None, url
        _OPENED[port] = url
        return True

    monkeypatch.setattr(wizard_cmd.webbrowser, "open", record)


def _token_in(url: str) -> str:
    """The token in the #token=... fragment of the address tf-wizard opened."""
    return parse_qs(urlsplit(url).fragment)["token"][0]


def _build_multipart_body(
    fields: dict[str, str], files: dict[str, tuple[str, bytes]]
) -> tuple[bytes, str]:
    """Build a multipart/form-data body for testing.

    Returns (body, content_type). fields maps part name -> text value;
    files maps part name -> (filename, raw content).
    """
    boundary = "TESTBOUNDARY123"
    lines: list[bytes] = []
    for name, value in fields.items():
        lines.append(f"--{boundary}".encode())
        lines.append(f'Content-Disposition: form-data; name="{name}"'.encode())
        lines.append(b"")
        lines.append(value.encode())
    for name, (filename, content) in files.items():
        lines.append(f"--{boundary}".encode())
        lines.append(
            f'Content-Disposition: form-data; name="{name}"; filename="{filename}"'.encode()
        )
        lines.append(b"")
        lines.append(content)
    lines.append(f"--{boundary}--".encode())
    body = b"\r\n".join(lines)
    return body, f"multipart/form-data; boundary={boundary}"


def _raw_request(
    port: int, method: str, path: str, headers: dict[str, str], body: bytes = b""
) -> bytes:
    """One HTTP/1.1 request as bytes, for tests that send on a raw socket."""
    fields = {"Host": f"127.0.0.1:{port}", **headers}
    if body:
        fields["Content-Length"] = str(len(body))
    head = "".join(f"{name}: {value}\r\n" for name, value in fields.items())
    return f"{method} {path} HTTP/1.1\r\n{head}\r\n".encode() + body


def _read_until_closed(client: socket.socket) -> tuple[bytes, bool]:
    """Everything the server sent, and whether it then closed the connection."""
    reply = b""
    try:
        while chunk := client.recv(65536):
            reply += chunk
    except TimeoutError:
        return reply, False
    return reply, True


def test_parse_multipart_form_extracts_file_and_text_field():
    from techfacts.cli.commands.wizard_cmd import _parse_multipart_form

    body, content_type = _build_multipart_body(
        fields={"template_md": "# Hello"},
        files={"file": ("mud.json", b'{"ietf-mud:mud": {}}')},
    )
    parts = _parse_multipart_form(body, content_type)

    assert parts["template_md"]["content"] == b"# Hello"
    assert parts["template_md"]["filename"] is None
    assert parts["file"]["content"] == b'{"ietf-mud:mud": {}}'
    assert parts["file"]["filename"] == "mud.json"


def test_parse_multipart_form_missing_boundary_raises():
    from techfacts.cli.commands.wizard_cmd import _parse_multipart_form

    with pytest.raises(ValueError, match="boundary"):
        _parse_multipart_form(b"irrelevant", "multipart/form-data")


def test_parse_multipart_form_no_parts_raises():
    from techfacts.cli.commands.wizard_cmd import _parse_multipart_form

    with pytest.raises(ValueError, match="No named parts"):
        _parse_multipart_form(b"--BOUNDARY--", "multipart/form-data; boundary=BOUNDARY")


@pytest.fixture()
def runner():
    return CliRunner()


def test_wizard_command_exists(runner):
    """tf-wizard command is registered and shows help."""
    result = runner.invoke(wizard, ["--help"])
    assert result.exit_code == 0
    assert "wizard" in result.output.lower() or "template" in result.output.lower()


def test_wizard_default_port(runner):
    """Default port is 8321."""
    result = runner.invoke(wizard, ["--help"])
    assert "8321" in result.output


def test_wizard_custom_port_option(runner):
    """--port option is available."""
    result = runner.invoke(wizard, ["--help"])
    assert "--port" in result.output


def test_wizard_no_browser_option(runner):
    """--no-browser option is available."""
    result = runner.invoke(wizard, ["--help"])
    assert "--no-browser" in result.output or "--browser" in result.output


class TestWizardServer:
    """Tests that start the wizard server briefly."""

    def _start_server(self, port: int) -> str:
        """Start wizard server in a background thread and return its API token.

        The server opens its address, which carries the token, in a browser;
        the _record_opened_addresses fixture records it.
        """
        thread = threading.Thread(
            target=wizard_cmd.start_server,
            kwargs={"port": port, "open_browser": True},
            daemon=True,
        )
        thread.start()
        # Wait for server to start
        for _ in range(20):
            try:
                conn = HTTPConnection("127.0.0.1", port, timeout=1)
                conn.request("GET", "/")
                conn.getresponse()
                conn.close()
                return _token_in(_OPENED[port])
            except (ConnectionRefusedError, OSError):
                time.sleep(0.1)
        pytest.fail("Server did not start within 2 seconds")

    def test_server_listens_without_a_reverse_dns_lookup(self, monkeypatch):
        """http.server.HTTPServer looks up the FQDN of 127.0.0.1 before it listens.

        On macOS that lookup is a DNS query: on a fresh CI runner it held the
        first server start past 2 seconds, and offline it waits for the DNS
        timeout.
        """
        import socket

        def reverse_dns(name: str = "") -> str:
            raise AssertionError(f"reverse DNS lookup of {name!r} before the server listens")

        monkeypatch.setattr(socket, "getfqdn", reverse_dns)

        self._start_server(18342)

    def test_serves_wizard_html(self):
        """GET / returns the wizard HTML with TF_CONNECTED flag."""
        port = 18321
        token = self._start_server(port)
        try:
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/")
            resp = conn.getresponse()
            body = resp.read().decode("utf-8")
            conn.close()

            assert resp.status == 200
            assert "text/html" in resp.getheader("Content-Type", "")
            assert "TF_CONNECTED" in body
            assert "Tech Facts" in body or "TechFacts" in body
            # The page reads the token from the address; any page source could leak it
            assert token not in body
        finally:
            pass

    def test_validate_endpoint(self):
        """POST /api/validate returns validation results."""
        port = 18322
        token = self._start_server(port)

        template_md = (
            "## Product Identity\n\n"
            "- **Vendor:** TestCo\n"
            "- **Product Name:** Widget\n"
            "- **Version:** 1.0\n"
        )
        payload = json.dumps({"template_md": template_md})

        try:
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "POST",
                "/api/validate",
                body=payload,
                headers={"Content-Type": "application/json", _TOKEN_HEADER: token},
            )
            resp = conn.getresponse()
            body = json.loads(resp.read().decode("utf-8"))
            conn.close()

            assert resp.status == 200
            assert "valid" in body
            assert "errors" in body
            assert "warnings" in body
        finally:
            pass

    def test_validate_returns_errors_for_empty(self):
        """POST /api/validate with empty template returns errors."""
        port = 18323
        token = self._start_server(port)

        payload = json.dumps({"template_md": ""})
        try:
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "POST",
                "/api/validate",
                body=payload,
                headers={"Content-Type": "application/json", _TOKEN_HEADER: token},
            )
            resp = conn.getresponse()
            body = json.loads(resp.read().decode("utf-8"))
            conn.close()

            assert resp.status == 200
            assert body["valid"] is False
        finally:
            pass

    def test_ingest_mud_endpoint_maps_fixture_to_requirements(self):
        """POST /api/ingest-mud maps a real MUD file onto network_requirements."""
        port = 18324
        token = self._start_server(port)

        mud_content = _FIXTURE_MUD_PATH.read_bytes()
        body, content_type = _build_multipart_body(
            fields={"template_md": ""},
            files={"file": ("sample-device-mud.json", mud_content)},
        )
        try:
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "POST",
                "/api/ingest-mud",
                body=body,
                headers={"Content-Type": content_type, _TOKEN_HEADER: token},
            )
            resp = conn.getresponse()
            result = json.loads(resp.read().decode("utf-8"))
            conn.close()

            assert resp.status == 200
            endpoints = {req["remote_endpoint"] for req in result["network_requirements"]}
            assert endpoints == {
                "telemetry.example.com",
                "updates.example.com",
                "admin-console.example.com",
            }
            assert len(result["skipped"]) == 2
            assert result["conflicts"] == []
        finally:
            pass

    def test_ingest_mud_endpoint_bad_json_returns_warning_not_error(self):
        """A malformed MUD file degrades to an empty result, not a 500."""
        port = 18325
        token = self._start_server(port)

        body, content_type = _build_multipart_body(
            fields={"template_md": ""},
            files={"file": ("bad.json", b"{not json")},
        )
        try:
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "POST",
                "/api/ingest-mud",
                body=body,
                headers={"Content-Type": content_type, _TOKEN_HEADER: token},
            )
            resp = conn.getresponse()
            result = json.loads(resp.read().decode("utf-8"))
            conn.close()

            assert resp.status == 200
            assert result["network_requirements"] == []
            assert len(result["warnings"]) == 1
        finally:
            pass

    def test_ingest_mud_warnings_name_the_upload_not_the_temp_file(self):
        """The server stores the upload under a temp name; the page shows the warnings."""
        import tempfile

        port = 18357
        token = self._start_server(port)

        body, content_type = _build_multipart_body(
            fields={"template_md": ""}, files={"file": ("device-mud.json", b"{}")}
        )
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            "/api/ingest-mud",
            body=body,
            headers={"Content-Type": content_type, _TOKEN_HEADER: token},
        )
        resp = conn.getresponse()
        result = json.loads(resp.read().decode("utf-8"))
        conn.close()

        assert resp.status == 200
        assert len(result["warnings"]) == 1
        assert "'device-mud.json' has no 'ietf-mud:mud' root object" in result["warnings"][0]
        for temp_dir in {tempfile.gettempdir(), str(Path(tempfile.gettempdir()).resolve())}:
            assert temp_dir not in json.dumps(result)

    def test_ingest_mud_endpoint_detects_conflict_with_template(self):
        """An existing network requirement in template_md that conflicts
        with the MUD file is surfaced in conflicts, not silently dropped."""
        port = 18326
        token = self._start_server(port)

        template_md = (
            "## Network Rules\n\n"
            "| Direction | Port | Protocol | Endpoint | Purpose | Critical |\n"
            "| --- | --- | --- | --- | --- | --- |\n"
            "| outbound | 9999 | TCP | telemetry.example.com | Manual entry | Yes |\n"
        )
        mud_content = _FIXTURE_MUD_PATH.read_bytes()
        body, content_type = _build_multipart_body(
            fields={"template_md": template_md},
            files={"file": ("sample-device-mud.json", mud_content)},
        )
        try:
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "POST",
                "/api/ingest-mud",
                body=body,
                headers={"Content-Type": content_type, _TOKEN_HEADER: token},
            )
            resp = conn.getresponse()
            result = json.loads(resp.read().decode("utf-8"))
            conn.close()

            assert resp.status == 200
            assert result["conflicts"] == [
                "MUD declares outbound telemetry.example.com 443/TCP (ACE cloud-telemetry-out), "
                "but an existing requirement for the same endpoint specifies 9999/TCP. MUD is "
                "treated as vendor-confirmed; review before removing the existing entry."
            ]
        finally:
            pass

    def test_ingest_mud_endpoint_missing_file_part_returns_400(self):
        """No 'file' part in the multipart body is a 400, not a 500."""
        port = 18327
        token = self._start_server(port)

        body, content_type = _build_multipart_body(fields={"template_md": ""}, files={})
        try:
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "POST",
                "/api/ingest-mud",
                body=body,
                headers={"Content-Type": content_type, _TOKEN_HEADER: token},
            )
            resp = conn.getresponse()
            result = json.loads(resp.read().decode("utf-8"))
            conn.close()

            assert resp.status == 400
            assert "error" in result
        finally:
            pass

    def test_generate_endpoint_returns_real_label_html(self):
        """POST /api/generate with a template and a real BOM returns
        non-null, real label_html instead of the permanent stub."""
        port = 18328
        token = self._start_server(port)

        template_md = (
            "## Product Identity\n\n"
            "- **Vendor:** TestCo\n"
            "- **Product Name:** Widget\n"
            "- **Version:** 1.0\n\n"
            "## Vendor Governance\n\n"
            "- **Certifications:** \n"
            "- **SDLC Attestation:** No\n"
        )
        sbom_path = (
            Path(__file__).resolve().parents[3]
            / "examples"
            / "bom"
            / "moxa-thingspro-gateway-sbom.json"
        )
        payload = json.dumps(
            {
                "template_md": template_md,
                "bom_files": [
                    {"filename": "sbom.json", "content": sbom_path.read_text(encoding="utf-8")}
                ],
            }
        )

        try:
            conn = HTTPConnection("127.0.0.1", port, timeout=15)
            conn.request(
                "POST",
                "/api/generate",
                body=payload,
                headers={"Content-Type": "application/json", _TOKEN_HEADER: token},
            )
            resp = conn.getresponse()
            body = json.loads(resp.read().decode("utf-8"))
            conn.close()

            assert resp.status == 200
            assert body["label_html"] is not None
            assert "<html" in body["label_html"].lower()
            assert body["artifact_json"]["product_identity"]["vendor"] == "TestCo"
        finally:
            pass

    def test_generate_endpoint_expands_every_uploaded_bom(self):
        """The label expands each uploaded BOM, whatever the upload is named.
        The wizard sends the file names a vendor chose and the server stores
        them under temp names, so the breakdown cannot depend on a
        <product>-<type>.json naming scheme."""
        port = 18332
        token = self._start_server(port)

        template_md = (
            "## Product Identity\n\n"
            "- **Vendor:** TestCo\n"
            "- **Product Name:** Widget\n"
            "- **Version:** 1.0\n\n"
            "## Vendor Governance\n\n"
            "- **Certifications:** \n"
            "- **SDLC Attestation:** No\n"
        )
        bom_dir = Path(__file__).resolve().parents[3] / "examples" / "bom"
        bom_types = ("sbom", "vex", "cbom", "hbom", "mbom", "obom", "saasbom")
        payload = json.dumps(
            {
                "template_md": template_md,
                "bom_files": [
                    {
                        "filename": f"upload-{index}.json",
                        "content": (bom_dir / f"acme-edgeguard-x9-{bom_type}.json").read_text(
                            encoding="utf-8"
                        ),
                    }
                    for index, bom_type in enumerate(bom_types)
                ],
            }
        )

        conn = HTTPConnection("127.0.0.1", port, timeout=60)
        conn.request(
            "POST",
            "/api/generate",
            body=payload,
            headers={"Content-Type": "application/json", _TOKEN_HEADER: token},
        )
        resp = conn.getresponse()
        body = json.loads(resp.read().decode("utf-8"))
        conn.close()

        assert resp.status == 200
        for title in (
            "Software Bill of Materials (SBOM)",
            "Vulnerability Exploitability eXchange (VEX)",
            "Cryptographic Bill of Materials (CBOM)",
            "Hardware Bill of Materials (HBOM)",
            "Manufacturing Bill of Materials (MBOM)",
            "Operations Bill of Materials (OBOM)",
            "Software-as-a-Service BOM (SaaSBOM)",
        ):
            assert title in body["label_html"]

    def test_generate_endpoint_null_filename_falls_back_to_default_suffix(self):
        """A bom_files entry with filename explicitly null (present, not
        absent) must not 500: Path(None) raises TypeError if the filename
        default is only applied via dict.get's missing-key fallback."""
        port = 18331
        token = self._start_server(port)

        template_md = (
            "## Product Identity\n\n"
            "- **Vendor:** TestCo\n"
            "- **Product Name:** Widget\n"
            "- **Version:** 1.0\n\n"
            "## Vendor Governance\n\n"
            "- **Certifications:** \n"
            "- **SDLC Attestation:** No\n"
        )
        sbom_path = (
            Path(__file__).resolve().parents[3]
            / "examples"
            / "bom"
            / "moxa-thingspro-gateway-sbom.json"
        )
        payload = json.dumps(
            {
                "template_md": template_md,
                "bom_files": [{"filename": None, "content": sbom_path.read_text(encoding="utf-8")}],
            }
        )

        try:
            conn = HTTPConnection("127.0.0.1", port, timeout=15)
            conn.request(
                "POST",
                "/api/generate",
                body=payload,
                headers={"Content-Type": "application/json", _TOKEN_HEADER: token},
            )
            resp = conn.getresponse()
            body = json.loads(resp.read().decode("utf-8"))
            conn.close()

            assert resp.status == 200
            assert body["label_html"] is not None
        finally:
            pass

    @pytest.mark.parametrize(
        ("port", "filename"),
        [(18358, "sbom.json\x00"), (18359, "sbom." + "x" * 300)],
        ids=["nul-byte", "300-character-extension"],
    )
    def test_generate_endpoint_temp_names_take_nothing_from_the_upload_name(self, port, filename):
        """The server stores each BOM upload under a temp name. When the temp
        name took its extension from the upload's file name, a NUL byte or a
        300-character extension in that name failed the request with a 500."""
        token = self._start_server(port)

        template_md = (
            "## Product Identity\n\n"
            "- **Vendor:** TestCo\n"
            "- **Product Name:** Widget\n"
            "- **Version:** 1.0\n\n"
            "## Vendor Governance\n\n"
            "- **Certifications:** \n"
            "- **SDLC Attestation:** No\n"
        )
        sbom_path = _REPO_ROOT / "examples" / "bom" / "moxa-thingspro-gateway-sbom.json"
        payload = json.dumps(
            {
                "template_md": template_md,
                "bom_files": [
                    {"filename": filename, "content": sbom_path.read_text(encoding="utf-8")}
                ],
            }
        )

        conn = HTTPConnection("127.0.0.1", port, timeout=15)
        conn.request(
            "POST",
            "/api/generate",
            body=payload,
            headers={"Content-Type": "application/json", _TOKEN_HEADER: token},
        )
        resp = conn.getresponse()
        body = json.loads(resp.read().decode("utf-8"))
        conn.close()

        assert resp.status == 200, body
        assert body["artifact_json"]["product_identity"]["vendor"] == "TestCo"

    def test_generate_endpoint_no_bom_files_returns_400(self):
        """No bom_files is a clean 400 ('upload at least one BOM'), not a
        500 from BOMLoader.load_boms's own ValueError three layers down."""
        port = 18330
        token = self._start_server(port)

        template_md = (
            "## Product Identity\n\n"
            "- **Vendor:** TestCo\n"
            "- **Product Name:** Widget\n"
            "- **Version:** 1.0\n\n"
            "## Vendor Governance\n\n"
            "- **Certifications:** \n"
            "- **SDLC Attestation:** No\n"
        )
        payload = json.dumps({"template_md": template_md, "bom_files": []})

        try:
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "POST",
                "/api/generate",
                body=payload,
                headers={"Content-Type": "application/json", _TOKEN_HEADER: token},
            )
            resp = conn.getresponse()
            body = json.loads(resp.read().decode("utf-8"))
            conn.close()

            assert resp.status == 400
            assert "BOM" in body["error"]
        finally:
            pass

    def test_generate_endpoint_missing_required_fields_returns_400(self):
        """A template missing product_identity/vendor_governance is a
        clean 400, not a 500 KeyError traceback."""
        port = 18329
        token = self._start_server(port)

        template_md = "## Some Other Section\n\n- **Note:** nothing useful here\n"
        payload = json.dumps({"template_md": template_md})

        try:
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "POST",
                "/api/generate",
                body=payload,
                headers={"Content-Type": "application/json", _TOKEN_HEADER: token},
            )
            resp = conn.getresponse()
            body = json.loads(resp.read().decode("utf-8"))
            conn.close()

            assert resp.status == 400
            assert "error" in body
            assert "product_identity" in body["error"] or "vendor_governance" in body["error"]
        finally:
            pass

    def test_generate_endpoint_section_that_is_not_an_object_returns_400(self):
        """A JSON block can set product_identity to text; that used to be a 500 TypeError."""
        port = 18333
        token = self._start_server(port)

        template_md = (
            '## Product Identity\n\n```json\n"n/a"\n```\n\n'
            "## Vendor Governance\n\n- **SDLC Attestation:** No\n"
        )
        sbom = _REPO_ROOT / "examples" / "bom" / "moxa-thingspro-gateway-sbom.json"
        payload = json.dumps(
            {
                "template_md": template_md,
                "bom_files": [{"filename": "sbom.json", "content": sbom.read_text("utf-8")}],
            }
        )

        conn = HTTPConnection("127.0.0.1", port, timeout=30)
        conn.request(
            "POST",
            "/api/generate",
            body=payload,
            headers={"Content-Type": "application/json", _TOKEN_HEADER: token},
        )
        resp = conn.getresponse()
        body = json.loads(resp.read().decode("utf-8"))
        conn.close()

        assert resp.status == 400
        assert (
            body["error"] == "Vendor template sections must be objects of fields: product_identity"
        )

    def test_validate_endpoint_section_that_is_not_an_object_is_an_error(self):
        """That used to be "Parse error: 'str' object has no attribute 'get'"."""
        port = 18335
        token = self._start_server(port)

        template_md = (
            '## Product Identity\n\n```json\n"n/a"\n```\n\n'
            '## Cloud\n\n```json\n{"data_residency": "TODO"}\n```\n'
        )
        payload = json.dumps({"template_md": template_md})

        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            "/api/validate",
            body=payload,
            headers={"Content-Type": "application/json", _TOKEN_HEADER: token},
        )
        resp = conn.getresponse()
        body = json.loads(resp.read().decode("utf-8"))
        conn.close()

        assert body["errors"] == ["Product Identity: The section must be an object of fields"]
        assert len(body["warnings"]) == 1, "the TODO scan still runs"

    def test_ingest_mud_endpoint_ignores_requirements_that_are_not_a_list(self):
        """A JSON block can set network_requirements to text; that used to be a 500."""
        port = 18334
        token = self._start_server(port)

        template_md = (
            '## Connectivity\n\n```json\n{"network_requirements": "see the MUD file"}\n```\n'
        )
        body, content_type = _build_multipart_body(
            fields={"template_md": template_md},
            files={"file": ("sample-device-mud.json", _FIXTURE_MUD_PATH.read_bytes())},
        )

        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            "/api/ingest-mud",
            body=body,
            headers={"Content-Type": content_type, _TOKEN_HEADER: token},
        )
        resp = conn.getresponse()
        result = json.loads(resp.read().decode("utf-8"))
        conn.close()

        assert resp.status == 200
        assert len(result["network_requirements"]) == 3
        assert result["conflicts"] == []

    def test_validate_endpoint_body_that_is_not_an_object_returns_400(self):
        """A JSON body that is not an object used to crash the handler, with no reply."""
        port = 18336
        token = self._start_server(port)

        for raw_body in ("[]", '"template"', "null", "7"):
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "POST",
                "/api/validate",
                body=raw_body,
                headers={"Content-Type": "application/json", _TOKEN_HEADER: token},
            )
            resp = conn.getresponse()
            body = json.loads(resp.read().decode("utf-8"))
            conn.close()

            assert resp.status == 400, raw_body
            assert body["valid"] is False
            assert body["errors"] == ["Invalid JSON in request body"]


def test_the_wizard_opens_at_the_address_it_listens_on(monkeypatch):
    """The server listens on 127.0.0.1, and localhost can resolve to ::1 or to
    another server. Drafts in browser storage also belong to the address."""
    opened, printed = _launch(monkeypatch, 18345)

    assert len(opened) == 1
    assert opened[0].startswith(f"http://127.0.0.1:{18345}/")
    assert opened[0] in printed
    assert "localhost" not in printed


def _launch(monkeypatch, port: int) -> tuple[list[str], str]:
    """Start tf-wizard's server, then return the addresses it opened and its output."""
    from io import StringIO

    from rich.console import Console

    opened: list[str] = []
    printed = StringIO()
    monkeypatch.setattr(wizard_cmd.webbrowser, "open", opened.append)
    monkeypatch.setattr(wizard_cmd, "console", Console(file=printed, width=200))

    threading.Thread(
        target=wizard_cmd.start_server,
        kwargs={"port": port, "open_browser": True},
        daemon=True,
    ).start()
    for _ in range(50):
        if opened:
            break
        time.sleep(0.1)
    return opened, printed.getvalue()


class TestWizardApiToken:
    """Only a client with the token in the address tf-wizard printed can use its API.

    Any local process, and any other user on the machine, can connect to
    127.0.0.1. The Origin and Host checks stop only browsers.
    """

    _start_server = TestWizardServer._start_server

    _GENERATE = json.dumps(
        {
            "template_md": (
                "## Product Identity\n\n- **Vendor:** TestCo\n- **Product Name:** Widget\n"
                "- **Version:** 1.0\n\n## Vendor Governance\n\n- **SDLC Attestation:** No\n"
            ),
            "bom_files": [{"filename": "sbom.json", "content": '{"bomFormat": "CycloneDX"}'}],
        }
    )

    @staticmethod
    def _request(port: int, method: str, path: str, headers: dict[str, str], body=None):
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        payload = resp.read().decode("utf-8")
        conn.close()
        return resp, payload

    def test_the_printed_address_carries_a_fresh_token(self, monkeypatch):
        """The fragment never reaches the server, so only the page reads it."""
        first, printed = _launch(monkeypatch, 18346)
        second, _ = _launch(monkeypatch, 18347)

        assert first[0].startswith("http://127.0.0.1:18346/#token=")
        assert first[0] in printed
        assert len(_token_in(first[0])) >= 43
        assert _token_in(first[0]) != _token_in(second[0])

    @pytest.mark.parametrize(
        ("port", "sent"),
        [
            (18348, None),
            (18349, ""),
            (18350, "wrong-token"),
            (18351, "LONGER"),
            (18352, "SHORTER"),
        ],
        ids=["missing", "empty", "wrong", "longer", "shorter"],
    )
    def test_generate_without_the_token_is_refused_before_it_runs(self, monkeypatch, port, sent):
        called: list[object] = []
        monkeypatch.setattr(
            wizard_cmd.WizardHandler, "_handle_generate", lambda handler: called.append(handler)
        )
        token = self._start_server(port)
        headers = {"Content-Type": "application/json"}
        if sent is not None:
            headers[_TOKEN_HEADER] = {"LONGER": token + "x", "SHORTER": token[:-1]}.get(sent, sent)

        resp, payload = self._request(port, "POST", "/api/generate", headers, self._GENERATE)

        assert resp.status == 401
        assert "address tf-wizard printed" in json.loads(payload)["error"]
        assert called == []

    def test_the_right_token_reaches_the_api(self):
        port = 18353
        token = self._start_server(port)

        resp, payload = self._request(
            port,
            "POST",
            "/api/validate",
            {"Content-Type": "application/json", _TOKEN_HEADER: token},
            json.dumps({"template_md": ""}),
        )

        assert resp.status == 200
        assert json.loads(payload)["errors"] == ["Template is empty"]

    def test_every_endpoint_and_method_needs_the_token(self):
        port = 18354
        self._start_server(port)
        form, form_type = _build_multipart_body(
            fields={}, files={"file": ("bom.json", b'{"bomFormat": "CycloneDX"}')}
        )

        for method, path, body, content_type in (
            ("POST", "/api/validate", "{}", "application/json"),
            ("POST", "/api/prefill-certifications", "{}", "application/json"),
            ("POST", "/api/upload-bom", form, form_type),
            ("POST", "/api/ingest-mud", form, form_type),
            ("POST", "/api/unknown", "{}", "application/json"),
            ("GET", "/api/validate", None, "application/json"),
            ("HEAD", "/api/validate", None, "application/json"),
            ("OPTIONS", "/api/validate", None, "application/json"),
            ("PUT", "/api/validate", "{}", "application/json"),
            ("GET", "/anything-else", None, "text/plain"),
        ):
            resp, _ = self._request(port, method, path, {"Content-Type": content_type}, body)

            assert resp.status == 401, (method, path)

    def test_the_page_needs_no_token(self):
        port = 18355
        self._start_server(port)

        for path in ("/", "/index.html"):
            resp, page = self._request(port, "GET", path, {})

            assert resp.status == 200, path
            assert "TF_CONNECTED" in page

    def test_the_server_answers_before_it_reads_the_body(self):
        """A client without the token cannot hold the server on a body it never sends."""
        import socket

        port = 18356
        self._start_server(port)

        with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
            client.sendall(
                b"POST /api/generate HTTP/1.1\r\n"
                + f"Host: 127.0.0.1:{port}\r\n".encode()
                + b"Content-Type: application/json\r\nContent-Length: 1000000\r\n\r\n{"
            )
            reply = client.recv(4096)

        assert reply.startswith(b"HTTP/1.0 401 ")

    @pytest.mark.parametrize(
        ("port", "protocol"),
        [(18370, "HTTP/1.0"), (18371, "HTTP/1.1")],
        ids=["as-shipped", "keep-alive"],
    )
    def test_a_refusal_closes_the_connection_instead_of_reading_the_body(
        self, monkeypatch, port, protocol
    ):
        """The server answers these before it reads the body. On a kept-alive
        connection, BaseHTTPRequestHandler would read that body as the next
        request. tf-wizard speaks HTTP/1.0, which closes every connection; the
        keep-alive case covers a switch to HTTP/1.1."""
        monkeypatch.setattr(wizard_cmd.WizardHandler, "protocol_version", protocol)
        token = self._start_server(port)
        smuggled = _raw_request(port, "GET", "/api/session", {_TOKEN_HEADER: token})
        json_type = {"Content-Type": "application/json", "Connection": "keep-alive"}

        for status, path, headers in (
            (401, "/api/validate", {**json_type, _TOKEN_HEADER: "stale-token"}),
            (
                403,
                "/api/validate",
                {**json_type, _TOKEN_HEADER: token, "Origin": "https://attacker.invalid"},
            ),
            (
                403,
                "/api/validate",
                {**json_type, _TOKEN_HEADER: token, "Host": f"attacker.invalid:{port}"},
            ),
            (
                415,
                "/api/validate",
                {**json_type, _TOKEN_HEADER: token, "Content-Type": "text/plain"},
            ),
            (400, "/api/upload-bom", {**json_type, _TOKEN_HEADER: token}),
            (400, "/api/ingest-mud", {**json_type, _TOKEN_HEADER: token}),
        ):
            with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
                client.sendall(_raw_request(port, "POST", path, headers, smuggled))
                reply, closed = _read_until_closed(client)
            head, _, rest = reply.partition(b"\r\n\r\n")
            length = re.search(rb"\r\nContent-Length: (\d+)\r\n", head + b"\r\n")
            assert length, reply

            assert head.startswith(f"{protocol} {status} ".encode()), (status, path, reply)
            assert rest[int(length.group(1)) :] == b"", f"{path} answered the body: {reply!r}"
            assert closed, (status, path)
            assert b"\r\nConnection: close\r\n" in head + b"\r\n", (status, path)

    def test_the_session_check_needs_the_token(self):
        """The page asks GET /api/session after a request fails without an answer."""
        port = 18372
        token = self._start_server(port)

        resp, payload = self._request(port, "GET", "/api/session", {_TOKEN_HEADER: token})

        assert (resp.status, payload) == (204, "")
        for headers in ({}, {_TOKEN_HEADER: "stale-token"}):
            resp, payload = self._request(port, "GET", "/api/session", headers)

            assert resp.status == 401, headers
            assert "address tf-wizard printed" in json.loads(payload)["error"]

    def test_the_session_check_reads_no_body(self):
        """A client that announces a body and never sends it still gets the answer."""
        port = 18373
        token = self._start_server(port)
        replies = {}

        for sent in (token, None, "stale-token"):
            headers = {"Content-Length": "1000000"}
            if sent is not None:
                headers[_TOKEN_HEADER] = sent
            with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
                client.sendall(_raw_request(port, "GET", "/api/session", headers))
                replies[sent], closed = _read_until_closed(client)

            assert closed, sent

        assert replies[token].startswith(b"HTTP/1.0 204 ")
        assert replies[token].endswith(b"\r\n\r\n"), "a 204 has no body"
        assert replies[None].startswith(b"HTTP/1.0 401 ")
        assert replies["stale-token"].startswith(b"HTTP/1.0 401 ")

    def test_after_a_dropped_upload_the_session_check_names_the_stale_token(self):
        """A tab from before a restart sends a large BOM with the old token.

        The server refuses before it reads the body and closes the
        connection with the upload unread, so the client can see a reset
        instead of the 401. The page's session check then gets the answer.
        """
        port = 18374
        token = self._start_server(port)
        upload = json.dumps({"template_md": "x" * (8 * 1024 * 1024), "bom_files": []}).encode()
        request = _raw_request(
            port,
            "POST",
            "/api/generate",
            {"Content-Type": "application/json", _TOKEN_HEADER: "stale-token"},
            upload,
        )

        reset = False
        with socket.create_connection(("127.0.0.1", port), timeout=10) as client:
            try:
                client.sendall(request)
                reply = client.recv(65536)
            except (BrokenPipeError, ConnectionResetError):
                reply, reset = b"", True

        assert reset or reply.startswith(b"HTTP/1.0 401 "), reply[:200]
        stale, _ = self._request(port, "GET", "/api/session", {_TOKEN_HEADER: "stale-token"})
        fresh, _ = self._request(port, "GET", "/api/session", {_TOKEN_HEADER: token})
        assert (stale.status, fresh.status) == (401, 204)


class TestWizardServerRefusesOtherSites:
    """A page on another site, or a DNS-rebound host, cannot drive the wizard API."""

    _start_server = TestWizardServer._start_server

    _VALID = json.dumps({"template_md": "## Product Identity\n\n- **Vendor:** TestCo\n"})

    @staticmethod
    def _post(port: int, path: str, body, headers: dict[str, str]):
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("POST", path, body=body, headers=headers)
        resp = conn.getresponse()
        payload = resp.read().decode("utf-8")
        conn.close()
        return resp, json.loads(payload)

    def test_no_wildcard_cors_header(self):
        port = 18337
        token = self._start_server(port)

        resp, _ = self._post(
            port,
            "/api/validate",
            self._VALID,
            {"Content-Type": "application/json", _TOKEN_HEADER: token},
        )

        assert resp.status == 200
        assert resp.getheader("Access-Control-Allow-Origin") is None

    def test_json_endpoints_refuse_other_content_types(self):
        """text/plain is what a cross-origin fetch sends to skip the CORS preflight."""
        port = 18338
        token = self._start_server(port)

        for path in ("/api/validate", "/api/generate", "/api/prefill-certifications"):
            resp, body = self._post(
                port, path, self._VALID, {"Content-Type": "text/plain", _TOKEN_HEADER: token}
            )

            assert resp.status == 415, path
            assert body == {"error": "Content-Type must be application/json"}

    def test_requests_from_another_origin_are_refused(self):
        port = 18339
        token = self._start_server(port)
        form, form_type = _build_multipart_body(
            fields={}, files={"file": ("bom.json", b'{"bomFormat": "CycloneDX"}')}
        )

        for path, body, content_type in (
            ("/api/validate", self._VALID, "application/json"),
            ("/api/upload-bom", form, form_type),
            ("/api/ingest-mud", form, form_type),
        ):
            resp, payload = self._post(
                port,
                path,
                body,
                {
                    "Content-Type": content_type,
                    "Origin": "https://attacker.example",
                    _TOKEN_HEADER: token,
                },
            )

            assert resp.status == 403, path
            assert payload == {"error": "Requests from other origins are not accepted"}

    def test_the_wizard_page_origin_is_accepted(self):
        port = 18340
        token = self._start_server(port)

        for origin in (f"http://localhost:{port}", f"http://127.0.0.1:{port}"):
            resp, _ = self._post(
                port,
                "/api/validate",
                self._VALID,
                {"Content-Type": "application/json", "Origin": origin, _TOKEN_HEADER: token},
            )

            assert resp.status == 200, origin

    def test_a_host_other_than_localhost_is_refused(self):
        """DNS rebinding: attacker.example resolves to 127.0.0.1 but keeps its Host."""
        port = 18341
        token = self._start_server(port)

        resp, payload = self._post(
            port,
            "/api/validate",
            self._VALID,
            {
                "Content-Type": "application/json",
                "Host": f"attacker.example:{port}",
                _TOKEN_HEADER: token,
            },
        )

        assert resp.status == 403
        assert payload == {"error": "Host must be localhost or 127.0.0.1 on the wizard's port"}

    @staticmethod
    def _head(port: int, path: str, token: str):
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("HEAD", path, headers={_TOKEN_HEADER: token})
        resp = conn.getresponse()
        resp.read()
        conn.close()
        return resp

    def test_head_tells_nothing_about_files_in_the_working_directory(self, tmp_path, monkeypatch):
        """HEAD must not reveal which files exist where tf-wizard was started."""
        (tmp_path / "ed25519-private.pem").write_text("private key", encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        port = 18343
        token = self._start_server(port)

        present = self._head(port, "/ed25519-private.pem", token)
        absent = self._head(port, "/missing.pem", token)

        assert present.status != 200
        assert present.getheader("Last-Modified") is None
        assert (present.status, present.getheader("Content-Length")) == (
            absent.status,
            absent.getheader("Content-Length"),
        )

    def test_every_method_is_refused_to_a_host_other_than_localhost(self):
        """DNS rebinding: a page on attacker.example gets no answer but the refusal."""
        port = 18344
        token = self._start_server(port)

        for method in ("GET", "HEAD", "PUT"):
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                method, "/", headers={"Host": f"attacker.example:{port}", _TOKEN_HEADER: token}
            )
            resp = conn.getresponse()
            resp.read()
            conn.close()

            assert resp.status == 403, method


class TestWizardPageLookup:
    """tf-wizard serves the page that ships in the package and no other."""

    def test_the_page_ships_in_the_package(self):
        import tomllib

        from techfacts.cli.commands import wizard_cmd

        page = Path(wizard_cmd.__file__).with_name("wizard.html")
        pyproject = tomllib.loads((_REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))

        assert wizard_cmd.find_wizard_html() == page
        assert (
            "cli/commands/wizard.html"
            in pyproject["tool"]["setuptools"]["package-data"]["techfacts"]
        )

    def test_the_packaged_page_is_the_docs_page(self):
        from techfacts.cli.commands import wizard_cmd

        packaged = Path(wizard_cmd.__file__).with_name("wizard.html")
        docs_page = _REPO_ROOT / "docs" / "wizard" / "index.html"

        assert packaged.read_bytes() == docs_page.read_bytes(), (
            "src/techfacts/cli/commands/wizard.html differs from docs/wizard/index.html. "
            "Run `python wizard/build_techfacts_wheel.py` and commit the result."
        )

    def test_a_page_in_the_working_directory_is_never_served(self, tmp_path, monkeypatch):
        """Before, a PyPI install served <cwd>/docs/wizard/index.html on the wizard origin."""
        from techfacts.cli.commands import wizard_cmd

        monkeypatch.setattr(wizard_cmd, "_WIZARD_HTML_PATH", tmp_path / "absent" / "wizard.html")
        planted = tmp_path / "docs" / "wizard" / "index.html"
        planted.parent.mkdir(parents=True)
        planted.write_text("<html>planted</html>", encoding="utf-8")
        monkeypatch.chdir(tmp_path)

        # Checked before the command runs: a found page would start a server that never returns
        assert wizard_cmd.find_wizard_html() is None
        result = CliRunner().invoke(wizard, ["--no-browser"])

        assert result.exit_code == 1
        assert "Reinstall techfacts" in result.output


# --- Error messages name uploads, not the server's temp files ---

_TEMPLATE_WITH_SECTIONS = (
    "## Product Identity\n\n- **Vendor:** TestCo\n- **Product Name:** Widget\n"
    "- **Version:** 1.0\n\n## Vendor Governance\n\n- **SDLC Attestation:** No\n"
)
_GENERATE_PAYLOAD = json.dumps(
    {
        "template_md": _TEMPLATE_WITH_SECTIONS,
        "bom_files": [{"filename": "C:\\fakepath\\vendor-sbom.json", "content": "{}"}],
    }
)
_TEMPLATE_UNREADABLE = "Cannot read template (resolved template)"


def _unreadable(path: str | Path) -> OSError:
    """The error a failed read raises, quoting the file as given and as resolved."""
    return OSError(f"Cannot read {path} (resolved {Path(path).resolve()})")


@pytest.mark.parametrize(
    ("filename", "expected"),
    [
        ("vendor-sbom.json", "vendor-sbom.json"),
        ("C:\\fakepath\\vendor-sbom.json", "vendor-sbom.json"),
        ("../../vendor-sbom.json", "vendor-sbom.json"),
        ("uploads/", "bom.json"),
        ("", "bom.json"),
        (None, "bom.json"),
    ],
)
def test_an_upload_is_named_by_the_last_part_of_its_file_name(filename, expected):
    assert wizard_cmd._upload_name(filename, "bom.json") == expected


def test_temp_paths_are_replaced_as_created_and_as_resolved(tmp_path, monkeypatch):
    """On macOS the temp directory under /var resolves to /private/var."""
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    monkeypatch.setattr(tempfile, "tempdir", str(link))
    upload, other = link / "tmpabc.json", link / "tmpxyz.html"
    error = OSError(f"{upload} is {upload.resolve()}; {other}, {other.resolve()} and /srv/x.json.")

    message = wizard_cmd._client_message(error, {upload: "vendor-sbom.json"})

    assert message == (
        "vendor-sbom.json is vendor-sbom.json; <temp file>, <temp file> and /srv/x.json."
    )


class TestWizardErrorsNameUploads:
    """The server writes each upload to a temp file before it parses it, and
    parse and generation errors quote the file they read. The page shows
    those errors, so they name what the user uploaded."""

    _start_server = TestWizardServer._start_server

    @staticmethod
    def _post(port: int, path: str, token: str, body, content_type: str = "application/json"):
        conn = HTTPConnection("127.0.0.1", port, timeout=15)
        conn.request(
            "POST", path, body=body, headers={"Content-Type": content_type, _TOKEN_HEADER: token}
        )
        resp = conn.getresponse()
        payload = resp.read().decode("utf-8")
        conn.close()
        for temp_dir in {tempfile.gettempdir(), str(Path(tempfile.gettempdir()).resolve())}:
            assert temp_dir not in payload, path
        return resp.status, json.loads(payload)

    def test_a_generation_error_names_the_bom_upload(self, monkeypatch):
        def generate_artifact(**kwargs):
            raise _unreadable(kwargs["bom_files"][0])

        monkeypatch.setattr("techfacts.cli.workflows.generate.generate_artifact", generate_artifact)
        port = 18375
        token = self._start_server(port)

        status, body = self._post(port, "/api/generate", token, _GENERATE_PAYLOAD)

        assert (status, body) == (
            500,
            {"error": "Cannot read vendor-sbom.json (resolved vendor-sbom.json)"},
        )

    @pytest.mark.parametrize(
        ("port", "path", "expected"),
        [
            (
                18376,
                "/api/validate",
                (
                    200,
                    {
                        "valid": False,
                        "errors": [f"Parse error: {_TEMPLATE_UNREADABLE}"],
                        "warnings": [],
                    },
                ),
            ),
            (18377, "/api/generate", (500, {"error": _TEMPLATE_UNREADABLE})),
        ],
    )
    def test_a_template_error_names_the_template(self, monkeypatch, port, path, expected):
        def parse_markdown_template(filepath):
            raise _unreadable(filepath)

        monkeypatch.setattr(
            "techfacts.cli.md_parser.parse_markdown_template", parse_markdown_template
        )
        token = self._start_server(port)

        assert self._post(port, path, token, _GENERATE_PAYLOAD) == expected

    @pytest.mark.parametrize(
        ("port", "failing", "named"),
        [
            (18378, "techfacts.cli.mud_ingestion.build_mud_summary_for_wizard", "device-mud.json"),
            (18379, "techfacts.cli.md_parser.parse_markdown_template", "template"),
        ],
        ids=["mud-file", "template"],
    )
    def test_an_ingest_mud_error_names_the_upload(self, monkeypatch, port, failing, named):
        def fail(path, *args):
            raise _unreadable(path)

        monkeypatch.setattr(failing, fail)
        token = self._start_server(port)
        form, form_type = _build_multipart_body(
            fields={"template_md": "## Connectivity\n\n- **Note:** see the MUD file\n"},
            files={"file": ("uploads/device-mud.json", _FIXTURE_MUD_PATH.read_bytes())},
        )

        status, body = self._post(port, "/api/ingest-mud", token, form, form_type)

        assert (status, body) == (500, {"error": f"Cannot read {named} (resolved {named})"})

    def test_any_other_temp_path_becomes_a_placeholder(self, monkeypatch):
        """A path in the temp directory that no upload of this request explains."""
        cache = Path(tempfile.gettempdir()) / "tf-cache" / "index.json"

        def fail(*args, **kwargs):
            raise _unreadable(cache)

        for target in (
            "techfacts.cli.workflows.generate.generate_artifact",
            "techfacts.cli.commands.wizard_cmd._analyze_bom",
            "techfacts.cli.certification_prefill.build_prefill_summary_for_wizard",
        ):
            monkeypatch.setattr(target, fail)
        port = 18380
        token = self._start_server(port)
        form, form_type = _build_multipart_body(fields={}, files={"file": ("bom.json", b"{}")})

        for path, body, content_type in (
            ("/api/generate", _GENERATE_PAYLOAD, "application/json"),
            ("/api/upload-bom", form, form_type),
            (
                "/api/prefill-certifications",
                '{"certifications": ["ISO 27001"]}',
                "application/json",
            ),
        ):
            status, result = self._post(port, path, token, body, content_type)

            assert (status, result) == (
                500,
                {"error": "Cannot read <temp file> (resolved <temp file>)"},
            ), path
