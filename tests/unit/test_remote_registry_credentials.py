# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Registry credentials reach only the HTTPS origin the operator named.

Covers credentials sent over plain HTTP, credentials forwarded on redirects,
and a download cache that other local users can read.
"""

import http.client
import json
import os
import socket
import socketserver
import stat
import threading
import traceback
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler
from unittest.mock import MagicMock, patch
from urllib.error import URLError
from urllib.request import Request

import pytest

from techfacts.registry import remote
from techfacts.registry.remote import (
    InsecureTransportError,
    RemoteRegistryClient,
    is_url,
    redact_url,
    url_display_name,
    url_origin,
)

SECRET = "s3cr3t-value"

_PROXY_VARIABLES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")

ARTIFACT = {
    "$schema": "https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json",
    "product_identity": {
        "vendor": "TestCorp",
        "product_name": "TestProduct",
        "version": "1.0.0",
        "model": "TP-1000",
        "release_date": "2024-01-01",
    },
    "vendor_governance": {
        "vendor_name": "TestCorp",
        "contact_email": "security@testcorp.com",
        "sdlc_attestation": True,
    },
    "components": [
        {
            "name": "test-component-1.0.0",
            "type": "APPLICATION",
            "inheritance": ["TF_CORE_V1"],
            "security_profiles": {},
        }
    ],
    "meta": {
        "assurance_level": "SELF_ATTESTED",
        "baseline_standards": ["TF_CORE_V1"],
        "generation_timestamp": "2024-01-01T00:00:00Z",
    },
}

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")


@pytest.mark.parametrize(
    "credential",
    [
        {"auth_token": "secret-token"},
        {"api_key": "secret-key"},
        {"headers": {"authorization": "Bearer secret-token"}},
    ],
)
def test_credentials_are_never_sent_over_http(tmp_path, credential):
    client = RemoteRegistryClient(cache_dir=tmp_path)

    with patch.object(remote, "urlopen") as opened:
        with pytest.raises(InsecureTransportError, match="HTTPS"):
            client.download_artifact("http://registry.example/artifact.json", **credential)

    opened.assert_not_called()


def _response(data: dict) -> MagicMock:
    response = MagicMock()
    response.read.return_value = json.dumps(data).encode()
    response.__enter__.return_value = response
    return response


def test_plain_http_downloads_are_not_cached(tmp_path):
    client = RemoteRegistryClient(cache_dir=tmp_path)

    with patch.object(remote, "urlopen", return_value=_response(ARTIFACT)):
        with pytest.warns(UserWarning, match="insecure HTTP"):
            client.download_artifact("http://registry.example/artifact.json")

    assert list(tmp_path.iterdir()) == []


def _redirect(original_url: str, new_url: str, headers: dict[str, str]) -> Request:
    handler = remote._CredentialRedirectHandler()
    request = Request(original_url, headers=headers)
    return handler.redirect_request(request, MagicMock(), 302, "Found", {}, new_url)


def _header_names(request: Request) -> set[str]:
    return {name.lower() for name, _ in request.header_items()}


CREDENTIALS = {
    "Authorization": "Bearer secret",
    "X-API-Key": "secret-key",
    "Accept": "application/json",
}


def test_cross_origin_redirect_drops_credentials():
    new = _redirect(
        "https://registry.example/a.json", "https://cdn.other.example/a.json", CREDENTIALS
    )

    assert _header_names(new) == {"accept"}


@pytest.mark.parametrize("header", ["Cookie", "Proxy-Authorization"])
def test_cross_origin_redirect_drops_other_credential_headers(header):
    new = _redirect(
        "https://registry.example/a.json", "https://cdn.other.example/a.json", {header: "secret"}
    )

    assert _header_names(new) == set()


def test_port_change_counts_as_another_origin():
    new = _redirect(
        "https://registry.example/a.json", "https://registry.example:8443/a.json", CREDENTIALS
    )

    assert _header_names(new) == {"accept"}


def test_same_origin_redirect_keeps_credentials():
    new = _redirect(
        "https://registry.example/a.json", "https://REGISTRY.example:443/b.json", CREDENTIALS
    )

    assert _header_names(new) == {"authorization", "x-api-key", "accept"}


def test_redirect_from_https_to_http_is_refused():
    with pytest.raises(InsecureTransportError, match="HTTPS"):
        _redirect("https://registry.example/a.json", "http://registry.example/a.json", CREDENTIALS)


class _QuietHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass


@contextmanager
def _serve(handler: type[BaseHTTPRequestHandler]) -> Iterator[socketserver.TCPServer]:
    # TCPServer, not HTTPServer: HTTPServer looks up the FQDN of 127.0.0.1 before
    # it listens, which on macOS can take seconds.
    server = socketserver.TCPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def no_proxy_for_loopback(monkeypatch):
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")


def test_client_opener_drops_credentials_on_a_redirect_to_another_origin(no_proxy_for_loopback):
    received: dict[str, str] = {}

    class Target(_QuietHandler):
        def do_GET(self):
            received.update({name.lower(): value for name, value in self.headers.items()})
            body = json.dumps(ARTIFACT).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with _serve(Target) as target:

        class Origin(_QuietHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{target.server_address[1]}/a.json")
                self.send_header("Content-Length", "0")
                self.end_headers()

        with _serve(Origin) as origin:
            request = Request(
                f"http://127.0.0.1:{origin.server_address[1]}/a.json",
                headers={"Authorization": "Bearer secret", "X-API-Key": "secret-key"},
            )
            with remote.urlopen(request, timeout=5) as response:
                response.read()

    assert received, "the redirect target was never reached"
    assert "authorization" not in received
    assert "x-api-key" not in received


@posix_only
def test_cache_directory_is_private(tmp_path):
    cache = tmp_path / "cache"

    RemoteRegistryClient(cache_dir=cache)

    assert stat.S_IMODE(cache.stat().st_mode) == 0o700


@posix_only
def test_cached_artifact_is_private(tmp_path):
    client = RemoteRegistryClient(cache_dir=tmp_path / "cache")

    client._save_to_cache("https://registry.example/a.json", ARTIFACT)

    [entry] = (tmp_path / "cache").glob("*.json")
    assert stat.S_IMODE(entry.stat().st_mode) == 0o600


@posix_only
def test_rewriting_a_readable_cache_entry_makes_it_private(tmp_path):
    client = RemoteRegistryClient(cache_dir=tmp_path / "cache")
    url = "https://registry.example/a.json"
    entry = client._get_cache_path(url)
    entry.write_text("{}")
    entry.chmod(0o644)

    client._save_to_cache(url, ARTIFACT)

    assert stat.S_IMODE(entry.stat().st_mode) == 0o600
    assert json.loads(entry.read_text())["product_identity"]["vendor"] == "TestCorp"


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (
            "https://registry.example/v1/artifact.json?X-Amz-Signature=secret",
            "https://registry.example/v1/artifact.json?<redacted>",
        ),
        (
            "https://user:pass@registry.example/artifact.json",
            "https://registry.example/artifact.json",
        ),
        (
            "https://registry.example/artifact.json#token=secret",
            "https://registry.example/artifact.json",
        ),
        (
            "https://registry.example:8443/artifact.json",
            "https://registry.example:8443/artifact.json",
        ),
    ],
)
def test_redact_url_removes_user_info_query_and_fragment(url, expected):
    assert redact_url(url) == expected


def test_url_display_name_is_the_last_path_segment():
    assert (
        url_display_name("https://registry.example/v1/artifact.json?sig=secret") == "artifact.json"
    )
    assert url_display_name("https://registry.example/?sig=secret") == "registry.example"


def test_url_origin_drops_default_ports_and_case():
    assert url_origin("https://REGISTRY.example:443/a.json") == "https://registry.example"
    assert url_origin("https://registry.example:8443/a.json") == "https://registry.example:8443"


def test_download_errors_do_not_echo_the_url_query(tmp_path):
    client = RemoteRegistryClient(cache_dir=tmp_path, max_retries=1)
    failing = MagicMock(side_effect=remote.URLError("connection refused"))

    with patch.object(remote, "urlopen", failing):
        with pytest.raises(remote.URLError) as raised:
            client.download_artifact("https://registry.example/a.json?X-Amz-Signature=supersecret")

    assert "supersecret" not in str(raised.value)


@pytest.fixture
def no_network(monkeypatch):
    """Fail the test if it opens a socket or resolves a name, and ignore proxy settings."""

    def refuse(*args, **kwargs):
        raise AssertionError("the test tried to reach the network")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    for name in _PROXY_VARIABLES:
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)


def _chain(exc: BaseException | None) -> Iterator[BaseException]:
    seen: set[int] = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        yield exc
        exc = exc.__cause__ or exc.__context__


def _assert_no_secret(exc: BaseException) -> None:
    for link in _chain(exc):
        assert SECRET not in str(link), f"{type(link).__name__}: {link}"
        assert SECRET not in repr(link.args)
    assert exc.__cause__ is None
    assert SECRET not in "".join(traceback.format_exception(exc))


UNSAFE_URLS = [
    pytest.param(f"https://user:{SECRET}@registry.example/a.json", id="user-and-password"),
    pytest.param(f"https://{SECRET}@registry.example/a.json", id="user"),
    pytest.param(f"https://@registry.example/a.json?token={SECRET}", id="empty-user-info"),
    pytest.param(f"https://registry.example/a\n.json?token={SECRET}", id="newline"),
    pytest.param(f"https://registry.example/a\t.json?token={SECRET}", id="tab"),
    pytest.param(f"https://registry.example/a .json?token={SECRET}", id="space"),
    pytest.param(f"https://registry.example/a\x7f.json?token={SECRET}", id="delete"),
    pytest.param(f"https://registry.example/a\x01.json?token={SECRET}", id="control"),
    pytest.param(f"https://registry.example/a.json?token={SECRET} ", id="trailing-space"),
    pytest.param(f"https://registry.example/a.json?token={SECRET}\u00a0", id="unicode-space"),
    pytest.param(f"https://registry.example:99999/a.json?token={SECRET}", id="port-out-of-range"),
    pytest.param(f"https://registry.example:abc/a.json?token={SECRET}", id="port-not-a-number"),
    pytest.param(f"https://[::1/a.json?token={SECRET}", id="broken-ipv6"),
    pytest.param(f"https://:443/a.json?token={SECRET}", id="port-without-host"),
    pytest.param(f"https:///a.json?token={SECRET}", id="no-host"),
    pytest.param(f"ftp://registry.example/a.json?token={SECRET}", id="ftp"),
    pytest.param(f"file:///etc/a.json?token={SECRET}", id="file"),
]


@pytest.mark.usefixtures("no_network")
@pytest.mark.parametrize("url", UNSAFE_URLS)
def test_unsafe_urls_are_refused_before_any_request(tmp_path, url):
    client = RemoteRegistryClient(cache_dir=tmp_path, max_retries=1)

    with patch.object(remote, "urlopen") as opened:
        with pytest.raises(ValueError) as raised:
            client.download_artifact(url)

    opened.assert_not_called()
    _assert_no_secret(raised.value)


@pytest.mark.usefixtures("no_network")
@pytest.mark.parametrize("url", UNSAFE_URLS)
def test_validate_url_refuses_unsafe_urls_without_echoing_them(tmp_path, url):
    client = RemoteRegistryClient(cache_dir=tmp_path)

    with pytest.raises(ValueError) as raised:
        client._validate_url(url)

    _assert_no_secret(raised.value)


SAFE_URL = f"https://registry.example/a.json?X-Amz-Signature={SECRET}"

FETCH_ERRORS = [
    pytest.param(
        http.client.InvalidURL(f"nonnumeric port: '{SECRET}'"), ValueError, id="InvalidURL"
    ),
    pytest.param(
        ValueError(f"URL can't contain control characters. '/a.json?sig={SECRET}'"),
        ValueError,
        id="ValueError",
    ),
    pytest.param(http.client.BadStatusLine(f"HTTP/1.1 {SECRET}"), URLError, id="BadStatusLine"),
    pytest.param(http.client.IncompleteRead(SECRET.encode()), URLError, id="IncompleteRead"),
]


@pytest.mark.usefixtures("no_network")
@pytest.mark.parametrize(("error", "expected"), FETCH_ERRORS)
@pytest.mark.parametrize("stage", ["open", "read"])
def test_fetch_errors_do_not_echo_the_url(tmp_path, error, expected, stage):
    client = RemoteRegistryClient(cache_dir=tmp_path, max_retries=1)
    if stage == "open":
        opener = MagicMock(side_effect=error)
    else:
        response = MagicMock()
        response.read.side_effect = error
        response.__enter__.return_value = response
        opener = MagicMock(return_value=response)

    with patch.object(remote, "urlopen", opener):
        with pytest.raises(expected) as raised:
            client.download_artifact(SAFE_URL)

    assert "registry.example/a.json?<redacted>" in str(raised.value)
    _assert_no_secret(raised.value)


@pytest.mark.usefixtures("no_network")
def test_a_refused_redirect_keeps_its_own_error(tmp_path):
    client = RemoteRegistryClient(cache_dir=tmp_path, max_retries=1)
    refused = InsecureTransportError("Refusing a redirect from HTTPS to http://registry.example/")

    with patch.object(remote, "urlopen", MagicMock(side_effect=refused)):
        with pytest.raises(InsecureTransportError) as raised:
            client.download_artifact(SAFE_URL)

    assert raised.value is refused


@pytest.mark.parametrize(
    "url",
    [
        f"https://[::1/a.json?token={SECRET}",
        f"http://[{SECRET}",
        f"https://user:{SECRET}@exa\uff03mple.example/a.json",
        f"https://user:{SECRET}/a.json",
        "https://registry.example:99999/a.json",
        "https://registry.example:abc/a.json",
    ],
)
def test_redact_url_never_raises(url):
    assert redact_url(url) == "<invalid URL>"


def test_url_origin_does_not_echo_an_invalid_url():
    with pytest.raises(ValueError) as raised:
        url_origin(f"https://user:{SECRET}@exa\uff03mple.example/a.json")

    _assert_no_secret(raised.value)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("https://registry.example/a.json", True),
        ("http://registry.example/a.json", True),
        ("HTTPS://registry.example/a.json", True),
        ("Http://registry.example/a.json", True),
        (f"https://[::1/a.json?token={SECRET}", True),
        ("https:/registry.example/a.json", False),
        ("https:registry.example/a.json", False),
        ("ftp://registry.example/a.json", False),
        ("file:///tmp/a.json", False),
        ("/tmp/https://a.json", False),
        ("./a.json", False),
        ("C:\\artifacts\\a.json", False),
        (" https://registry.example/a.json", False),
        ("", False),
    ],
)
def test_is_url_accepts_only_an_http_or_https_prefix(value, expected):
    assert is_url(value) is expected
