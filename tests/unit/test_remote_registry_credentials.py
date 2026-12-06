# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Registry credentials reach only the HTTPS origin the operator named.

Covers credentials sent over plain HTTP, credentials forwarded on redirects,
a download cache that other local users can read, and URL secrets in
download errors and redirect targets.
"""

import gc
import http.client
import json
import os
import socket
import socketserver
import stat
import threading
import time
import traceback
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request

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


# The loopback registries below speak plain HTTP, which download_artifact warns about
loopback_http = pytest.mark.filterwarnings("ignore:Using insecure HTTP connection")


@pytest.fixture
def loopback_only(monkeypatch, no_proxy_for_loopback):
    """Allow name lookups and connections for 127.0.0.1 only, and return the others tried.

    Any other lookup or connection, such as a followed redirect to
    ftp://registry.invalid, fails the test.
    """
    tried: list[object] = []
    real_getaddrinfo = socket.getaddrinfo
    real_gethostbyname = socket.gethostbyname
    real_connect = socket.socket.connect

    def refuse(target: object) -> AssertionError:
        tried.append(target)
        return AssertionError("the test tried to reach a host other than 127.0.0.1")

    def getaddrinfo(host, *args, **kwargs):
        if host != "127.0.0.1":
            raise refuse(host)
        return real_getaddrinfo(host, *args, **kwargs)

    def gethostbyname(host):
        if host != "127.0.0.1":
            raise refuse(host)
        return real_gethostbyname(host)

    def connect(sock, address):
        if not (isinstance(address, tuple) and address[0] == "127.0.0.1"):
            raise refuse(address)
        return real_connect(sock, address)

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(socket, "gethostbyname", gethostbyname)
    monkeypatch.setattr(socket.socket, "connect", connect)
    for name in (*_PROXY_VARIABLES, "FTP_PROXY"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    return tried


@contextmanager
def _registry(
    code: int, location: str | None = None, body: bytes = b""
) -> Iterator[tuple[str, list[str]]]:
    """Answer every GET on 127.0.0.1 with ``code``; yield the origin and the paths asked for."""
    requested: list[str] = []

    class Registry(_QuietHandler):
        def do_GET(self):
            requested.append(self.path)
            self.send_response(code)
            if location is not None:
                self.send_header("Location", location)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with _serve(Registry) as server:
        yield f"http://127.0.0.1:{server.server_address[1]}", requested


def _assert_no_url_secret(exc: BaseException) -> None:
    """SECRET is not in the error, its URL, its traceback or any error chained to it."""
    assert SECRET not in str(getattr(exc, "url", ""))
    assert SECRET not in str(getattr(exc, "filename", ""))
    assert exc.__context__ is None
    _assert_no_secret(exc)


@loopback_http
@pytest.mark.parametrize("code", [404, 403])
def test_a_client_error_does_not_carry_the_url_secret(tmp_path, loopback_only, code):
    client = RemoteRegistryClient(cache_dir=tmp_path)

    with _registry(code, body=b"no such artifact") as (origin, requested):
        with pytest.raises(HTTPError) as raised:
            client.download_artifact(f"{origin}/a.json?token={SECRET}")
        # The caller can still read the response, after a collection too
        gc.collect()
        body = raised.value.read()
    raised.value.close()

    assert raised.value.code == code
    assert raised.value.url == f"{origin}/a.json?<redacted>"
    assert body == b"no such artifact"
    assert raised.value.headers["Content-Length"] == str(len(body))
    assert len(requested) == 1
    assert loopback_only == []
    _assert_no_url_secret(raised.value)


@loopback_http
def test_a_client_error_keeps_its_body_without_the_frame_that_raised_it(tmp_path, loopback_only):
    # A caller that keeps only the error, not its traceback, can still read it
    client = RemoteRegistryClient(cache_dir=tmp_path)

    with _registry(404, body=b"no such artifact") as (origin, _):
        try:
            client.download_artifact(f"{origin}/a.json?token={SECRET}")
        except HTTPError as caught:
            error = caught.with_traceback(None)
        gc.collect()
        body = error.read()
    error.close()

    assert body == b"no such artifact"
    assert loopback_only == []


@loopback_http
def test_a_client_error_after_a_redirect_does_not_carry_the_final_url_secret(
    tmp_path, loopback_only
):
    client = RemoteRegistryClient(cache_dir=tmp_path)

    with _registry(404) as (cdn, cdn_requested):
        with _registry(302, location=f"{cdn}/final?token={SECRET}") as (origin, requested):
            with pytest.raises(HTTPError) as raised:
                client.download_artifact(f"{origin}/a.json")
    raised.value.close()

    assert raised.value.code == 404
    assert raised.value.url == f"{cdn}/final?<redacted>"
    assert f"{origin}/a.json: HTTP 404" in str(raised.value)
    assert (requested, cdn_requested) == (["/a.json"], [f"/final?token={SECRET}"])
    assert loopback_only == []
    _assert_no_url_secret(raised.value)


NON_HTTP_TARGETS = [
    pytest.param(f"ftp://registry.invalid/a.json?token={SECRET}", id="ftp"),
    pytest.param(f"file:///etc/passwd?token={SECRET}", id="file"),
    pytest.param(f"gopher://registry.invalid/?token={SECRET}", id="gopher"),
]


@loopback_http
@pytest.mark.parametrize("target", NON_HTTP_TARGETS)
def test_a_redirect_to_another_scheme_is_refused_without_its_secret(
    tmp_path, loopback_only, target
):
    client = RemoteRegistryClient(cache_dir=tmp_path)

    with _registry(302, location=target) as (origin, requested):
        with pytest.raises(InsecureTransportError) as raised:
            client.download_artifact(f"{origin}/a.json")

    assert f"Refusing a redirect to {redact_url(target)}:" in str(raised.value)
    assert requested == ["/a.json"]
    assert loopback_only == []
    _assert_no_url_secret(raised.value)


@loopback_http
def test_server_errors_that_exhaust_the_retries_do_not_carry_the_url_secret(
    tmp_path, loopback_only, monkeypatch
):
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    client = RemoteRegistryClient(cache_dir=tmp_path, max_retries=2)

    with _registry(503) as (origin, requested):
        with pytest.raises(URLError) as raised:
            client.download_artifact(f"{origin}/a.json?token={SECRET}")

    assert type(raised.value) is URLError
    assert "after 2 attempts: HTTP Error 503" in str(raised.value)
    assert len(requested) == 2
    assert loopback_only == []
    _assert_no_url_secret(raised.value)


def _headers(name: str, value: str) -> http.client.HTTPMessage:
    headers = http.client.HTTPMessage()
    headers[name] = value
    return headers


@pytest.mark.usefixtures("no_network")
@pytest.mark.parametrize("header", ["Location", "URI"])
@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
@pytest.mark.parametrize("target", NON_HTTP_TARGETS)
def test_the_redirect_handler_refuses_another_scheme_before_the_base_class_runs(
    target, code, header
):
    handler = remote._CredentialRedirectHandler()
    request = Request("https://registry.example/a.json")
    fp = MagicMock()

    with patch.object(HTTPRedirectHandler, "http_error_302") as base:
        with pytest.raises(InsecureTransportError, match="HTTP and HTTPS URLs only") as raised:
            getattr(handler, f"http_error_{code}")(
                request, fp, code, "Moved", _headers(header, target)
            )

    base.assert_not_called()
    fp.close.assert_called_once_with()
    _assert_no_url_secret(raised.value)


@pytest.mark.usefixtures("no_network")
@pytest.mark.parametrize(
    "location",
    ["/b.json?token=x", "//cdn.example.com/b.json", "https://cdn.example.com/b.json"],
)
def test_the_redirect_handler_hands_an_https_target_to_the_base_class(location):
    handler = remote._CredentialRedirectHandler()
    request = Request("https://registry.example/a.json")
    fp = MagicMock()
    headers = _headers("Location", location)

    with patch.object(HTTPRedirectHandler, "http_error_302", return_value="followed") as base:
        assert handler.http_error_302(request, fp, 302, "Found", headers) == "followed"

    base.assert_called_once_with(request, fp, 302, "Found", headers)
    fp.close.assert_not_called()
