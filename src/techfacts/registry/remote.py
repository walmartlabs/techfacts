# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
Remote registry client for downloading TechFacts artifacts from URLs.

Supports:
- HTTP/HTTPS artifact downloads
- Authentication (API keys, Bearer tokens), sent over HTTPS only
- Redirects to HTTP and HTTPS URLs only, which never leave HTTPS and drop
  credentials on another origin
- Local caching of HTTPS downloads, readable by the owner only
- URL validation, with errors that show a URL without user info, query or fragment
"""

import hashlib
import io
import json
import os
from http.client import HTTPException, HTTPMessage, InvalidURL
from pathlib import Path
from typing import IO, Any
from urllib.error import HTTPError, URLError
from urllib.parse import SplitResult, urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from techfacts.models.artifact import TechFactsArtifact

# Request headers that carry a credential. urllib copies every request header
# onto a redirected request, so _CredentialRedirectHandler removes these when a
# redirect leaves the origin the caller named.
_CREDENTIAL_HEADERS = frozenset({"authorization", "x-api-key", "cookie", "proxy-authorization"})

_DEFAULT_PORTS = {"http": 80, "https": 443}

# The most of an error response's body that a refused download keeps
_ERROR_BODY_LIMIT = 64 * 1024


class InsecureTransportError(ValueError):
    """A download would send credentials over plain HTTP or follow an unsafe redirect.

    An unsafe redirect leaves HTTPS, or names a URL that is not HTTP or HTTPS.
    The message shows a URL only as ``redact_url`` returns it.
    """


def _split(url: str) -> SplitResult | None:
    """Return the parts of ``url``, or None when the URL or its port does not parse.

    The parse errors quote the URL, credentials included, so callers raise their
    own error outside the ``except`` block and keep the original off ``__context__``.
    """
    try:
        parts = urlsplit(url)
        _ = parts.port
    except (ValueError, TypeError, AttributeError):
        return None
    return parts


def redact_url(url: str) -> str:
    """Return ``url`` without user info or fragment, with any query shown as ``?<redacted>``.

    Pre-signed and tokenised registry URLs carry secrets in the query string.
    Terminal lines, reports and error messages use this form. A string that
    does not parse, or whose port is not a port number, comes back as
    ``<invalid URL>``: no part of it is safe to show. This function never raises.
    """
    parts = _split(url)
    if parts is None:
        return "<invalid URL>"
    netloc = parts.netloc.rpartition("@")[2]
    query = "<redacted>" if parts.query else ""
    return urlunsplit((parts.scheme, netloc, parts.path, query, ""))


def url_display_name(url: str) -> str:
    """Return the last segment of the URL path, or the host when the path has none."""
    parts = urlsplit(url)
    return parts.path.rstrip("/").rpartition("/")[2] or (parts.hostname or "")


def url_origin(url: str) -> str:
    """Return ``scheme://host[:port]`` in lower case, without the scheme's default port.

    Raises:
        ValueError: If ``url`` does not parse. The message shows ``redact_url(url)`` only.
    """
    parts = _split(url)
    if parts is None:
        raise ValueError(f"Invalid URL: {redact_url(url)}")
    scheme = parts.scheme.lower()
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    port = parts.port
    if port is None or port == _DEFAULT_PORTS.get(scheme):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def _redacted_http_error(error: HTTPError, url: str) -> HTTPError:
    """Return a copy of a refused download's ``error`` that shows URLs only as ``redact_url`` does.

    ``error.url`` and ``error.filename`` hold the final URL, after redirects,
    which can be a pre-signed URL with a token in its query. The copy holds up
    to 64 KiB of the response body in memory and closes ``error``: an
    HTTPError closes its response when it is collected, so a copy that shared
    the response would lose its body.
    """
    try:
        body = error.read(_ERROR_BODY_LIMIT)
    except (OSError, HTTPException, ValueError):
        body = b""
    finally:
        error.close()
    return HTTPError(
        redact_url(error.url),
        error.code,
        f"Failed to download artifact from {redact_url(url)}: HTTP {error.code}",
        error.hdrs,
        io.BytesIO(body),
    )


def _carries_credentials(headers: dict[str, str]) -> bool:
    return any(name.lower() in _CREDENTIAL_HEADERS for name in headers)


class _CredentialRedirectHandler(HTTPRedirectHandler):
    """Follow redirects to HTTP and HTTPS only, without sending credentials to another origin.

    The standard handler copies ``Authorization`` and ``X-API-Key`` onto the
    redirected request, whatever host the ``Location`` header names, and it
    follows a redirect from HTTPS to HTTP. It also follows a redirect to
    ``ftp://``, and it refuses other schemes with an ``HTTPError`` that quotes
    the whole target, query included.
    """

    def http_error_302(
        self, req: Request, fp: IO[bytes], code: int, msg: str, headers: HTTPMessage
    ) -> Any:
        """Refuse a target that is not HTTP or HTTPS before the base class follows or quotes it."""
        # The base class reads the same header: Location, else URI
        location: str | None = None
        if "location" in headers:
            location = headers["location"]
        elif "uri" in headers:
            location = headers["uri"]
        if location is not None:
            try:
                target = urljoin(req.full_url, location)
            except ValueError:
                # Only a Location that does not parse gets here, and redact_url
                # shows it as "<invalid URL>"
                target = location
            parts = _split(target)
            if parts is None or parts.scheme not in ("http", "https"):
                fp.close()
                raise InsecureTransportError(
                    f"Refusing a redirect to {redact_url(target)}: "
                    "a registry download follows redirects to HTTP and HTTPS URLs only"
                )
        return super().http_error_302(req, fp, code, msg, headers)

    # The base class binds these names to its own http_error_302
    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(
        self,
        req: Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> Request | None:
        if urlsplit(req.full_url).scheme == "https" and urlsplit(newurl).scheme != "https":
            fp.close()
            raise InsecureTransportError(
                f"Refusing a redirect from HTTPS to {redact_url(newurl)}: "
                "a registry download that starts on HTTPS stays on HTTPS"
            )
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and url_origin(newurl) != url_origin(req.full_url):
            for name in list(new.headers):
                if name.lower() in _CREDENTIAL_HEADERS:
                    new.remove_header(name)
        return new


def urlopen(request: Request, timeout: float) -> Any:
    """Open ``request`` and follow redirects through ``_CredentialRedirectHandler``.

    Use this, not ``urllib.request.urlopen``, whose redirect handling forwards
    credential headers to any host.
    """
    return build_opener(_CredentialRedirectHandler).open(request, timeout=timeout)


class RemoteRegistryClient:
    """
    Client for downloading TechFacts artifacts from remote registries.

    Features:
    - Automatic caching (avoids re-downloading unchanged artifacts)
    - Configurable authentication (API keys, Bearer tokens)
    - Retry logic for transient network failures
    - Support for HTTP/HTTPS URLs

    Example:
        >>> client = RemoteRegistryClient(cache_dir="/tmp/techfacts-cache")
        >>> artifact = client.download_artifact(
        ...     "https://registry.example.com/artifacts/product-v1.0.0.json",
        ...     auth_token="Bearer abc123"
        ... )
    """

    def __init__(
        self,
        cache_dir: Path | None = None,
        timeout: int = 30,
        max_retries: int = 3,
    ):
        """
        Initialize remote registry client.

        Args:
            cache_dir: Directory for caching downloaded artifacts (default: ~/.techfacts/cache/).
                A new directory is created with mode 0700.
            timeout: Request timeout in seconds
            max_retries: Maximum retry attempts for failed requests
        """
        self.cache_dir = cache_dir or Path.home() / ".techfacts" / "cache"
        self.cache_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

        self.timeout = timeout
        self.max_retries = max_retries

    def download_artifact(
        self,
        url: str,
        auth_token: str | None = None,
        api_key: str | None = None,
        headers: dict[str, str] | None = None,
        force_refresh: bool = False,
    ) -> TechFactsArtifact:
        """
        Download TechFacts artifact from remote URL.

        Args:
            url: HTTPS URL to artifact JSON file
            auth_token: Bearer token for authentication (e.g., "Bearer abc123")
            api_key: API key for authentication (added as X-API-Key header)
            headers: Additional HTTP headers
            force_refresh: Skip cache and force re-download

        Returns:
            TechFactsArtifact parsed from remote JSON

        Raises:
            ValueError: If URL is invalid
            InsecureTransportError: If credentials would go over plain HTTP, or a
                redirect leaves HTTPS or names a URL that is not HTTP or HTTPS
            HTTPError: If download fails (404, 403, etc.). Its ``url`` is the final
                URL as ``redact_url`` returns it, and it chains no other exception.
            json.JSONDecodeError: If response is not valid JSON
            pydantic.ValidationError: If JSON doesn't match TechFacts schema

        Example:
            >>> client = RemoteRegistryClient()
            >>> artifact = client.download_artifact(
            ...     "https://registry.example.com/product-v1.0.0.json",
            ...     api_key="my-secret-key"
            ... )
        """
        # Build request headers
        request_headers = headers.copy() if headers else {}

        if auth_token:
            # Support both "Bearer xyz" and "xyz" formats
            if not auth_token.startswith("Bearer "):
                auth_token = f"Bearer {auth_token}"
            request_headers["Authorization"] = auth_token

        if api_key:
            request_headers["X-API-Key"] = api_key

        # Validate URL. Credentials travel over HTTPS only.
        self._validate_url(url, sends_credentials=_carries_credentials(request_headers))

        # Only HTTPS downloads use the cache: a plain-HTTP response could have
        # been substituted in transit and must not outlive this call.
        use_cache = urlsplit(url).scheme == "https"

        # Check cache first (unless force_refresh)
        if use_cache and not force_refresh:
            cached_artifact = self._get_from_cache(url)
            if cached_artifact:
                return cached_artifact

        # Download artifact with retry logic
        last_error: HTTPError | TimeoutError | URLError | None = None
        refused: HTTPError | None = None
        for attempt in range(self.max_retries):
            try:
                response_data = self._fetch(url, request_headers)

                # Parse JSON
                try:
                    artifact_data = json.loads(response_data)
                except json.JSONDecodeError as e:
                    raise json.JSONDecodeError(
                        f"Invalid JSON response from {redact_url(url)}",
                        e.doc,
                        e.pos,
                    ) from e

                # Validate against TechFacts schema
                artifact = TechFactsArtifact(**artifact_data)

                # Cache for future use
                if use_cache:
                    self._save_to_cache(url, artifact_data)

                return artifact

            except HTTPError as e:
                last_error = e
                # Retry on 5xx errors, fail immediately on 4xx
                if e.code < 500:
                    refused = _redacted_http_error(e, url)
                elif attempt < self.max_retries - 1:
                    # Wait before retry (simple exponential backoff)
                    import time

                    time.sleep(2**attempt)
            except (TimeoutError, URLError) as e:
                last_error = e
                # Retry on network errors
                if attempt < self.max_retries - 1:
                    import time

                    time.sleep(2**attempt)
            if refused is not None:
                # Raised outside the handler, so e is neither its cause nor its context
                raise refused from None

        # All retries exhausted
        raise URLError(
            f"Failed to download artifact from {redact_url(url)} "
            f"after {self.max_retries} attempts: {last_error}"
        )

    def _fetch(self, url: str, headers: dict[str, str]) -> bytes:
        """Return the response body for ``url``.

        http.client raises ``InvalidURL``, other ``HTTPException`` types and
        ``ValueError`` with the request target, a header value or response bytes
        in the message, and any of these can hold a credential. They leave here as
        a ``ValueError`` or ``URLError`` that names ``redact_url(url)`` only, raised
        outside the handler so the original is neither the cause nor the context.
        """
        failure: Exception
        try:
            with urlopen(Request(url, headers=headers), timeout=self.timeout) as response:
                body: bytes = response.read()
            return body
        except (URLError, TimeoutError, InsecureTransportError):
            # Their messages carry no request target; download_artifact handles them
            raise
        except (InvalidURL, ValueError):
            failure = ValueError(f"Invalid registry request for {redact_url(url)}")
        except HTTPException as error:
            # A protocol error, such as a dropped connection: retried like URLError
            failure = URLError(
                f"Failed to download artifact from {redact_url(url)}: {type(error).__name__}"
            )
        raise failure from None

    def _validate_url(self, url: str, sends_credentials: bool = False) -> None:
        """
        Validate that URL is well-formed and uses HTTP or HTTPS.

        Args:
            url: URL to validate
            sends_credentials: The request carries a credential header

        Every message shows ``redact_url(url)`` only. The standard library quotes
        the whole URL when it rejects one, so a URL it would reject stops here.

        Raises:
            ValueError: If URL is invalid
            InsecureTransportError: If a credential would go over plain HTTP
        """
        # Checked before parsing: urlsplit silently drops tabs and newlines
        if any(char.isspace() or not char.isprintable() for char in url):
            raise ValueError(
                "Invalid URL (spaces and control characters must be percent-encoded): "
                f"{redact_url(url)}"
            )

        parsed = _split(url)
        if parsed is None:
            raise ValueError(f"Invalid URL: {redact_url(url)}")

        if not parsed.scheme:
            raise ValueError(f"Invalid URL (missing scheme): {redact_url(url)}")

        if parsed.scheme not in ["http", "https"]:
            raise ValueError(f"URL must use HTTP or HTTPS protocol: {redact_url(url)}")

        if "@" in parsed.netloc:
            raise ValueError(
                "Invalid URL (credentials in the URL are not supported; pass a token "
                "or API key instead): "
                f"{redact_url(url)}"
            )

        if not parsed.hostname:
            raise ValueError(f"Invalid URL (missing host): {redact_url(url)}")

        # Plain HTTP: refuse credentials, warn otherwise
        if parsed.scheme == "http":
            if sends_credentials:
                raise InsecureTransportError(
                    f"Refusing to send registry credentials over plain HTTP to "
                    f"{redact_url(url)}. Use an HTTPS URL."
                )

            import warnings

            warnings.warn(
                f"Using insecure HTTP connection: {redact_url(url)}. Consider using HTTPS.",
                UserWarning,
                stacklevel=2,
            )

    def _get_cache_path(self, url: str) -> Path:
        """
        Generate cache file path for URL.

        Uses URL hash to avoid filesystem issues with special characters.

        Args:
            url: Artifact URL

        Returns:
            Path to cache file
        """
        # Hash URL to create safe filename
        url_hash = hashlib.sha256(url.encode()).hexdigest()
        return self.cache_dir / f"{url_hash}.json"

    def _get_from_cache(self, url: str) -> TechFactsArtifact | None:
        """
        Retrieve artifact from local cache.

        Args:
            url: Artifact URL

        Returns:
            Cached artifact, or None if not in cache or invalid
        """
        cache_path = self._get_cache_path(url)

        if not cache_path.exists():
            return None

        try:
            with open(cache_path) as f:
                artifact_data = json.load(f)
            return TechFactsArtifact(**artifact_data)
        except (json.JSONDecodeError, Exception):
            # Cache corrupted or schema changed - ignore and re-download
            return None

    def _save_to_cache(self, url: str, artifact_data: dict) -> None:
        """
        Save artifact to local cache.

        The file gets mode 0600, because the download may have needed a
        credential. ``fchmod`` also tightens an entry an older release wrote.

        Args:
            url: Artifact URL (used as cache key)
            artifact_data: Raw artifact JSON data
        """
        cache_path = self._get_cache_path(url)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)

        try:
            fd = os.open(cache_path, flags, 0o600)
            with os.fdopen(fd, "w") as f:
                if hasattr(os, "fchmod"):
                    os.fchmod(f.fileno(), 0o600)
                json.dump(artifact_data, f, indent=2)
        except OSError as e:
            # Cache write failure is non-fatal - just log and continue
            import warnings

            warnings.warn(f"Failed to cache artifact: {e}", UserWarning, stacklevel=2)

    def clear_cache(self, url: str | None = None) -> int:
        """
        Clear cached artifacts.

        Args:
            url: Specific URL to clear (None = clear all)

        Returns:
            Number of cache entries removed
        """
        if url:
            # Clear specific URL
            cache_path = self._get_cache_path(url)
            if cache_path.exists():
                cache_path.unlink()
                return 1
            return 0
        else:
            # Clear all cache
            count = 0
            for cache_file in self.cache_dir.glob("*.json"):
                cache_file.unlink()
                count += 1
            return count

    def get_cache_info(self) -> dict[str, Any]:
        """
        Get cache statistics.

        Returns:
            Dict with cache_dir, total_files, total_size_bytes
        """
        cache_files = list(self.cache_dir.glob("*.json"))
        total_size = sum(f.stat().st_size for f in cache_files)

        return {
            "cache_dir": str(self.cache_dir),
            "total_files": len(cache_files),
            "total_size_bytes": total_size,
            "total_size_mb": round(total_size / (1024 * 1024), 2),
        }


def is_url(path: str) -> bool:
    """
    Check if a path string is a URL (http/https).

    The test is the prefix, case-insensitive, not a parse: a malformed URL still
    goes to the download path, which refuses it without echoing it, and a local
    path never goes to the network.

    Args:
        path: File path or URL string

    Returns:
        True if path is a URL, False if local file path

    Example:
        >>> is_url("https://example.com/artifact.json")
        True
        >>> is_url("/tmp/artifact.json")
        False
    """
    return isinstance(path, str) and path[:8].lower().startswith(("http://", "https://"))


def load_artifact(
    path: str,
    auth_token: str | None = None,
    api_key: str | None = None,
    force_refresh: bool = False,
) -> TechFactsArtifact:
    """
    Load TechFacts artifact from local file or remote URL.

    Automatically detects whether path is a URL or local file and
    uses appropriate loading method.

    Args:
        path: Local file path or HTTPS URL
        auth_token: Bearer token for remote downloads
        api_key: API key for remote downloads
        force_refresh: Skip cache for remote downloads

    Returns:
        TechFactsArtifact

    Example:
        >>> # Load from local file
        >>> artifact = load_artifact("/tmp/artifact.json")

        >>> # Load from remote URL
        >>> artifact = load_artifact(
        ...     "https://registry.example.com/artifact.json",
        ...     api_key="secret"
        ... )
    """
    if is_url(path):
        # Remote URL - use registry client
        client = RemoteRegistryClient()
        return client.download_artifact(
            path,
            auth_token=auth_token,
            api_key=api_key,
            force_refresh=force_refresh,
        )
    else:
        # Local file - load directly
        with open(path) as f:
            artifact_data = json.load(f)
        return TechFactsArtifact(**artifact_data)
