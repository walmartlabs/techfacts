# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
Remote registry client for downloading TechFacts artifacts from URLs.

Supports:
- HTTP/HTTPS artifact downloads
- Authentication (API keys, Bearer tokens)
- Local caching to avoid redundant downloads
- URL validation and error handling
"""

import hashlib
import json
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from techfacts.models.artifact import TechFactsArtifact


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
            cache_dir: Directory for caching downloaded artifacts (default: ~/.techfacts/cache/)
            timeout: Request timeout in seconds
            max_retries: Maximum retry attempts for failed requests
        """
        self.cache_dir = cache_dir or Path.home() / ".techfacts" / "cache"
        self.cache_dir.mkdir(parents=True, exist_ok=True)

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
            ValueError: If URL is invalid or not HTTPS
            HTTPError: If download fails (404, 403, etc.)
            json.JSONDecodeError: If response is not valid JSON
            pydantic.ValidationError: If JSON doesn't match TechFacts schema

        Example:
            >>> client = RemoteRegistryClient()
            >>> artifact = client.download_artifact(
            ...     "https://registry.example.com/product-v1.0.0.json",
            ...     api_key="my-secret-key"
            ... )
        """
        # Validate URL
        self._validate_url(url)

        # Check cache first (unless force_refresh)
        if not force_refresh:
            cached_artifact = self._get_from_cache(url)
            if cached_artifact:
                return cached_artifact

        # Build request headers
        request_headers = headers.copy() if headers else {}

        if auth_token:
            # Support both "Bearer xyz" and "xyz" formats
            if not auth_token.startswith("Bearer "):
                auth_token = f"Bearer {auth_token}"
            request_headers["Authorization"] = auth_token

        if api_key:
            request_headers["X-API-Key"] = api_key

        # Download artifact with retry logic
        last_error: HTTPError | TimeoutError | URLError | None = None
        for attempt in range(self.max_retries):
            try:
                request = Request(url, headers=request_headers)
                with urlopen(request, timeout=self.timeout) as response:
                    response_data = response.read()

                # Parse JSON
                try:
                    artifact_data = json.loads(response_data)
                except json.JSONDecodeError as e:
                    raise json.JSONDecodeError(
                        f"Invalid JSON response from {url}",
                        e.doc,
                        e.pos,
                    ) from e

                # Validate against TechFacts schema
                artifact = TechFactsArtifact(**artifact_data)

                # Cache for future use
                self._save_to_cache(url, artifact_data)

                return artifact

            except HTTPError as e:
                last_error = e
                # Retry on 5xx errors, fail immediately on 4xx
                if e.code < 500:
                    raise HTTPError(
                        e.url,
                        e.code,
                        f"Failed to download artifact from {url}: HTTP {e.code}",
                        e.hdrs,
                        e.fp,
                    ) from e
                # Wait before retry (simple exponential backoff)
                if attempt < self.max_retries - 1:
                    import time

                    time.sleep(2**attempt)
            except (TimeoutError, URLError) as e:
                last_error = e
                # Retry on network errors
                if attempt < self.max_retries - 1:
                    import time

                    time.sleep(2**attempt)

        # All retries exhausted
        raise URLError(
            f"Failed to download artifact from {url} after {self.max_retries} attempts: {last_error}"
        )

    def _validate_url(self, url: str) -> None:
        """
        Validate that URL is well-formed and uses HTTPS.

        Args:
            url: URL to validate

        Raises:
            ValueError: If URL is invalid or not HTTPS
        """
        parsed = urlparse(url)

        if not parsed.scheme:
            raise ValueError(f"Invalid URL (missing scheme): {url}")

        if parsed.scheme not in ["http", "https"]:
            raise ValueError(f"URL must use HTTP or HTTPS protocol: {url}")

        if not parsed.netloc:
            raise ValueError(f"Invalid URL (missing host): {url}")

        # Warn if using HTTP (not HTTPS) but don't block
        if parsed.scheme == "http":
            import warnings

            warnings.warn(
                f"Using insecure HTTP connection: {url}. Consider using HTTPS.",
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

        Args:
            url: Artifact URL (used as cache key)
            artifact_data: Raw artifact JSON data
        """
        cache_path = self._get_cache_path(url)

        try:
            with open(cache_path, "w") as f:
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
    try:
        parsed = urlparse(path)
        return parsed.scheme in ["http", "https"]
    except Exception:
        return False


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
