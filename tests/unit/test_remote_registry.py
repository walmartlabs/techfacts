# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
Unit tests for remote registry client.

Tests:
- URL validation
- Artifact downloading
- Caching behavior
- Authentication (API keys, Bearer tokens)
- Error handling
"""

import json
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch
from urllib.error import HTTPError

import pytest

from techfacts.models.artifact import TechFactsArtifact
from techfacts.registry.remote import (
    RemoteRegistryClient,
    is_url,
    load_artifact,
)


class TestURLValidation:
    """Test URL validation and detection."""

    def test_is_url_detects_https(self):
        """is_url() identifies HTTPS URLs."""
        assert is_url("https://example.com/artifact.json") is True

    def test_is_url_detects_http(self):
        """is_url() identifies HTTP URLs."""
        assert is_url("http://example.com/artifact.json") is True

    def test_is_url_rejects_local_paths(self):
        """is_url() rejects local file paths."""
        assert is_url("/tmp/artifact.json") is False
        assert is_url("./artifact.json") is False
        assert is_url("artifact.json") is False

    def test_validate_url_accepts_https(self):
        """Client accepts HTTPS URLs."""
        client = RemoteRegistryClient()
        # Should not raise
        client._validate_url("https://example.com/artifact.json")

    def test_validate_url_warns_on_http(self):
        """Client warns but accepts HTTP URLs."""
        client = RemoteRegistryClient()
        with pytest.warns(UserWarning, match="insecure HTTP"):
            client._validate_url("http://example.com/artifact.json")

    def test_validate_url_rejects_invalid_scheme(self):
        """Client rejects non-HTTP(S) schemes."""
        client = RemoteRegistryClient()
        with pytest.raises(ValueError, match="HTTP or HTTPS"):
            client._validate_url("ftp://example.com/artifact.json")

    def test_validate_url_rejects_missing_host(self):
        """Client rejects URLs without hostname."""
        client = RemoteRegistryClient()
        with pytest.raises(ValueError, match="missing host"):
            client._validate_url("https:///artifact.json")


class TestArtifactDownload:
    """Test artifact downloading from remote URLs."""

    def create_mock_artifact_response(self):
        """Create mock artifact JSON response."""
        artifact_data = {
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

        mock_response = Mock()
        mock_response.json.return_value = artifact_data
        mock_response.status_code = 200
        mock_response.raise_for_status = Mock()

        return mock_response, artifact_data

    @patch("techfacts.registry.remote.urlopen")
    def test_download_artifact_success(self, mock_urlopen):
        """Client successfully downloads and parses artifact."""
        _, artifact_data = self.create_mock_artifact_response()

        # Mock urlopen to return JSON data
        mock_response = MagicMock()
        mock_response.read.return_value = json.dumps(artifact_data).encode("utf-8")
        mock_response.__enter__.return_value = mock_response
        mock_response.__exit__.return_value = None
        mock_urlopen.return_value = mock_response

        with tempfile.TemporaryDirectory() as tmpdir:
            client = RemoteRegistryClient(cache_dir=Path(tmpdir))
            artifact = client.download_artifact("https://example.com/artifact.json")

            assert isinstance(artifact, TechFactsArtifact)
            assert artifact.product_identity.vendor == "TestCorp"
            assert artifact.product_identity.version == "1.0.0"
            assert len(artifact.components) == 1

    @patch("techfacts.registry.remote.urlopen")
    @patch("techfacts.registry.remote.Request")
    def test_download_with_bearer_token(self, mock_request_cls, mock_urlopen):
        """Client sends Bearer token in Authorization header."""
        _, artifact_data = self.create_mock_artifact_response()

        mock_response = MagicMock()
        mock_response.read.return_value = json.dumps(artifact_data).encode("utf-8")
        mock_response.__enter__.return_value = mock_response
        mock_response.__exit__.return_value = None
        mock_urlopen.return_value = mock_response

        mock_request = MagicMock()
        mock_request_cls.return_value = mock_request

        with tempfile.TemporaryDirectory() as tmpdir:
            client = RemoteRegistryClient(cache_dir=Path(tmpdir))
            client.download_artifact(
                "https://example.com/artifact.json", auth_token="Bearer abc123"
            )

            # Verify Authorization header was sent
            mock_request_cls.assert_called_once()
            call_args = mock_request_cls.call_args
            headers = call_args[1]["headers"] if len(call_args) > 1 else call_args[0][1]
            assert "Authorization" in headers
            assert headers["Authorization"] == "Bearer abc123"

    @patch("techfacts.registry.remote.urlopen")
    @patch("techfacts.registry.remote.Request")
    def test_download_with_api_key(self, mock_request_cls, mock_urlopen):
        """Client sends API key in X-API-Key header."""
        _, artifact_data = self.create_mock_artifact_response()

        mock_response = MagicMock()
        mock_response.read.return_value = json.dumps(artifact_data).encode("utf-8")
        mock_response.__enter__.return_value = mock_response
        mock_response.__exit__.return_value = None
        mock_urlopen.return_value = mock_response

        mock_request = MagicMock()
        mock_request_cls.return_value = mock_request

        with tempfile.TemporaryDirectory() as tmpdir:
            client = RemoteRegistryClient(cache_dir=Path(tmpdir))
            client.download_artifact("https://example.com/artifact.json", api_key="secret-key-123")

            # Verify X-API-Key header was sent
            mock_request_cls.assert_called_once()
            call_args = mock_request_cls.call_args
            headers = call_args[1]["headers"] if len(call_args) > 1 else call_args[0][1]
            assert "X-API-Key" in headers
            assert headers["X-API-Key"] == "secret-key-123"

    @patch("techfacts.registry.remote.urlopen")
    @patch("techfacts.registry.remote.Request")
    def test_download_adds_bearer_prefix(self, mock_request_cls, mock_urlopen):
        """Client adds 'Bearer ' prefix if not present in token."""
        _, artifact_data = self.create_mock_artifact_response()

        mock_response = MagicMock()
        mock_response.read.return_value = json.dumps(artifact_data).encode("utf-8")
        mock_response.__enter__.return_value = mock_response
        mock_response.__exit__.return_value = None
        mock_urlopen.return_value = mock_response

        mock_request = MagicMock()
        mock_request_cls.return_value = mock_request

        with tempfile.TemporaryDirectory() as tmpdir:
            client = RemoteRegistryClient(cache_dir=Path(tmpdir))
            client.download_artifact(
                "https://example.com/artifact.json",
                auth_token="xyz789",  # No "Bearer " prefix
            )

            # Verify "Bearer " was added
            mock_request_cls.assert_called_once()
            call_args = mock_request_cls.call_args
            headers = call_args[1]["headers"] if len(call_args) > 1 else call_args[0][1]
            assert headers["Authorization"] == "Bearer xyz789"

    @patch("techfacts.registry.remote.urlopen")
    def test_download_http_error_raises(self, mock_urlopen):
        """Client raises HTTPError on failed download."""
        mock_urlopen.side_effect = HTTPError(
            "https://example.com/missing.json", 404, "Not Found", {}, None
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            client = RemoteRegistryClient(cache_dir=Path(tmpdir))
            with pytest.raises(HTTPError):
                client.download_artifact("https://example.com/missing.json")

    @patch("techfacts.registry.remote.urlopen")
    def test_download_invalid_json_raises(self, mock_urlopen):
        """Client raises JSONDecodeError on invalid JSON."""
        mock_response = MagicMock()
        mock_response.read.return_value = b"not valid json{{{["
        mock_response.__enter__.return_value = mock_response
        mock_response.__exit__.return_value = None
        mock_urlopen.return_value = mock_response

        with tempfile.TemporaryDirectory() as tmpdir:
            client = RemoteRegistryClient(cache_dir=Path(tmpdir))
            with pytest.raises(json.JSONDecodeError, match="Invalid JSON"):
                client.download_artifact("https://example.com/invalid.json")


class TestCaching:
    """Test artifact caching behavior."""

    def create_mock_artifact_response(self):
        """Create mock artifact JSON response."""
        artifact_data = {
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

        return artifact_data

    @patch("techfacts.registry.remote.urlopen")
    def test_caching_avoids_redundant_downloads(self, mock_urlopen):
        """Client uses cached artifact on second request."""
        artifact_data = self.create_mock_artifact_response()

        mock_response = MagicMock()
        mock_response.read.return_value = json.dumps(artifact_data).encode("utf-8")
        mock_response.__enter__.return_value = mock_response
        mock_response.__exit__.return_value = None
        mock_urlopen.return_value = mock_response

        with tempfile.TemporaryDirectory() as tmpdir:
            client = RemoteRegistryClient(cache_dir=Path(tmpdir))
            url = "https://example.com/artifact.json"

            # First download
            artifact1 = client.download_artifact(url)
            assert mock_urlopen.call_count == 1

            # Second download (should use cache)
            artifact2 = client.download_artifact(url)
            assert mock_urlopen.call_count == 1  # No additional download

            # Both should be identical
            assert artifact1.product_identity.version == artifact2.product_identity.version

    @patch("techfacts.registry.remote.urlopen")
    def test_force_refresh_bypasses_cache(self, mock_urlopen):
        """force_refresh flag forces re-download."""
        artifact_data = self.create_mock_artifact_response()

        mock_response = MagicMock()
        mock_response.read.return_value = json.dumps(artifact_data).encode("utf-8")
        mock_response.__enter__.return_value = mock_response
        mock_response.__exit__.return_value = None
        mock_urlopen.return_value = mock_response

        with tempfile.TemporaryDirectory() as tmpdir:
            client = RemoteRegistryClient(cache_dir=Path(tmpdir))
            url = "https://example.com/artifact.json"

            # First download
            client.download_artifact(url)
            assert mock_urlopen.call_count == 1

            # Force refresh (should re-download)
            client.download_artifact(url, force_refresh=True)
            assert mock_urlopen.call_count == 2

    @patch("techfacts.registry.remote.urlopen")
    def test_clear_cache_specific_url(self, mock_urlopen):
        """clear_cache() removes specific URL from cache."""
        artifact_data = self.create_mock_artifact_response()

        mock_response = MagicMock()
        mock_response.read.return_value = json.dumps(artifact_data).encode("utf-8")
        mock_response.__enter__.return_value = mock_response
        mock_response.__exit__.return_value = None
        mock_urlopen.return_value = mock_response

        with tempfile.TemporaryDirectory() as tmpdir:
            client = RemoteRegistryClient(cache_dir=Path(tmpdir))
            url = "https://example.com/artifact.json"

            # Download and cache
            client.download_artifact(url)
            cache_path = client._get_cache_path(url)
            assert cache_path.exists()

            # Clear cache
            removed = client.clear_cache(url)
            assert removed == 1
            assert not cache_path.exists()

    @patch("techfacts.registry.remote.urlopen")
    def test_clear_cache_all(self, mock_urlopen):
        """clear_cache() with no args clears all cached artifacts."""
        artifact_data = self.create_mock_artifact_response()

        mock_response = MagicMock()
        mock_response.read.return_value = json.dumps(artifact_data).encode("utf-8")
        mock_response.__enter__.return_value = mock_response
        mock_response.__exit__.return_value = None
        mock_urlopen.return_value = mock_response

        with tempfile.TemporaryDirectory() as tmpdir:
            client = RemoteRegistryClient(cache_dir=Path(tmpdir))

            # Download multiple artifacts
            client.download_artifact("https://example.com/artifact1.json")
            client.download_artifact("https://example.com/artifact2.json")

            # Verify cache has files
            cache_info = client.get_cache_info()
            assert cache_info["total_files"] == 2

            # Clear all cache
            removed = client.clear_cache()
            assert removed == 2

            cache_info = client.get_cache_info()
            assert cache_info["total_files"] == 0

    def test_get_cache_info(self):
        """get_cache_info() returns cache statistics."""
        with tempfile.TemporaryDirectory() as tmpdir:
            client = RemoteRegistryClient(cache_dir=Path(tmpdir))

            # Create dummy cache files
            (client.cache_dir / "file1.json").write_text("test1")
            (client.cache_dir / "file2.json").write_text("test2")

            info = client.get_cache_info()
            assert info["total_files"] == 2
            assert info["total_size_bytes"] > 0
            assert "cache_dir" in info


class TestLoadArtifactHelper:
    """Test load_artifact() helper function."""

    def test_load_local_file(self, tmp_path):
        """load_artifact() loads local files."""
        artifact_data = {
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

        artifact_file = tmp_path / "artifact.json"
        artifact_file.write_text(json.dumps(artifact_data))

        artifact = load_artifact(str(artifact_file))
        assert isinstance(artifact, TechFactsArtifact)
        assert artifact.product_identity.vendor == "TestCorp"

    @patch("techfacts.registry.remote.RemoteRegistryClient.download_artifact")
    def test_load_remote_url(self, mock_download):
        """load_artifact() downloads remote URLs."""
        mock_artifact = MagicMock(spec=TechFactsArtifact)
        mock_download.return_value = mock_artifact

        artifact = load_artifact("https://example.com/artifact.json", api_key="test-key")

        assert artifact == mock_artifact
        mock_download.assert_called_once()


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
