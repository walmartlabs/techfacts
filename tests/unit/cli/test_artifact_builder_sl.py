# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for SL-C computation wiring in artifact builder."""

from unittest.mock import MagicMock, patch

from techfacts.cli.workflows.artifact_builder import ArtifactBuilder
from techfacts.models.sl_capability import IEC62443SLScore


class TestArtifactBuilderSLCapability:
    """Tests for compute_sl_capability_from_results()."""

    def test_returns_sl_score_when_sl_baseline_present(self):
        """When TF_IEC62443_SL_V1 results exist, returns IEC62443SLScore."""
        builder = ArtifactBuilder()
        mock_result = MagicMock()
        mock_result.check_results = []
        baseline_results = {
            "TF_IEC62443_SL_V1": {"result": mock_result, "deviations": []},
        }
        with patch(
            "techfacts.cli.workflows.artifact_builder.compute_sl_capability"
        ) as mock_compute:
            mock_score = MagicMock(spec=IEC62443SLScore)
            mock_compute.return_value = mock_score
            result = builder.compute_sl_capability_from_results(baseline_results)
            mock_compute.assert_called_once_with(mock_result)
            assert result is mock_score

    def test_returns_none_when_sl_baseline_absent(self):
        """When TF_IEC62443_SL_V1 not in results, returns None."""
        builder = ArtifactBuilder()
        baseline_results = {
            "TF_CORE_V1": {"result": MagicMock(), "deviations": []},
        }
        result = builder.compute_sl_capability_from_results(baseline_results)
        assert result is None

    def test_returns_none_when_no_baselines(self):
        """When baseline_results is empty, returns None."""
        builder = ArtifactBuilder()
        result = builder.compute_sl_capability_from_results({})
        assert result is None
