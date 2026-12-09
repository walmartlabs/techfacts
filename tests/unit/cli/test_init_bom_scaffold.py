# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for bom/ directory scaffolding in tf-init."""

from pathlib import Path

from click.testing import CliRunner

from techfacts.cli.init import main


class TestBomScaffold:
    """Tests for bom/ directory and README creation during tf-init."""

    def test_bom_directory_created(self, tmp_path):
        """tf-init creates a bom/ directory in the workspace."""
        runner = CliRunner()
        with runner.isolated_filesystem(temp_dir=tmp_path) as td:
            result = runner.invoke(
                main,
                [
                    "--path",
                    td,
                    "--no-generate-keys",
                    "--no-create-template",
                ],
            )
            assert result.exit_code == 0
            bom_dir = Path(td) / "bom"
            assert bom_dir.is_dir(), "bom/ directory should be created"

    def test_bom_readme_created(self, tmp_path):
        """tf-init creates bom/README.md with guidance text."""
        runner = CliRunner()
        with runner.isolated_filesystem(temp_dir=tmp_path) as td:
            result = runner.invoke(
                main,
                [
                    "--path",
                    td,
                    "--no-generate-keys",
                    "--no-create-template",
                ],
            )
            assert result.exit_code == 0
            readme = Path(td) / "bom" / "README.md"
            assert readme.is_file(), "bom/README.md should be created"
            content = readme.read_text()
            assert "SBOM" in content
            assert "BOM_QUICKSTART" in content or "BOM Quick" in content

    def test_bom_directory_idempotent(self, tmp_path):
        """Running tf-init twice does not error or overwrite bom/README.md."""
        runner = CliRunner()
        with runner.isolated_filesystem(temp_dir=tmp_path) as td:
            # First run
            runner.invoke(
                main,
                [
                    "--path",
                    td,
                    "--no-generate-keys",
                    "--no-create-template",
                ],
            )
            # Write a custom file into bom/
            custom = Path(td) / "bom" / "my-sbom.json"
            custom.write_text("{}")

            # Second run
            result = runner.invoke(
                main,
                [
                    "--path",
                    td,
                    "--no-generate-keys",
                    "--no-create-template",
                ],
            )
            assert result.exit_code == 0
            # Custom file preserved
            assert custom.is_file()
            # README still exists
            assert (Path(td) / "bom" / "README.md").is_file()

    def test_bom_readme_not_overwritten(self, tmp_path):
        """If bom/README.md already exists, tf-init does not overwrite it."""
        runner = CliRunner()
        with runner.isolated_filesystem(temp_dir=tmp_path) as td:
            bom_dir = Path(td) / "bom"
            bom_dir.mkdir()
            readme = bom_dir / "README.md"
            readme.write_text("Custom content")

            result = runner.invoke(
                main,
                [
                    "--path",
                    td,
                    "--no-generate-keys",
                    "--no-create-template",
                ],
            )
            assert result.exit_code == 0
            assert readme.read_text() == "Custom content"

    def test_typed_template_does_not_create_bom(self, tmp_path):
        """tf-init --type skips workspace scaffolding (fast path)."""
        runner = CliRunner()
        with runner.isolated_filesystem(temp_dir=tmp_path) as td:
            result = runner.invoke(
                main,
                [
                    "--type",
                    "saas",
                    "--output",
                    str(Path(td) / "template.md"),
                ],
            )
            assert result.exit_code == 0
            assert not (Path(td) / "bom").exists()

    def test_typed_template_goes_in_the_path_folder(self, tmp_path, monkeypatch):
        """tf-init --type writes its template in --path, still without workspace scaffolding."""
        elsewhere, project = tmp_path / "elsewhere", tmp_path / "project"
        elsewhere.mkdir()
        monkeypatch.chdir(elsewhere)

        result = CliRunner().invoke(main, ["--type", "saas", "--path", str(project)])

        assert result.exit_code == 0, result.output
        assert (project / "techfacts-template-saas.md").is_file()
        assert not (project / "bom").exists()
        assert list(elsewhere.iterdir()) == []
