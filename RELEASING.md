# Releasing TechFacts

A pushed tag starts `.github/workflows/release.yml`. The workflow builds the sdist and wheel, checks that the tag matches the package version, writes a CycloneDX SBOM of the installed wheel, publishes to PyPI, signs the files with Sigstore and creates the GitHub release.

## One-time setup

1. On PyPI, add a trusted publisher for the `techfacts` project: owner `walmartlabs`, repository `techfacts`, workflow `release.yml`, environment `pypi`. No API token is stored in GitHub.
2. In the GitHub repository settings, create an environment named `pypi`. Add required reviewers if a person must approve each upload.
3. Enable private vulnerability reporting (Settings, Security). `.github/SECURITY.md` sends reporters there.

## Cut a release

1. Set `__version__` in `src/techfacts/version.py`. Use the PEP 440 form: `1.0.0rc1` for tag `v1.0.0-rc1`, `1.0.0` for tag `v1.0.0`.
2. Rebuild the wheel the offline wizard loads and commit `docs/wizard/dist/`:

   ```bash
   python wizard/build_techfacts_wheel.py
   ```

3. Move the `Unreleased` heading in `CHANGELOG.md` to the version and date.
4. Run the checks CI runs:

   ```bash
   python -m ruff check src/ tests/
   python -m ruff format --check src/ tests/
   python -m mypy src/techfacts --ignore-missing-imports
   python -m pytest -m "not integration"
   ```

5. Merge to `main`. Wait for CI to pass on the merge commit.
6. Tag the merge commit and push the tag:

   ```bash
   git tag -a v1.0.0-rc1 -m "TechFacts 1.0.0-rc1"
   git push origin v1.0.0-rc1
   ```

The workflow marks a release candidate as a GitHub pre-release. pip installs a release candidate only when asked for it by version (`pip install techfacts==1.0.0rc1`) or with `--pre`.

If the tag and `version.py` disagree, the build job fails before anything is published. PyPI never accepts the same version twice, so a bad release needs a new version number.

## Verify a release

Each file on the GitHub release has a Sigstore bundle (`.sigstore.json`) next to it. To check a wheel:

```bash
python -m pip install sigstore
python -m sigstore verify identity \
  --cert-identity "https://github.com/walmartlabs/techfacts/.github/workflows/release.yml@refs/tags/v1.0.0-rc1" \
  --cert-oidc-issuer https://token.actions.githubusercontent.com \
  techfacts-1.0.0rc1-py3-none-any.whl
```

The SBOM (`techfacts-<version>.cdx.json`) lists the packages installed with the wheel on the build runner.
