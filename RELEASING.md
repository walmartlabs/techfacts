# Releasing TechFacts

A pushed tag starts `.github/workflows/release.yml`. The build job installs the hash-pinned tools in `.github/release-requirements.txt`, builds the sdist and wheel, records their SHA-256 digests, uploads them and checks that the tag matches the package version. The sbom job installs the wheel from wheels only and writes a CycloneDX SBOM without running the installed code. The smoke-test job installs the wheel and runs `tf-baselines --help`. The pypi job checks each file against the build job's digests and publishes to PyPI. The github-release job runs the same check, takes only the SBOM file from the sbom job, signs the files with Sigstore and creates the GitHub release.

Pull requests to `main`, pushes to `main` and manual runs run the same build, sbom and smoke-test jobs. A release-check job then runs the github-release job's checks on the files. These runs publish and sign nothing.

## One-time setup

1. On PyPI, add a trusted publisher for the `techfacts` project: owner `walmartlabs`, repository `techfacts`, workflow `release.yml`, environment `pypi`. No API token is stored in GitHub.
2. In the GitHub repository settings, create an environment named `pypi`. Under Deployment branches and tags, allow only tags that match `v*`, so a job on a pull request or branch cannot use it. Add required reviewers if a person must approve each upload.
3. Enable private vulnerability reporting (Settings, Security). [.github/SECURITY.md](.github/SECURITY.md) sends reporters there.

## Cut a release

1. Set `__version__` in `src/techfacts/version.py`. Use the PEP 440 form: `1.0.0rc1` for tag `v1.0.0-rc1`, `1.0.0` for tag `v1.0.0`.
2. Rebuild the wheel the offline wizard loads and commit `docs/wizard/dist/`:

   ```bash
   python wizard/build_techfacts_wheel.py
   ```

3. Move the `Unreleased` heading in [CHANGELOG.md](CHANGELOG.md) to the version and date.
4. Run the checks CI runs:

   ```bash
   python -m ruff check src/ tests/
   python -m ruff format --check src/ tests/
   python -m mypy src/techfacts --ignore-missing-imports
   python -m pytest -m "not integration"
   ```

5. Merge to `main`. Wait for CI and the Release workflow to pass on the merge commit. To check again right before you tag, for example after a dependency release, run the Release workflow on `main` from the Actions tab (Run workflow).
6. Tag the merge commit and push the tag:

   ```bash
   git tag -a v1.0.0-rc1 -m "TechFacts 1.0.0-rc1"
   git push origin v1.0.0-rc1
   ```

The workflow marks a release candidate as a GitHub pre-release. While no final release exists, `pip install techfacts` installs the newest release candidate. After the first final release, pip skips release candidates unless you name the version (`pip install techfacts==1.0.0rc1`) or pass `--pre`.

If the tag and `version.py` disagree, the build job fails before anything is published. PyPI never accepts the same version twice, so a bad release needs a new version number.

## Update the release tools

`.github/release-requirements.txt` pins pip, build, setuptools, wheel and their dependencies with hashes. Dependabot's uv ecosystem opens a pull request when one of them has a new release. It reruns `uv pip compile` with the hashes and the Python version in the file's header, and the Release workflow on that pull request installs the new pins with `--require-hashes` and builds with them.

After you change `.github/release-requirements.in`, regenerate the file yourself:

```bash
cd .github
uv pip compile --generate-hashes --python-version 3.13 --python-platform linux \
  release-requirements.in -o release-requirements.txt
```

## Verify a release

Each file on the GitHub release has a Sigstore bundle (`.sigstore.json`) next to it. To check a wheel:

```bash
python -m pip install sigstore
python -m sigstore verify identity \
  --cert-identity "https://github.com/walmartlabs/techfacts/.github/workflows/release.yml@refs/tags/v1.0.0-rc1" \
  --cert-oidc-issuer https://token.actions.githubusercontent.com \
  techfacts-1.0.0rc1-py3-none-any.whl
```

The SBOM (`techfacts-<version>.cdx.json`) lists the wheel and the packages installed with it on the release runner.
