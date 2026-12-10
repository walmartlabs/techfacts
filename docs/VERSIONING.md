# Versioning

TechFacts has three version numbers. Each one moves for a different reason.

| Number | Where it lives | Example | Changes when |
|:--|:--|:--|:--|
| Package version | `techfacts.__version__`, PyPI | `1.0.0rc2` | Any release of the Python package |
| Format version | `techfacts.version.FORMAT_VERSION`, the artifact `$schema` URL | `1.0` | The artifact JSON format changes |
| Baseline ID | `meta.baseline_standards` in each artifact | `TF_CORE_V1` | A baseline's controls or pass rules change |

## Package version

The package follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) and writes
pre-releases in PEP 440 form (`1.0.0rc1`). Git tags use the SemVer form (`v1.0.0-rc1`).

## Format version

Every artifact declares the format in `$schema`:

```
https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json
```

The URL names `docs/schemas/v1.0/artifact.json` on the main branch. The build generates it from the
Pydantic models, and `tests/unit/test_published_schema.py` fails when the file and the models
disagree.

Within format 1.x:

- **Additive changes** keep the major number and raise the minor number (1.0 to 1.1): a new
  optional field, a new profile, a new enum value that older readers can ignore.
- **Breaking changes** raise the major number (1.x to 2.0): removing or renaming a field,
  changing a field's type, making an optional field required, or changing what a signature
  covers.

A package release can ship without a format change. Format 1.0 artifacts stay readable by
every 1.x package.

### Release candidate caveat

`1.0.0rc2` is a release candidate. Format 1.0 is frozen at the final `1.0.0` release. Until
then, review findings may still change the format, and artifacts produced by a release
candidate may need regenerating.

## Baselines

A baseline ID such as `TF_CORE_V1` names a fixed set of controls and pass rules. Artifacts
record baseline IDs only, not baseline versions, so a reader trusts that a baseline ID means
the same thing in every artifact that cites it.

From `1.0.0` on, the controls and pass rules of a shipped baseline ID do not change. A change
to what a control checks, or to the set of controls, ships under a new ID (`TF_CORE_V2`). The
old baseline stays in the registry so that existing artifacts still verify. Fixes to a
baseline's titles, descriptions or references do not change its ID.

Each baseline JSON file in `src/techfacts/registry/core/` also carries a `version` field. It
records revisions made before the freeze (`TF_CORE_V1` is at 3.0.0) and does not appear in
artifacts.

## Experimental areas

These parts ship in 1.0 but can change in a minor release:

- **`AITransparencyProfile`**: the artifact stores it and the label renders it, but no
  baseline checks it yet.
- **MUD ingestion** (RFC 8520): `tf-wizard` reads a MUD file into
  `security_profiles.connectivity.network_requirements`. The mapping rules may change.
