# TechFacts CI/CD Templates

Two ready-to-copy templates that regenerate, sign, validate, and publish
a TechFacts artifact automatically whenever you push a version tag. Copy
the one matching your CI platform into your own repository and edit the
variables at the top of the file. Neither template runs anything in the
TechFacts repository itself.

Both templates run the same 6 stages, in the same order:

1. Generate/refresh your SBOM and VEX (syft, trivy). See
   [`docs/SBOM_ECOSYSTEM_INTEGRATION.md`](../../docs/SBOM_ECOSYSTEM_INTEGRATION.md)
   for the full tool list, including CBOM and multi-tool setups.
2. `tf-generate`: builds and signs the TechFacts artifact with your own
   Ed25519 or RSA-4096 key.
3. `tf-validate --strict`: schema, baseline and signature check on the artifact
   you just built. It verifies the signature against the public key you
   commit at `PUBLIC_KEY`, so a signing secret that holds a different key
   fails the job.
4. *(Optional)* Sign the CycloneDX attestation with cosign.
5. *(Optional)* Publish the artifact and attestation to an OCI registry.
6. Publish to `.well-known/techfacts/{product}/{version}/`.

Steps 4 and 5 are commented as deletable in both templates. Remove them
if you don't use cosign or don't publish to a registry.

## GitHub Actions

Copy [`github-actions/techfacts-publish.yml`](github-actions/techfacts-publish.yml)
to `.github/workflows/techfacts-publish.yml` in your repository.

| Name | Kind | Required | Purpose |
|---|---|---|---|
| `PRODUCT` | workflow `env` | Yes | Edit directly in the file (your product's slug). |
| `VERSION` | workflow `env` | No | Defaults to the pushed tag (`github.ref_name`). |
| `VENDOR_TEMPLATE` | workflow `env` | Yes | Path to your filled-in TechFacts vendor template, committed to this repository. Defaults to `techfacts-template.md`. |
| `PUBLIC_KEY` | workflow `env` | Yes | Path to the public key you publish for buyers, committed to this repository. Defaults to `techfacts-public.pem`. |
| `TECHFACTS_VERSION` | workflow `env` | Yes | TechFacts release installed from PyPI. Defaults to `1.0.0rc1`. |
| `SYFT_VERSION` | workflow `env` | No | syft release tag; the installer script comes from the same tag. Defaults to `v1.52.0`. |
| `TRIVY_VERSION` | workflow `env` | No | trivy release tag; the installer script comes from the same tag. Defaults to `v0.74.0`. |
| `SIGNING_KEY_SECRET` | repo secret | Yes | Your TechFacts private key (PEM contents). |
| `COSIGN_KEY_SECRET` | repo secret | Only if using cosign | Your cosign private key (PEM contents). |
| `COSIGN_PASSWORD` | repo secret | Only if using cosign | Passphrase for the cosign private key (leave blank/omit if your key has no passphrase). |
| `OCI_REGISTRY` | repo variable | Only if publishing to a registry | e.g. `ghcr.io/your-org`. |

Triggers on any tag matching `v*`. Change the `on.push.tags` pattern if
your release tags look different.

## GitLab CI

Either copy the whole job into your existing `.gitlab-ci.yml`, or
`include:` it:

```yaml
include:
  - local: 'techfacts-publish.gitlab-ci.yml'
```

| Name | Kind | Required | Purpose |
|---|---|---|---|
| `PRODUCT` | pipeline `variables` | Yes | Edit directly in the file (your product's slug). |
| `VERSION` | pipeline `variables` | No | Defaults to `$CI_COMMIT_TAG`. |
| `VENDOR_TEMPLATE` | pipeline `variables` | Yes | Path to your filled-in TechFacts vendor template, committed to this repository. Defaults to `techfacts-template.md`. |
| `PUBLIC_KEY` | pipeline `variables` | Yes | Path to the public key you publish for buyers, committed to this repository. Defaults to `techfacts-public.pem`. |
| `TECHFACTS_VERSION` | pipeline `variables` | Yes | TechFacts release installed from PyPI. Defaults to `1.0.0rc1`. |
| `SYFT_VERSION` | pipeline `variables` | No | syft release tag; the installer script comes from the same tag. Defaults to `v1.52.0`. |
| `TRIVY_VERSION` | pipeline `variables` | No | trivy release tag; the installer script comes from the same tag. Defaults to `v0.74.0`. |
| `COSIGN_VERSION` | pipeline `variables` | Only if using cosign | Pins the cosign download to a specific tagged release instead of `releases/latest`. Defaults to `v3.1.3`. |
| `SIGNING_KEY_SECRET` | CI/CD variable (protected) | Yes | Your TechFacts private key (PEM contents). |
| `COSIGN_KEY_SECRET` | CI/CD variable (protected) | Only if using cosign | Your cosign private key (PEM contents). |
| `COSIGN_PASSWORD` | CI/CD variable (masked, protected) | Only if using cosign | Passphrase for the cosign private key (leave blank/omit if your key has no passphrase). |
| `OCI_REGISTRY` | CI/CD variable | Only if publishing to a registry | e.g. `registry.gitlab.com/your-group`. |

Runs the `techfacts-publish` job only when a tag is present
(`rules: - if: '$CI_COMMIT_TAG'`). The file declares its own `publish`
stage; standalone copy-paste use is unaffected, since there's only one
`stages:` list in that case. But GitLab's `include:` merge rules replace
array-valued top-level keys like `stages:` with the including file's
value rather than merging them, so if you `include:` this file into a
pipeline that already defines its own `stages:`, you must add `publish`
to that list yourself, or the job fails with "chosen stage does not
exist". `variables:` blocks work the other way: they deep-merge across
includes, with the including (main) file's value winning per key. So if
you `include:` this file into a pipeline that already defines a
top-level `VERSION` variable, your pipeline's value silently wins over
this template's `$CI_COMMIT_TAG` default (GitLab merges `variables:`
with the including file taking precedence). Rename one of them if
that's not what you want.

## Installing the TechFacts CLI

Both templates run `pip install "techfacts==${TECHFACTS_VERSION}"`, so a new
TechFacts release changes your artifacts only when you raise the pin.
TechFacts needs Python 3.11.4 or later; both templates use Python 3.13. The
GitHub Actions template pins every action to a commit SHA, with the release
tag in a comment.
