# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| 1.0.0 release candidates (newest only) | Yes |
| 0.1.0 (internal, never published) | No |

Fixes ship in the next release candidate. Upgrade to the newest release candidate before you report a problem.

## Reporting a Vulnerability

Do not open a public issue for a security vulnerability.

Report every security finding, including low-severity hardening suggestions, through GitHub private vulnerability reporting:
[github.com/walmartlabs/techfacts/security/advisories/new](https://github.com/walmartlabs/techfacts/security/advisories/new).
The report stays private between you and the maintainers until a fix is released.

Include:

- The TechFacts version (`pip show techfacts`) and Python version
- The affected component: CLI command, parser, signing, label or report generator, or tf-wizard
- Steps to reproduce, with a minimal template, BOM or artifact if one triggers the problem
- What an attacker gains

Maintainers reply in the advisory thread, agree a fix and a disclosure date with you, and publish the advisory when the fixed release is out. We credit reporters in the advisory and the CHANGELOG unless you ask us not to.

## Scope

In scope:

- Forging or altering a signed artifact so that `tf-verify` or `tf-validate --public-key` still accepts it
- A template, BOM or artifact that runs script in a generated HTML label, dashboard, summary card, diff report or SVG badge
- A `bom_references` path or an `--auto-discover` match that reads a file outside the working directory and the template's directory
- A web page, or a local process without the token in the address `tf-wizard` prints, that reads from or writes to a running `tf-wizard` server
- A template, BOM or artifact that makes TechFacts run code or write files outside the requested output paths
- A generated label or artifact that shows a local path from the machine that generated it
- A template, BOM, artifact or plugin file that sends control sequences to the terminal of someone running TechFacts
- Private keys written with permissions that let other users read them, and a key another user planted that TechFacts signs with
- Known vulnerabilities in TechFacts' direct dependencies

Out of scope:

- Vulnerabilities in BOM generators (syft, trivy, grype, cdxgen) and in the BOMs they produce
- Denial of service from very large input files
- False claims a vendor writes in a template. TechFacts checks claims against BOMs where it can; it cannot prove a vendor's statement.

## Security Design

TechFacts reads vendor templates, BOMs and artifacts and treats every one as untrusted input.

- Signing uses Ed25519 (default) or RSA-4096 with RSASSA-PSS. Each `meta.signatures` entry signs the RFC 8785 canonical JSON of the artifact without its signatures.
- `tf-generate` resolves `bom_references` paths, following every link, and rejects any path outside the working directory and the template's directory. `--auto-discover` skips a file that links outside the working directory or whose path it cannot resolve. `tf-generate` opens each BOM file once and refuses one that is not a regular file. For a `bom_references` path or an `--auto-discover` match it also checks that the open file is the file its resolved path names inside those directories. Every later step reads a private copy of the bytes it checked, so swapping the file for a link afterwards changes nothing. The label's BOM breakdown shows only the BOM files the run loaded. Check results and the label name a BOM by its file name, without the directory.
- `tf-generate --input` checks every member of a `.zip` or `.tar.gz` bundle before it extracts any. It refuses a bundle that holds a symbolic link, a hard link, a device or a FIFO, or a member whose name is absolute, holds a backslash or a drive letter, or has a `..` part.
- Validation makes no network calls and runs offline.
- `python -m techfacts.cli.diff artifacts` refuses a remote URL that is not HTTP or HTTPS, carries user info, a space or a control character, or has no host or an invalid port, before it sends a request. It follows redirects to HTTP and HTTPS URLs only and refuses any other target, such as `ftp://` or `file://`, before it opens it. Its messages and errors, including the `url` of an HTTP error after a redirect, show a URL without user info, query or fragment, and they chain no error that holds the full URL.
- Custom baselines and plugins are JSON. No input file is executed as code.
- HTML output escapes vendor and BOM values. The label and the executive dashboard carry a Content Security Policy that blocks script.
- `tf-wizard` listens on 127.0.0.1 only, rejects requests of any method whose Origin or Host header names another site, and serves only the wizard page that ships in the package. Its API also requires a token that each run creates and puts in the address it prints and opens. A request without that token, from any process or user on the machine, gets status 401 before the server reads its body, and the server closes the connection after every refusal. Error messages name the uploaded file, `template` or `<temp file>` in place of the server's temporary paths.
- The wizard page loads its scripts and the Pyodide runtime from its own origin only.
- `wizard/vendor_pyodide_runtime.py` checks the Pyodide npm tarball against the sha512 in `wizard/package-lock.json` and each wheel against the sha256 in Pyodide's `pyodide-lock.json`. It extracts only regular files and directories, and it replaces the vendored runtime only after every check passes. The Wizard runtime workflow (`.github/workflows/wizard-runtime.yml`) runs the script against the npm registry and the CDN every week and whenever its inputs change, and fails if the result differs from the committed `docs/wizard/pyodide/`.
- Commands that create private keys write them with mode 0600 and never overwrite an existing file. They set file modes through the open file, never by path. `tf-init`, and `tf-generate` with its default key, create `.techfacts` with mode 0755 and `.techfacts/keys` with mode 0700.
- `tf-init`, and `tf-generate` with its default key, refuse a `.techfacts` or `.techfacts/keys` directory that is a symbolic link or that another user owns, a `.techfacts` that other users can write to (they warn when the group can), a `.techfacts/keys` that group or other users can access, and a private key that is a symbolic link or that another user owns. `tf-generate` reads its default key once, through these checks, and signs with the bytes it checked.
- `tf-generate --key-file` and `tf-sign --key` read the key file once and sign with those bytes. They refuse a key that is not a regular file or that a user other than you or root owns, warn when group or other users can read it, and never change its mode.
- Terminal output, log records and warnings replace control and bidirectional characters in text from artifacts, templates, BOMs and plugin files, and Rich output escapes markup in that text. A log record or warning prints its message on one line. The plugin loader rejects a plugin or control ID with characters outside letters, digits and a few separators, and a name, description or control text with control characters. It skips a plugin whose `inherits_from` names no baseline or leads back to the plugin.
- The release workflow builds with hash-pinned tools and uploads the sdist and wheel before any other step runs. The job that writes the SBOM installs from wheels only, runs none of the code it installs, and records the SBOM's digest. The jobs that publish to PyPI and sign with Sigstore check each file against the digests the build job recorded. The job that signs takes only the SBOM file from the job that writes the SBOM and checks it against that job's digest first. Every pull request runs the same SBOM step, then appends a byte to a copy of the SBOM and fails unless the digest check refuses the copy.
