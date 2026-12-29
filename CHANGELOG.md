# Changelog

All notable changes to the TechFacts project are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). This project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

tf-generate refuses some inputs that 1.0.0rc2 accepted: two BOM files of one type in a run, and
a template that names two files of one type.

### Added

- Rules for an artifact with several components, in the schema descriptions of `components`,
  `iec62443_sl_capability` and `bom_references` and in a new section of the schema contributor
  guide: a consumer reads every component, each component's `bom_references` names that
  component's files only, and the SL capability gives the lowest level any component reaches.
  The rules describe format 1.0 and do not change it.
- `TechFactsArtifact.single_component()` returns an artifact's one component and raises
  `ComponentCountError` when the artifact has none or several.
- `examples/bom/minimal-cyclonedx-sbom.json` and `examples/bom/minimal-spdx-sbom.json`, the
  smallest CycloneDX 1.5 and SPDX 2.3 SBOMs that pass the SBOM presence check: one component
  with a name, a version, a Package URL and a license. They belong to none of the four example
  products.
- `docs/bom-intake.html`, the SBOM intake guide linked from the vendor guide. It covers the
  accepted files (CycloneDX JSON and SPDX 2.x JSON), generation with Syft, Trivy and cdxgen in
  both formats, the fields TechFacts reads from each format, the results of the SBOM presence
  check and how the component count is formed, and a troubleshooting table. The commands and
  results come from running those tools on a sample project. The site nav gains an "SBOM Guide"
  tab for it, and the Documentation button in the nav hides below 1240px, not 960px, to make
  room for the seventh tab.

### Changed

- tf-generate reads one BOM file of each type in a run and stops with one line that names the
  files when it gets two, from `--sbom`, `--vex` and `--bom-file` or from the template. It
  merged both files' packages, parts or vulnerabilities into the artifact, whose
  `bom_references` named only one of them. A template list that gives alternative paths for one
  type still works when one of the listed files exists; it fails when two exist.
- A Markdown template that names two files of one BOM type stops tf-generate with one line that
  names both. The Lifecycle and BOM References sections count together, and a line that repeats
  a path is no conflict. The parser kept the last line.
- `--auto-discover` loads the first CBOM, HBOM, MBOM, OBOM and SaaSBOM file by name and lists the
  others, as it already did for the SBOM and the VEX. It loaded every file it found.
- The HTML label, the executive dashboard, the CycloneDX attestation and tf-generate's network
  rules and decision gate exports raise `ComponentCountError` for an artifact with more than one
  component. They showed the first component as the whole product. tf-generate writes artifacts
  with one component, so its output does not change.
- The documentation site pages share one stylesheet, `docs/styles.css`, with one type family,
  ruled sections in place of cards and a pale blue wash behind the text. `docs/index.html` no
  longer carries its own copy of the rules. `documentation.html` and `schema.html` gain a sticky
  section index, and every page has a skip link and one `h1`. `documentation.html` and
  `schema.html` now load Libre Franklin and IBM Plex Mono from Google Fonts, as the other three
  pages already did.
- The wizard (`docs/wizard/index.html`, served by tf-wizard) follows the site design and keeps
  its dark mode. The first screen states the three steps and shows a sample label. Once you
  choose a product type, a progress rail beside the form lists every section with its status.
  Fields flow into as many columns as the window fits, and type, spacing and widths grow with
  the window from 1440px up. The product type cards take Tab, Enter and Space; they answered
  only a mouse click. Questions, fields and exports are unchanged.
- `docs/assets/social-preview.png`, the link preview image of every docs page, shows the top
  of the current home page: its headline, lead and example label. It showed the old design,
  with a serif headline and a label in a window with colored dots. `label-preview.png` drops
  the same window frame. `docs/assets/src/render.sh` takes image names, so
  `render.sh social-preview.png label-preview.png` draws only those two.

### Removed

- `scripts/regenerate_labels.py`. It stopped with an AttributeError on the current label
  generator, named two example artifacts that do not exist, and wrote labels under names the
  examples do not use. `examples/regenerate_templates.sh` rebuilds the example artifacts and
  labels.
- `tests/test_batch_validation.py`. It held no tests, read a fixtures folder that does not exist,
  and pointed to a script that does not exist. `tests/README.md` drops it and points its artifact
  generation and HTML label sections at test files that exist; they named two that do not.
- The script mode of `tests/test_multi_bom_integration.py`. Run with `python`, it stopped with a
  pytest error in any checkout without a local `training_data/` folder, which the repository does
  not ship. pytest runs its tests as before.

### Fixed

- The SBOM presence check (TF-CORE-013) counts the components and licenses of an SBOM
  that `load_sbom_from_file()` or `build_inventory_from_files()` loaded. It read
  `component_count` and `licenses`, which the vendor template and tf-generate's BOM loader
  set, and not the `total_components` and `license_summary` of a file summary, so a valid
  SBOM file failed with "contains 0 components". tf-generate was not affected.
- A Markdown template that names BOM files under both a Lifecycle and a BOM References heading
  keeps all of them. The section that came second replaced the first one's files.
- `examples/bom/README.md` covers the four example products, gives the format of each file, and
  shows the 1.0 `bom_references` layout and a `tf-generate` command that runs. It covered three
  products, used the pre-1.0 `*_ref` keys, and ran tf-generate with a `--template` option and a
  template that do not exist. It also listed CVE IDs and file sizes the files do not hold, and
  claimed a CycloneDX 1.6 schema check of every file; the files mix CycloneDX 1.5, CycloneDX 1.6
  and SPDX 2.3.
- A CycloneDX SBOM with components and an empty `vulnerabilities` list is an SBOM. tf-generate
  and the wizard typed it as a VEX, so an SBOM from `trivy image --format cyclonedx` failed the
  presence check (TF-CORE-013) with "No SBOM provided". A list with entries, or an empty list
  and no components, is still a VEX.
- tf-generate reads an SPDX package's purl and CPE by `referenceType` and skips `NOASSERTION`
  and `NONE` licenses. It took the first entry of `externalRefs` as the purl, so Syft's SPDX
  output, which lists CPEs first, gave every package a CPE as its purl, no CPE and no
  ecosystem. `NOASSERTION` counted as a license, so an SPDX SBOM that named none passed the
  license check.

## [1.0.0-rc2] - 2026-12-10

Second release candidate. Some controls fail templates that 1.0.0rc1 passed: TF-NET-002 and
TF-NET-003 fail network rules that they skipped or passed, and a TODO in a JSON template no
longer passes TF-NET-002 or TF-NET-004.

### Removed

- `SbomParserExtensions` in `techfacts.parsers.sbom_parser`. No code called its
  `find_insecure_libraries`, `validate_completeness` or `get_license_issues` methods.

### Fixed

- The tf-generate banner shows the package version; it showed `v2.0`.
- tf-init and tf-generate give the GitHub address of each document they mention: SKILL.md in
  `tf-init --help`, the BOM quickstart in the `bom/README.md` that tf-init writes, and the CLI
  guide when tf-generate finds no input. A PyPI install has no `docs/` folder or SKILL.md.
- `tf-init --minimal` sets up the workspace, as the README said: the signing keys, the `bom/`
  folder and the starter template, in place of the example artifacts. It wrote only the
  template. The README's first artifact now starts with this one command. `--minimal` and
  `--type` write the template in the `--path` folder; they wrote it in the current directory.
  The command summaries in the README, the CLI guide and the Documentation page no longer say
  plain `tf-init` writes a starter template, and the Documentation page's flag table says which
  options apply only with `--minimal` or `--type`. After `--minimal`, tf-init suggests
  `tf-init --type full` for a template with every section; it suggested plain `tf-init`.
- `tf-init --minimal` and `tf-init --type` keep a template already at the output path and say
  so. Run a second time, they wrote a blank template over the vendor's answers. To write a new
  template, name another file with `--output`. `--minimal` still creates the keys and the `bom/`
  folder when it keeps the template. A folder at the output path stops tf-init with one line.
- The summary of `tf-init --minimal` gives the number of fields the template asks for, with each
  table column counted once: 15 for the blank template in Markdown or JSON. It gave about 11 for
  Markdown and about 23 for JSON, against the 15 that the help and the docs state. The JSON
  template no longer holds `network_required`, a field the Markdown template does not ask for;
  tf-generate reads a template without it as a networked product. The Documentation page no
  longer says the PLC starter template has 15 fields. It has 21.
- Plain `tf-init` writes its example artifacts in the 1.0 artifact layout: network rules in
  `connectivity.network_requirements`, the security and lifecycle profiles, and a deviation that
  quotes its TF_CORE_V1 control. They used the pre-1.0 `network`, `iam` and `data` sections,
  which the artifact model does not have. The closing panel calls them example artifacts and
  suggests `tf-init --minimal` or `tf-wizard` for a vendor template; it said to customize the
  templates in `.techfacts/templates/`. tf-init makes that folder only to write the examples, so
  `--minimal` and `--no-create-template` leave it out. The example in the published artifact
  schema uses the 1.0 layout too.
- tf-init with standard input closed, as in a CI job, answers no to the RSA-4096 question and
  finishes. It stopped with exit status 1.
- The starter templates from `tf-init --minimal`, with or without `--archetype`, and
  `examples/templates/minimal-template.md` ask which addresses may reach each inbound port
  (`TODO: Source IP, CIDR or hostname`). They named `*`, any address, which fails TF-NET-002 on
  a management port such as 443. A rule left at TODO still fails TF-NET-002.
- The other templates and guides in the repository name the addresses that reach each inbound
  port: `techfacts-template.md`, `techfacts-template.json`, SKILL.md, `docs/WORKFLOW.md`, the
  Moxa, Rockwell and Siemens example templates, and the examples in the published schema. They
  used `*`, or offered it in a hint. `techfacts-template.md` and SKILL.md say what the endpoint
  holds for each direction and which values TF-NET-002 and TF-NET-003 fail. The schema's
  network fields name the TF_NETWORK_INTENT_V1 baseline; they named a baseline that does not
  exist.
- The wizard's starter rows for an IoT device, a SaaS product and an appliance ask which
  addresses may reach each inbound port (`TODO: Source IP, CIDR or hostname`), as the tf-init
  starter templates do. They named `*`, any address, for HTTPS, SSH and SNMP.
- The Moxa, Rockwell and Siemens example artifacts and labels follow their updated templates,
  with the same deviations as before. The Moxa artifact's `meta.source_image` lists its OBOM,
  where it said UNKNOWN. A new demo key signs all four example artifacts, so verify them with
  the new `examples/keys/demo-vendor-public.pem`: the old public key no longer verifies them.
  The content of the gold-standard artifact does not change.
- tf-generate reads a TODO or TBD anywhere in a JSON template as no answer, as it reads a
  Markdown template. A TODO certification reached the artifact as a certification, a TODO
  source passed TF-NET-002 as an address, a TODO purpose passed TF-NET-004, and a wireless or
  industrial protocol row kept its TODO text. In a comma-separated Markdown list, a TODO item
  ends the list: from `ISO 27001, TODO: e.g., SOC 2`, tf-generate reads ISO 27001 alone. It
  read `TODO: e.g.` and `SOC 2` as two more certifications.
- The wizard's JSON export reads a comma-separated answer as tf-generate reads the same answer
  in the Markdown export: a TODO item ends the list, a TBD item holds no answer, and a list
  without answers leaves its key out. From `TLSv1.3, TODO: e.g., TLSv1.2`, the JSON export
  listed `TODO: e.g.` and `TLSv1.2` as two more TLS versions.
- A network rule without a purpose, or an industrial protocol row without a role, stays in the
  artifact with the value blank, and TF-NET-004 reports the missing purpose. When a Markdown
  row left the purpose or the role blank or at TODO, tf-generate dropped the whole connectivity
  profile, every other rule with it.
- A wireless capability without a version keeps a blank version in the artifact, and the label
  leaves the version out. tf-generate wrote `N/A`, which reads as the vendor's answer that no
  version applies. The Moxa and Rockwell example artifacts and labels no longer show `N/A` for
  their radios.
- TF-NET-002 fails a management port open to any address however the template writes it:
  `Any` and `ANY` fail as `any` did, spaces around the value do not matter, and `internet`
  counts as any address, as it did for TF-NET-003. tf-generate reads a rule's direction in any
  letter case and counts a `both` rule as inbound and outbound, and the artifact records the
  direction in lower case. TF-NET-002 skipped an `Inbound` or `both` rule, TF-NET-003 skipped a
  `both` rule, and the label, the decision gate and the network export treated them as neither
  inbound nor outbound. TF-NET-003 fails an outbound rule without a destination, which the
  artifact records as `*`; it passed. The IEC 62443 CR 5.1 check reads the rules the same way.
  The outbound allowlists in the label and the network export leave out each destination open
  to any address: the label listed `0.0.0.0/0`, and both listed `Any` and `::/0`.
- Every file and folder path that a TechFacts command takes reads a leading `~` as the home
  folder when the shell leaves it in place, as in `"~/keys/vendor-public.pem"` or
  `--key-file=~/keys/vendor-private.pem`: the paths of tf-generate, tf-init, tf-sign, tf-verify,
  tf-validate, tf-validate-template, tf-convert, tf-export and tf-demo, and of
  `python -m techfacts.cli.diff` and `python -m techfacts.cli.plugin`. They read the `~` as a
  folder name: `tf-init --path "~/product"` made a folder named `~` in the current directory,
  and `tf-validate --public-key "~/keys/vendor-public.pem"` reported that the file did not
  exist. A `~name` path for a user the system does not have stays as typed, and the command
  reports the missing file; tf-verify printed a traceback for one.
- tf-generate with standard input closed stops at its first question with one line that names
  `--no-interactive` and `--input`. It printed a Python traceback.
- tf-generate reads the whole gzip stream of a `.tar.gz` bundle before it extracts it, so a
  bundle cut short in a download or damaged on disk stops it with one line, such as
  `Bundle error: Cannot extract product.tar.gz: CRC check failed`. A cut-short bundle printed a
  traceback, and a damaged one could extract: tf-generate then read the damaged template. A
  damaged bundle no longer gets the hint that a bundle needs `template.md`.
- tf-generate stops with one line that names a BOM file it cannot read as a JSON object: a file
  cut short, a file that is not text, or a JSON array. It printed a traceback.
- The tf-demo summary suggests commands that work after a PyPI install: `tf-baselines list` in
  place of `tf-validate --list-baselines`, an option tf-validate does not have, and the examples
  on GitHub in place of `ls examples/`. It no longer suggests `pip install cdxgen`: PyPI has no
  cdxgen package.
- The Pages site and the Markdown documents link each repository file they name, such as
  `docs/CONTROL_AUDIT.md` on the landing page. `techfacts-template.md` and
  `techfacts-template.json` give the GitHub address of SKILL.md, so a copied template still
  points to it.
- SKILL.md shows its example template as one code block. GitHub ended the block at the first
  nested JSON block and rendered the rest of the example as SKILL.md headings.
- A vendor disclosure marks a failed control as disclosed only when that control checks the
  disclosed field: Default Credentials (TF-IAM-001), Secure Boot (TF-IAM-006), unrestricted
  outbound access (TF-NET-003), TLS Enforced (TF-SL-FR3-CR3.1 and TF-SL-FR4-CR4.1) and
  Authentication Required (TF-SL-FR1-CR1.1 and TF-SL-FR2-CR2.1). tf-generate matched these
  fields to controls that do not exist, or to the wrong control: the wizard's Default
  Credentials and Secure Boot disclosures left TF-IAM-001 and TF-IAM-006 failed, TLS Enforced
  and Authentication Required disclosures left those IEC 62443 checks failed, an unrestricted
  outbound disclosure covered a rule without a purpose (TF-NET-004), and a TLS Enforced
  disclosure covered weak ciphers (TF-CRYPTO-001).
- The published artifact schema names, in `validation_baseline`, only controls that exist and
  check the field, such as TF-IAM-001 for `default_credentials_exist`. It named controls and
  baselines that do not exist. Fields no control checks no longer name one, and the AI
  transparency profile says no baseline checks it. Three network fields cite the control that
  checks them, TF-NET-008 or TF-NET-009. Two of them cited controls that do not exist, and the
  third cited TF-NET-009, which checks connection limits. The `Deviation.id` and
  `Mitigation.control` examples use TF-CORE-013, a TF_CORE_V1 control, in place of a control
  that does not exist.
- `python -m techfacts.cli.diff artifacts` gives churn as a share of the components in either
  artifact, so it stays at or below 100%. Two artifacts with one different component each
  reported 200%, and adding three components to ten reported 30%; they report 100% and 23%.
  The Total Components row shows a drop as `-1`; it showed `+-1`.
- The CLI guide calls `minimal-artifact.json`, which tf-init writes, an example artifact. It
  called the file a template.
- `examples/OT-SHOWCASE.md` runs tf-generate on the shipped OT templates with
  `--all-baselines`, and its commands give the same deviations as the shipped artifacts. It
  passed a `--baseline` that does not exist, read three templates that `examples/templates/`
  does not have, and named a `Makefile.examples` that does not exist.
- Docstrings in the baseline registry and the validation engine give TF-CORE-013 as an
  example control ID, in place of a control that does not exist. The feature request form no
  longer proposes a checker for a control that does not exist.
- `examples/OT-SHOWCASE.md` quotes the Siemens, Rockwell and Moxa example artifacts in artifact
  format 1.0, and a test checks each quoted JSON block against the artifact it names. It showed
  pre-1.0 field names and values that the artifacts do not hold, gave time savings with no
  source, and showed firewall, DHCP and QoS configurations that it said TechFacts generated.
  TechFacts writes none of them. Its license line said the examples were under CC-BY-4.0; it
  now gives the licenses as the README does: CC BY 4.0 for documentation, Apache 2.0 for code.
- Test fixtures name baselines and controls that ship, and a test fails on a baseline or
  control ID in the source or the tests that does not ship. Plugin IDs and the IDs that test
  how the code treats an unknown ID stay out of that check.

## [1.0.0-rc1] - 2026-12-08

First public release candidate. Artifact format 1.0 is frozen at the final 1.0.0 release; see
[docs/VERSIONING.md](docs/VERSIONING.md). Artifacts made with 0.1.0 do not validate against
format 1.0 and need regenerating.

### Breaking changes to the artifact format

- `meta.baseline_standard` (one string, IDs joined with `+`) is now `meta.baseline_standards`,
  a list. `components[].inheritance` is a list of baseline IDs in place of a `+`-joined string,
  and `components[].inheritance_baselines` is gone. tf-generate output with more than one
  baseline used to fail tf-validate.
- `meta.signature` is gone. `meta.signatures` is a list of independent entries. Each entry signs
  the RFC 8785 canonical JSON of the artifact without `meta.signatures`, a context string
  (`techfacts-artifact-signature-v1`) and the entry without its value.
- Signing algorithms are Ed25519 (default) and RSA-4096 with RSASSA-PSS. RSA-2048 and ECDSA are
  gone.
- The top-level `vulnerability_disclosure` object is gone. Its fields live in
  `security_profiles.compliance`. tf-generate, tf-convert and the wizard move old templates and
  say what they moved.
- LifecycleProfile `sbom_ref`, `cbom_ref`, `vex_ref` and the other `*_ref` / `*_format` fields
  are gone; use `lifecycle.bom_references`. `AuthenticationMethodEnum` is gone.
- Certificate `issuer`, `key_size`, `not_before`, `not_after` and `signature_algorithm` are
  optional. tf-generate records only what the CBOM states; it used to fill in defaults.
- `$schema` is `https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json`,
  one JSON Schema generated from the models (`docs/schemas/v1.0/artifact.json`). The v4.1 schema
  file is gone.
- Deviation `status` adds `UNVERIFIED`. A MANUAL control and a check that raised an error now
  give `UNVERIFIED`; they used to give `PARTIAL` or `NON_COMPLIANT`. `NON_COMPLIANT` means the
  check ran and failed. `PARTIAL` is for vendors who state partial compliance.
- Deviation `risk_level` adds `UNASSESSED`. tf-generate records it for every deviation nobody
  rated: `--no-interactive` runs, deviations you skip in interactive mode, auto-accepted MANUAL
  controls and vendor disclosures. These used to read as `INFO` or `ACCEPTED_MEDIUM`.

### Added

- `tf-sign` and `tf-verify`. Role-bound keys (`-k ROLE=PATH`). tf-validate verifies
  `meta.signatures` with `--public-key`.
- SecurityProfile `authentication_required`, `session_timeout_minutes`, `tls_enforced`,
  `tls_versions` and `firewall_enabled`; LifecycleProfile `rollback_supported`; connectivity
  `supports_802_1x`, `supports_macsec` and `supports_ipsec`; Certificate `curve`.
- Wizard Compliance fields: Incident Response Plan URL, Critical and High Patch SLA (hours),
  Third Party Attestations, CVE Publication Process, Coordinated Disclosure Window.
- `docs/VERSIONING.md`.
- `docs/CLI_GUIDE.md` covers all 11 commands.
- `docs/wizard/pyodide/THIRD_PARTY_NOTICES.md` with the Pyodide (MPL-2.0) and CPython license
  texts the vendored runtime lacked. `wizard/vendor_pyodide_runtime.py` writes them, and a test
  fails when they go stale.
- `docs/pypi-description.md`, the project description pypi.org shows: README.md with its
  relative links and images pointed at the repository on GitHub, where they resolve.
  `make pypi-description` writes it from README.md, and a test fails when the two differ.

### Changed

- Python 3.11.4 or later; 3.11.4 added the tarfile extraction filter tf-generate uses for
  bundles. ruff format replaces black. mypy reports no errors in `src/techfacts`.
- Deviations: a check that raised (ERROR) and a vendor-disclosed failure (DISCLOSED) each leave
  a deviation and count against compliance. Before, both read as passed controls.
- TODO, TBD, TBA, "to be determined" and "unknown" answers never become claims. A yes/no field
  reads only a clear yes or no ("Planned" used to claim the feature). Negated or deferred
  answers ("Not certified", "IEC 62443 (pending)") give no claim.
- Checkers read the profiles the artifact stores, so a value the schema drops earns no credit.
- `tf-validate-template` reads Markdown templates, checks what tf-generate builds, changes its
  `--json` output and drops `--explain`.
- tf-generate prints input errors (missing BOM file, missing required section) on one line and
  names the file.
- BOM timestamps compare in UTC. This exposed TF-VEX-004 and TF-CRYPTO-003 results that used to
  raise and pass silently.
- `tf-generate --auto-discover` loads the first matching file by name and names the files it
  left out.
- All project links point to `github.com/walmartlabs/techfacts`. Documentation links point into
  `docs/` in the repository; there is no separate documentation site.
- Examples, templates, help text and field examples use the reserved names `example.com` and
  `example.org` in place of placeholder domains such as `vendor.com` and `acme-industrial.com`.
- The bundled baseline files are plain JSON. The registry no longer strips `//` comments, so a
  custom baseline that contains them fails to load with "Invalid JSON".
- The interactive risk-level prompt has no default. Pressing Enter used to record
  `ACCEPTED_MEDIUM`.
- Package metadata gives the license as the SPDX expression `Apache-2.0` (PEP 639) and drops
  the `License ::` classifier. Building from source needs setuptools 77 or later.
- `tf-wizard` prints and opens `http://127.0.0.1:PORT/#token=...` in place of
  `http://localhost:PORT`. Browsers keep saved drafts per address, so drafts saved under the
  localhost address stay there: open `http://localhost:PORT` on the same port to copy them out,
  or enter them again.
- The plugin loader rejects a plugin ID outside `TF_CUSTOM_[A-Z0-9_]+`, a control ID with
  characters other than letters, digits, `.`, `_` and `-`, a version that is not
  `MAJOR.MINOR.PATCH`, and a name or control text with control characters. It skips a plugin
  whose `inherits_from` names no baseline or leads back to the plugin, and loads the others.
- `tf-generate --sbom`, `--vex` and `--bom-file` accept regular files only, so a FIFO or
  `/dev/stdin` fails. A `bom_references` path whose links cannot be resolved stops the run with
  "Cannot read BOM reference".
- The label heading reads "TechFacts" instead of "Tech Facts".
- The label's Secure SDLC row reads "✓ Attested" or "✗ Not attested". It read "✓ Verified",
  but the value is the vendor's own answer.

### Removed

- `tf-validate-input` and `cli/input_schema.py`.
- Stale documents: RFC drafts, vendor outreach material, design demos, `integrations/`, and
  pages that described an OpenAPI spec, Makefile.docs and container scanning that do not exist.
- `techfacts-course.html`, which named baselines that do not exist, and 6.5 MB of generated
  scan output under `tests/output/` that no test read.
- Internal CI configuration (`.looper.yml`, `sonar-project.properties`).
- Invented data: MBOM manufacturing steps, compliance framework mappings, certificate key sizes
  and dates the BOM does not state, supplier locations, package counts and protocol ports.
- `BOMLoader.classify_bom_type`. No code called it, and it typed BOMs by a different rule than
  tf-generate uses.

### Fixed

- SaaSBOM endpoints no longer count as listening ports (#10).
- `tf-generate --export-cyclonedx` crashed on every example; it now writes real baseline
  versions and counts.
- TF-CRYPTO-002 gave RSA keys the 128-bit symmetric minimum, so RSA-1024 passed.
- The vulnerability badge showed "None Critical" for artifacts with critical CVEs; the badge,
  summary card, decision gate and label now read the fields the artifact has.
- A filled Kernel Hardening table dropped the whole security profile.
- The executive dashboard crashed for a product with no VEX.
- `tf-wizard` after a PyPI install printed "Wizard HTML not found" and exited with status 0. The
  wizard page now ships in the package, so `tf-wizard` runs from any directory.
- `tf-wizard` waited on a reverse DNS lookup of 127.0.0.1 before it started listening. On macOS
  that lookup is a DNS query: seconds on a cold cache, longer with no network.
- The wizard showed a value of 0 or false as blank.
- `tf-init --help` named `--product-type`; the option is `--type`.
- The minimal template from `tf-init` no longer declares `"format": "cyclonedx"` for an SBOM it
  has not seen. tf-generate detects CycloneDX or SPDX from the file.
- The docs use `syft scan` in place of the deprecated `syft packages`.
- After a `tf-wizard` restart, a tab that still held the old token and uploaded a large BOM
  showed "Failed to fetch" in place of the token notice. The page now asks `GET /api/session`
  when a request fails with no answer. A refused token shows the notice, and a stopped
  `tf-wizard` gets a message to start it and open the address it prints.
- `tf-generate --help` and its no-input message recommend `--input template.md`, as the
  `--input` help does, and the help no longer calls the design "v2.0".
- The vendored Pyodide runtime's notices no longer say the wizard falls back to a CDN.
- `LICENSE.txt` held the short Apache notice, so the wheel and sdist shipped without the
  Apache-2.0 terms and GitHub could not detect the license. It now holds the full Apache-2.0
  text, `LICENSE-DOCS` the full CC BY 4.0 legal code, and a new `NOTICE` file the copyright
  line. The wheel and sdist include all three.
- The label printed "VERIFIED" beside the IEC 62443 SL-C score of a self-attested artifact.
  The SL-C confidence now reads "Checked against vendor data" when an automated check covered
  every requirement, "Needs manual review" or "Not assessed". The artifact keeps the enum
  values.
- The label said "1 critical unpatched CVEs".
- tf-generate and the wizard typed the Moxa example OBOM as UNKNOWN, so the label and the
  wizard left out its OBOM panel. A BOM that holds only data and file components, at least one
  of them data, now counts as an OBOM. The wizard also counts operational properties per
  component, as tf-generate does, so both name the same type for every example BOM.
- Without a VEX, the label showed "0 critical CVEs" in green, the decision gate wrote
  `critical_cve_count: 0`, and TF-CORE-014 passed. tf-generate counts CVEs from the VEX only,
  so none of the three knew the count. The label now reads "Not reported (no VEX supplied)",
  `critical_cve_count` is `null`, and TF-CORE-014 needs manual review.
- In strict mode, `tf-validate` failed an unsigned artifact with a panel that read
  "Validation Failed" over "Failed: 0" and gave no reason. The panel now lists the checks behind
  the exit code and, when only warnings block, names `--no-strict`. A `--no-strict` pass with
  warnings notes that strict mode would fail on them.
- The wizard bundle's `commands.txt` activated a `venv-techfacts` that the bundle does not
  hold, and its signing step ran `tf-validate` with a key the bundle does not hold. Step 2 now
  checks that TechFacts is installed, step 5 runs tf-generate again without `--no-sign`, and
  step 6 checks the signature with `tf-verify`. A test runs every command in an extracted
  bundle. The bundle's `template.md` listed each uploaded BOM twice and now lists it once,
  under its `boms/` path. After a page reload the wizard keeps BOM file names but not their
  content; `commands.txt` now names each BOM file the ZIP leaves out.
- tf-generate ignored every answer under a heading with a note, such as
  "## Cloud (if applicable)". `techfacts-template.md` marks 9 sections that way, among them
  Physical, Cloud, AI Transparency, Wireless Capabilities and Industrial Protocols.
  tf-validate-template already read those headings; tf-generate now reads them the same way.
- tf-generate read a list item whose value holds a "|", such as `- **Notes:** a | b`, as a
  table line. In a section with a table it also carried the section's other answers into the
  next section. A list item is now always an answer, and each section's answers stay in it.
- The wizard's Markdown import read only labels written as a step names them, and read each
  `###` subsection into the section above it. It skipped JSON blocks and the Disclosures
  section, moved a row's cells left past a blank cell, showed a template's "true" as No on a
  yes/no toggle, and filled questions the template left open with wizard defaults and starter
  rows. Exporting the import then changed or dropped claims. The import now reads a template
  with the rules tf-generate uses, and the Markdown export writes back what no step shows:
  other answers, table columns, JSON blocks, tables, sections and disclosures. A test imports
  and exports each example template and checks that tf-generate reads the same claims from
  both. A question the template leaves open stays blank, and its yes/no toggle shows "Not
  stated". The JSON export names the parts it leaves out.
- A wizard import kept the answers, BOM files and pre-fills of the session before it. It now
  starts a new session. The import message counted lines and table cells as "fields loaded";
  it now counts answers and names what the Markdown export keeps that no step shows.
- After "Start over", picking a product type stopped the wizard with a TypeError.
- The wizard's Markdown export wrote an empty "## Review" section and turned a "|" in a
  disclosure's mitigation into "/". tf-generate splits a disclosure at its first "|", so the
  mitigation now keeps its own.
- In a new wizard session, picking SOC 2 Type II showed its badge beside SDLC Attestation and
  Background Checks but left both at the default "No". A certification now answers each yes/no
  toggle the vendor has not set, in a new, imported or saved session. The badge appears only
  beside an answer the certification gave or agrees with, and an answer the vendor set or
  imported stays.
- The wizard's IoT starter rows for Authentication Methods, Log Destinations and Management
  Interfaces, and the preset rows for Industrial Protocols, Certificate Policies and Encryption
  Capabilities, held values such as `local_password` that their select cells do not offer. The
  step showed "-" while the export wrote the value. The rows also filled columns the tables no
  longer have. They now use each table's columns and options, and the PROFINET preset's role
  "device" reads "Server". The presets for a device identity certificate and for firmware
  signing are gone, since neither table offers that use.
- The site's Wizard links pointed at the `wizard/` folder, so a page opened from a file showed
  the folder listing in place of the wizard. The links now open `wizard/index.html`, and the
  wizard's TechFacts link opens `../index.html`. Opened from a file, the wizard says that
  Chrome and other browsers block the files Generate Label loads, and names `tf-wizard` and a
  local web server. A test checks that each relative link on the site opens a file.
- The wizard's pre-fill override button escaped only single quotes in a field label, so a
  label with a backslash or a double quote broke the button. The JSON export's path writer
  followed a `__proto__` key into `Object.prototype`; it now skips `__proto__`, `constructor`
  and `prototype`. CodeQL reported both.
- A link to the docs site showed no image or icon in Slack, Teams, LinkedIn or iMessage. The
  pages had no Open Graph tags, and those apps skip an SVG favicon. Each page now names
  `assets/social-preview.png` by its address on walmartlabs.github.io, gives a title and a
  description, and links 32-pixel and 180-pixel PNG icons. `docs/assets/src/render.sh` draws
  the icons.
- The BOM aggregator and the VEX parser typed a reference by finding `nvd.nist.gov`, `cisa.gov`
  or `github.com/advisories` anywhere in its URL. `https://cisa.gov.example.net/` got the
  `ics_cert` type, and a look-alike NVD address kept the VEX parser from adding the real NVD
  link. Both now read the host from the URL, and a GitHub advisory also needs an `/advisories`
  path. CodeQL reported the text searches.

### Security

- The HTML label, executive dashboard, summary card, tf-diff HTML report, SVG badge and wizard
  BOM cards escape vendor values. Before, a template or BOM could put script into a label that
  a buyer opened. The label and dashboard carry a Content Security Policy that blocks script.
- The wizard page carries a Content Security Policy: scripts and fetches come from the page's
  own origin only, with no `eval` beyond WebAssembly compilation. The page loads Pyodide from
  its `./pyodide/` copy and no longer falls back to a CDN, which served code the page held no
  digest for. Opened from a `file://` URL, Generate Label fails in browsers that block local
  fetches; serve `docs/wizard` over HTTP or use `tf-wizard`.
- The tf-wizard local server rejects requests of any method from other sites (Origin and Host
  checks), sends no `Access-Control-Allow-Origin: *`, and requires `application/json` on its
  JSON endpoints. Before, its handler answered HEAD for any file under the directory it started
  in, with the file's size and modification time.
- `tf-wizard` serves only the page that ships in the package. Before, a PyPI install served
  `docs/wizard/index.html` from the current directory, so a directory someone else wrote could
  run its own page on the wizard's origin and read the drafts saved there.
- The tf-wizard server stores each uploaded BOM under a temp name ending in `.json`. Before, the
  temp name took its extension from the upload's file name, so a NUL byte or a 300-character
  extension in that name failed the request. CodeQL reported the file name reaching a server
  path.
- The wizard's Markdown export writes each value on one line and writes `|` as `/`. Before, a
  line break in an imported JSON template, MUD file or BOM file name could add sections to the
  template and replace the vendor's answers. `/api/ingest-mud` skips MUD entries whose name,
  endpoint, port or protocol holds a line break or `|`.
- New private keys are written with mode 0600.
- Key files and artifact files get their mode through the open file. Before, a chmod by path
  could change another file if someone who can write to the directory swapped in a link.
  `tf-init` creates `.techfacts/keys` with mode 0700.
- `tf-init`, and `tf-generate` with its default key, refuse a `.techfacts` or `.techfacts/keys`
  directory that is a symbolic link or belongs to another user, a `.techfacts` that other users
  can write to, and a `.techfacts/keys` that group or other users can access. They warn when
  the group can write to `.techfacts`. `tf-generate` reads its default key once, through these
  checks, and signs with the bytes it checked. Before, it checked the key and then read it again
  by name, so a link swapped in between could choose the signing key.
- `tf-generate --key-file` and `tf-sign --key` read the key file once and refuse a FIFO, a
  device or a key that a user other than you or root owns. They warn about a readable key and
  no longer change its mode.
- `tf-init`, and `tf-generate` with its default key, refuse a private key that is a symbolic
  link, is not a regular file or belongs to another user: whoever planted it holds the key and
  could sign as you. `tf-init` names a reused key by its fingerprint and warns when other users
  could read it.
- `tf-generate --auto-discover` skips a file that links outside the working directory and names
  it. The label's BOM breakdown shows only the BOM files tf-generate loaded. Before, it read
  every `<prefix>-<type>.json` next to the first BOM and followed links, so a planted link could
  put another file's content into a published label.
- tf-generate resolves `bom_references` paths and `--auto-discover` matches strictly. Before, a
  chain of links longer than the system path limit passed the directory check while the open
  followed it outside. tf-generate opens each BOM once, checks that the open file is the one
  its resolved path names, and hands every later step a private copy, so swapping the file for
  a link after the check changes nothing.
- `tf-generate --input` checks every member of a `.zip` or `.tar.gz` bundle before it extracts
  any and refuses links, hard links, devices, FIFOs, and absolute, backslash, drive-letter or
  `..` names. A corrupt archive gives "Bundle error" in place of a traceback. A zip member
  with `..` inside a file name, such as `my..sbom.json`, no longer fails.
- The tf-wizard API requires a token that each run creates and puts in the URL fragment of the
  address it prints and opens. The page keeps the token for the tab and sends it in the
  `X-TechFacts-Token` header. A request without it gets status 401, so another local process or
  user can no longer read or drive the wizard. The server closes the connection after every
  refusal. Error messages and MUD import warnings name the uploaded file, `template` or
  `<temp file>` in place of the server's temporary paths; the terminal log keeps the full error.
- The wizard opens new tabs with `noopener`, and links in the label that open a new tab carry
  `rel="noopener noreferrer"`, so the opened page cannot navigate the wizard or the label.
- Check results and the HTML label name a BOM file without its directory. Before, a finding
  that named a BOM, such as TF-NET-001 for an SBOM without port data, showed the absolute path
  tf-generate resolved, with the vendor's user name and directory layout or a bundle's
  temporary directory.
- Terminal output replaces control and bidirectional characters, and escapes Rich markup, in
  text from artifacts, templates, bundles, BOMs and plugin files: tf-generate file names, BOM
  paths and errors, the deviation prompts, `python -m techfacts.cli.plugin` output, the diff
  console report, `python -m techfacts.sbom_summary`, and the log records and Python warnings
  each command prints. Before, an escape sequence in a template heading, profile key, file name
  or CVE id could clear the screen or rewrite lines the operator had read. tf-generate prints an
  unexpected error and its traceback the same way and exits 1 instead of re-raising the error.
- The remote artifact client refuses to send a token or API key over plain HTTP. Its redirect
  handler stops at a redirect from HTTPS to HTTP and drops `Authorization`, `X-API-Key`,
  `Cookie` and `Proxy-Authorization` on a redirect to another origin. Before, `urllib` copied
  them to whatever host a redirect named.
- `python -m techfacts.cli.diff artifacts` reads `TECHFACTS_REGISTRY_TOKEN` and
  `TECHFACTS_REGISTRY_API_KEY`, and warns when `--auth-token` or `--api-key` puts a credential
  in the process list. With a credential, it refuses two URLs on different origins.
- The download cache directory is created with mode 0700 and its files with mode 0600. Plain-HTTP
  downloads are no longer cached.
- The release workflow builds with the hash-pinned tools in `.github/release-requirements.txt`
  and uploads the sdist and wheel before any other step runs. The SBOM job installs the wheel
  and its dependencies from wheels only and runs none of their code; the smoke test runs in a
  job of its own. The jobs that publish to PyPI and sign with Sigstore check each file against
  the digests the build job recorded, and the GitHub release job takes only the SBOM file from
  the SBOM job's artifact. Before, the build job installed the wheel's dependencies unpinned
  beside `dist/` and uploaded the files afterwards, so a compromised dependency could change
  what the workflow published and signed. The SBOM job records the SBOM's sha256, and the jobs
  that attach the SBOM check it against that digest first. The release dry run then appends a
  byte to a copy of the SBOM and fails unless the same check refuses it.
- `wizard/vendor_pyodide_runtime.py` checks the Pyodide npm tarball against the sha512 in
  `wizard/package-lock.json` and each wheel against the sha256 in `pyodide-lock.json`, extracts
  only regular files and directories, and replaces the vendored runtime only after every check
  passes. A new Wizard runtime workflow runs the script against the npm registry and the CDN
  every week and when its inputs change, and fails if the result differs from
  `docs/wizard/pyodide/`.
- The diff report names a remote artifact by its URL path. Terminal lines and errors replace
  the URL query with `?<redacted>` and drop user info, so a pre-signed URL's secret stays out.
- The remote artifact client refuses a URL with user info, whitespace, a control character, no
  host or an invalid port before it sends a request. Errors from `urllib` and `http.client`
  that quote the URL come out with the redacted URL and without the original error attached.
  An HTTP 4xx error shows the final URL, after redirects, the same way in its `url` and
  `filename`, and chains no other error. The client follows redirects to HTTP and HTTPS URLs
  only: a redirect to `ftp://`, `file://` or another scheme stops with an
  `InsecureTransportError` that shows the redacted target, before anything connects to it.

### Fixed before 1.0.0-rc1 (on main after 0.1.0)

- **Wizard label expands every uploaded BOM.** Both wizard paths (`tf-wizard` and the offline
  Pyodide page) called `generate_html_label` without the uploaded BOMs, so the label had no BOM
  breakdown and showed only the SBOM details that reach the artifact. `generate_html_label` now
  accepts `bom_documents`, and the wizard passes every upload classified by content
  (`techfacts.reporting.bom_breakdown.load_bom_documents`). The label shows a panel for each of
  SBOM, VEX, CBOM, HBOM, MBOM, OBOM and SaaSBOM, as the CLI label does.
- **BOM references follow file content.** `build_inventory_from_multiple_boms` chose `sbom_ref`,
  `vex_ref` and `cbom_ref` by searching the file path for "sbom", "vex" or "cbom". The connected
  wizard (`tf-wizard`) stores uploads under temp names, so the SBOM, VEX and crypto checks lost
  their data and returned different results than the CLI for the same BOMs (for example MANUAL
  or FAIL in place of PASS). The inventory now selects each reference by the type detected in the
  file content.
- **BOM breakdown escapes BOM values.** Component names, versions and other values from uploaded
  BOMs went into the label HTML unescaped. The breakdown now escapes them with `html.escape`.

## [0.1.0] - 2026-04-02

Internal release. Not published to PyPI or a public repository.

### Added

- **Schema (v1.0)**: Consolidated Pydantic model with 8 security profiles
  - ConnectivityProfile: network requirements, wireless, industrial protocols, infrastructure
  - SecurityProfile: authentication, encryption, certificates, system hardening
  - PhysicalProfile: hardware components, tamper detection, environmental specs
  - ObservabilityProfile: logging, management interfaces, monitoring, vulnerability summary
  - LifecycleProfile: EOL, update mechanism, BOM references, supply chain
  - CloudProfile: cloud services, data residency, backup and disaster recovery
  - AITransparencyProfile: model purpose, training data, bias testing (EU AI Act)
  - ComplianceProfile: standards, certifications, vulnerability disclosure, incident response

- **Validation engine** with 5 active baselines (26 total controls):
  - TF_CORE_V1: 5 universal safety controls
  - TF_CRYPTO_ASSURANCE_V1: 5 cryptographic posture controls
  - TF_VEX_VALIDATION_V1: 4 vulnerability management controls
  - TF_NETWORK_INTENT_V1: 7 network transparency controls
  - TF_NETWORK_INFRASTRUCTURE_V1: 5 Layer 3/4 infrastructure controls

- **BOM support** for 7 types: SBOM, CBOM, VEX, HBOM, MBOM, SaaSBOM, OBOM
  - CycloneDX and SPDX format parsing
  - Auto-scan from vendor template `bom_references`

- **CLI** (`tf-generate`): template-driven artifact generation
  - `--input template.json` as primary workflow
  - `--all-baselines` for full validation
  - `--export-label` for HTML nutrition label
  - `--sign` / `--key-file` for Ed25519/RSA-2048 signing
  - Interactive deviation collection

- **HTML nutrition label**: all 8 security profiles rendered
  - Progressive disclosure tiers (Core, Extended, Advanced)
  - Color-coded risk indicators
  - Compliance badges and patch SLA visualization

- **Cryptographic signing**: Ed25519 (default), RSA-2048
  - Sign over canonical JSON

- **Vendor template**: structured JSON covering all schema profiles
  - `bom_references` for automated BOM file discovery
  - SKILL.md for AI-assisted template generation

- **Examples**: 3 complete OT vendor templates with 27 BOM files
  - Moxa IoT Gateway
  - Rockwell FactoryTalk HMI
  - Siemens S7-1500 PLC

- **GitHub Actions CI**: lint, test (Python 3.11-3.13), type check
- **Contributor governance**: CONTRIBUTING.md, issue templates, PR template, CODEOWNERS, SECURITY.md
