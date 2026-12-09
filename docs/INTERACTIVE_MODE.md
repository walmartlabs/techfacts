# TechFacts Interactive Mode Guide

`tf-generate` runs in interactive mode by default (`--interactive`). In this mode it prompts for the values it cannot read from your template or BOM files. Pass `--no-interactive` to skip every prompt, for example in CI.

`tf-generate` does not walk you through baseline selection, BOM paths or output options. You give it those on the command line:

```bash
tf-generate --input vendor-template.md --all-baselines
```

Running `tf-generate` with no input prints `Error: No input provided` and exits 1. Pass `--input`, `--sbom` or `--bom-file`.

## What Interactive Mode Prompts For

| Step | Prompts | Skipped when |
|------|---------|--------------|
| 1. Product information | Vendor name, product name, version, CPE identifier (optional) | You pass `--input` |
| 2. Vendor governance | Security certifications, privacy policy URL, secure development lifecycle (SAST/DAST), background checks | You pass `--input` |
| 3. Validation | None. `tf-generate` loads the BOM files once and checks each baseline | |
| 4. Deviations | One group of prompts for each control that has status FAIL, MANUAL or ERROR | A baseline has no such controls |
| 5. Vendor context | Component description, primary use case, deployment context. Each prompt shows a default. Press Enter to accept it. | |

With `--input`, `tf-generate` takes product identity, governance and security profiles from the template, so the only prompts left are steps 4 and 5. Without `--baseline` or `--all-baselines`, `tf-generate` validates against every active baseline (8 baselines, 50 controls).

Controls the vendor listed as disclosures in the template get a deviation from the disclosure text, with no prompt.

## Deviation Prompts

For each FAIL, MANUAL or ERROR control, `tf-generate` shows a table of the controls and then a panel for the control:

```text
Deviation 1 of 1
╭─────────────────────────────────────── Deviation Required ───────────────────────────────────────╮
│ Control: TF-CRYPTO-003                                                                           │
│ Status: MANUAL                                                                                   │
│ Issue: Found 1 certificate(s) expiring within 90 days                                            │
│ Details: guidance: Renew certificates before expiration to avoid service disruption              │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯

Document this deviation? [y/n] (y):
```

Answer `n` and `tf-generate` records a default deviation: risk level UNASSESSED, a justification built from the check message, and a note that says to review it. Answer `y` and it asks for:

1. **Risk level**: `1` INFO, `2` ACCEPTED_LOW, `3` ACCEPTED_MEDIUM, `4` CRITICAL. There is no default: you type a number.
2. **Justification**: at least 10 characters. The prompt repeats until it gets that many.
3. **Mitigation**: asked for ACCEPTED_MEDIUM and CRITICAL only. You can leave it empty.
4. **Additional notes**: optional

After each baseline, `tf-generate` prints the number of deviations collected and a count by risk level.

Status mapping in interactive mode: a FAIL control becomes a deviation with status NON_COMPLIANT. A MANUAL or ERROR control becomes UNVERIFIED, because nobody confirmed the control. See [DECISION_GATE.md](DECISION_GATE.md) for how deviations feed the decision gate.

## Example Session

This run uses [`examples/templates/gold-standard-full-coverage.md`](../examples/templates/gold-standard-full-coverage.md) with all baselines. The values after each prompt are the answers typed. Output varies with your data and the date, because checks such as certificate expiry and VEX age depend on it.

```bash
cd examples
tf-generate --input templates/gold-standard-full-coverage.md --all-baselines --no-sign
```

```text
Step 4: Multi-Baseline Deviation Analysis

  Analyzing deviations for TF_CORE_V1...
✓ All controls passed! No deviations to document.

  Analyzing deviations for TF_CRYPTO_ASSURANCE_V1...

⚠ Deviations Found
Found 1 control(s) requiring deviation documentation.
  (table and panel as shown above)

Document this deviation? [y/n] (y): y

Risk Level Assessment
  1 - INFO: Informational - No security impact
  2 - ACCEPTED_LOW: Low risk - Minimal security impact with compensating controls
  3 - ACCEPTED_MEDIUM: Medium risk - Moderate impact with documented mitigation
  4 - CRITICAL: Critical - Significant security risk requiring immediate attention

Select risk level [1/2/3/4]: 2
Justification (minimum 10 characters)
Explain why this control requires manual verification or cannot be automated.
Enter justification: Vendor accepts this risk until the 5.5 release ships.
Additional notes (optional) ():
✓ Collected 1 deviation(s)

  ...

Step 5: Vendor Context

Component description (EdgeGuard X9 Industrial Edge Controller - 5.4.2 (Ubuntu 22.04 LTS)):
Primary use case (Operating System):
Deployment context (Container Platform, Edge Device, or Cloud Service):

Step 6: Building Component Profile

Step 7: Creating Artifact
  Aggregate Compliance: 98.0% of the controls checked across 8 baselines
```

The run reads the BOM files named in the template's `bom_references`. `tf-generate` accepts BOM paths only under the template's directory or the current directory, so run it from a directory that contains both, as `examples/` does for this template.

## Output Options

You set these on the command line, not in a prompt:

| Option | Meaning |
|--------|---------|
| `-o, --output PATH` | Artifact path. Default: `techfacts-artifact.json` |
| `--export-label PATH` | Write the HTML label. Add `--executive-view` for the one-page dashboard instead |
| `--sign / --no-sign` | Sign with a vendor key. Default: sign. `--key-file` selects the PEM key (Ed25519 or RSA-4096). |
| `--assurance-level` | `SELF_ATTESTED` (default), `LAB_VERIFIED` or `THIRD_PARTY_AUDITED` |

See [CLI_GUIDE.md](CLI_GUIDE.md) for the full option list.

## Tips for Vendors

### Recommended

1. **Use a template**: A template with `bom_references` removes the product and governance prompts and makes runs repeatable.
2. **Review deviations**: A deviation you skip keeps the generated justification. Edit it before you publish.
3. **Generate HTML labels**: `--export-label label.html` gives buyers a readable summary.
4. **Test before signing**: Run with `--no-sign` while you iterate, then sign the final artifact.

### Avoid

1. **Do not share private keys**: Store signing keys in CI secrets or a vault.
2. **Do not claim a higher assurance level than you have**: Use `LAB_VERIFIED` or `THIRD_PARTY_AUDITED` only when someone other than you did the verification.

## Troubleshooting

### "No input provided"

**Cause**: You ran `tf-generate` without `--input`, `--sbom` or `--bom-file`.

**Solution**: Pass a vendor template (`--input template.md`) or a BOM file (`--sbom sbom.json`).

### "BOM file not found"

**Cause**: A path in `bom_references`, `--sbom` or `--bom-file` does not exist.

**Solution**:
- Check that the file exists and its path is right. Paths in a template resolve relative to the template file.
- Check the file parses as JSON: `python3 -m json.tool sbom.json`

### "BOM reference path escapes allowed directories"

**Cause**: A `bom_references` path points outside the template's directory and the current directory.

**Solution**: Move the BOM files under one of those directories, or run `tf-generate` from a parent directory of both.

### Template problems

Run `tf-validate-template template.md` before `tf-generate`. It reports errors that stop `tf-generate` and warnings for values `tf-generate` drops. Required fields: `product_identity.vendor`, `product_identity.product_name`. See `examples/templates/` for working templates.

## Automation

To run without prompts, add `--no-interactive`:

```bash
# One baseline, one SBOM, unsigned
tf-generate --baseline TF_CORE_V1 --sbom sbom.json --no-interactive --no-sign \
  --output artifact.json

# All baselines, template, signing, HTML label
tf-generate --all-baselines --input vendor-template.md --no-interactive \
  --key-file keys/signing.pem --assurance-level THIRD_PARTY_AUDITED \
  --export-label label.html --output signed-artifact.json
```

Non-interactive mode records every FAIL, MANUAL and ERROR control as a deviation with risk level UNASSESSED and the justification `Auto-generated: Review required`. Review those before you publish.

## Next Steps

After you generate an artifact:

1. **Validate**: `tf-validate artifact.json --public-key PUBLIC_KEY`. Without a key, `tf-validate` warns that it did not verify the signature.
2. **Review deviations**: Update justifications that say `Auto-generated`.
3. **Sign**: Add auditor or buyer signatures with `tf-sign`.
4. **Integrate CI/CD**: Automate generation in your build pipeline.

## Support

- **Documentation**: [README.md](../README.md), [WORKFLOW.md](WORKFLOW.md)
- **Examples**: `examples/` has sample templates, BOM files and artifacts
- **CLI Reference**: [CLI_GUIDE.md](CLI_GUIDE.md)
- **Development**: [DEVELOPMENT.md](DEVELOPMENT.md)

---

Apache 2.0 | [CLI_GUIDE.md](./CLI_GUIDE.md) | [QUICKSTART.md](./QUICKSTART.md)
