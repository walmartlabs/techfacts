# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for wizard HTML structure and section data sync."""

import json
import re
from pathlib import Path

import pytest

_WIZARD_HTML = Path(__file__).resolve().parents[3] / "docs" / "wizard" / "index.html"

_JSON_START = "// === SECTION_DATA_START ==="
_JSON_END = "// === SECTION_DATA_END ==="


@pytest.fixture()
def wizard_html() -> str:
    """Read the wizard HTML file."""
    assert _WIZARD_HTML.exists(), f"Wizard HTML not found at {_WIZARD_HTML}"
    return _WIZARD_HTML.read_text(encoding="utf-8")


def test_content_security_policy(wizard_html: str):
    """The page loads script and data from its own origin only."""
    match = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', wizard_html)
    assert match, "docs/wizard/index.html has no Content-Security-Policy meta tag"
    directives = {
        name: values
        for name, *values in (part.split() for part in match.group(1).split(";") if part.strip())
    }

    assert directives["default-src"] == ["'self'"]
    assert directives["object-src"] == ["'none'"]
    assert directives["base-uri"] == ["'none'"]
    # Pyodide compiles WebAssembly
    assert "'wasm-unsafe-eval'" in directives["script-src"]
    assert "'unsafe-eval'" not in directives["script-src"]
    for name in ("script-src", "connect-src"):
        hosts = [v for v in directives[name] if not v.startswith("'")]
        assert hosts == [], name


@pytest.fixture()
def embedded_sections(wizard_html: str) -> list[dict]:
    """Extract the embedded section data JSON from the wizard HTML."""
    pattern = re.compile(
        rf"{re.escape(_JSON_START)}\n\s*const SECTION_DATA = (.+?);?\s*\n\s*{re.escape(_JSON_END)}",
        re.DOTALL,
    )
    match = pattern.search(wizard_html)
    assert match, f"Could not find section data between {_JSON_START} and {_JSON_END} markers"
    return json.loads(match.group(1))


def test_wizard_html_exists():
    """The wizard HTML file exists at the expected path."""
    assert _WIZARD_HTML.exists()


def test_wizard_html_is_valid_html(wizard_html: str):
    """The wizard HTML has basic structural elements."""
    assert "<!DOCTYPE html>" in wizard_html
    assert "<html" in wizard_html
    assert "</html>" in wizard_html
    assert "<head>" in wizard_html
    assert "</head>" in wizard_html
    assert "<body>" in wizard_html
    assert "</body>" in wizard_html


def test_wizard_has_embedded_css(wizard_html: str):
    """The wizard has embedded CSS (no external stylesheets)."""
    assert "<style>" in wizard_html
    assert "</style>" in wizard_html
    assert 'rel="stylesheet"' not in wizard_html


def test_wizard_has_no_external_scripts(wizard_html: str):
    """No static `<script src="...">` markup.

    Scope: this is a regex check over the file's literal markup only. At run
    time ensurePyodideLoaded() adds a <script> element for the same-origin
    ./pyodide/pyodide.js; test_content_security_policy and
    test_pyodide_loads_only_from_the_page_origin cover that load.
    """
    script_src_pattern = re.compile(r"<script[^>]+src=")
    assert not script_src_pattern.search(wizard_html), (
        'Wizard\'s static markup must not contain inline <script src="...">; '
        "the runtime-inserted Pyodide loader is the one exception"
    )


def test_embedded_section_count_matches(embedded_sections: list[dict]):
    """Embedded section count matches template_sections.ALL_SECTIONS."""
    from techfacts.cli.template_sections import ALL_SECTIONS

    assert len(embedded_sections) == len(ALL_SECTIONS), (
        f"Embedded: {len(embedded_sections)}, Source: {len(ALL_SECTIONS)}. "
        "Run: PYTHONPATH=src python wizard/update_section_data.py --update"
    )


def test_embedded_headings_match(embedded_sections: list[dict]):
    """Embedded section headings match template_sections in order."""
    from techfacts.cli.template_sections import ALL_SECTIONS

    embedded_headings = [s["heading"] for s in embedded_sections]
    source_headings = [s.heading for s in ALL_SECTIONS]
    assert embedded_headings == source_headings, (
        "Section headings are out of sync. "
        "Run: PYTHONPATH=src python wizard/update_section_data.py --update"
    )


def test_embedded_fields_match(embedded_sections: list[dict]):
    """Embedded field definitions match template_sections."""
    from techfacts.cli.template_sections import ALL_SECTIONS

    for embedded, source in zip(embedded_sections, ALL_SECTIONS, strict=True):
        if source.fields is None:
            assert embedded["fields"] is None, f"Section {source.heading}: expected null fields"
        else:
            assert embedded["fields"] is not None, (
                f"Section {source.heading}: expected fields, got null"
            )
            embedded_labels = [f["label"] for f in embedded["fields"]]
            source_labels = [f.label for f in source.fields]
            assert embedded_labels == source_labels, (
                f"Section {source.heading}: field labels mismatch. "
                "Run: PYTHONPATH=src python wizard/update_section_data.py --update"
            )


def test_embedded_section_data_is_current(embedded_sections: list[dict]):
    """SECTION_DATA is what update_section_data.py writes today.

    Each field's key and json_type come from md_parser, so a parser change
    that renames a key must reach the wizard's JSON import and export.
    """
    from wizard.update_section_data import (
        _load_extensions,
        merge_extensions,
        serialize_all_sections,
    )

    assert embedded_sections == merge_extensions(serialize_all_sections(), _load_extensions()), (
        "Run: PYTHONPATH=src python wizard/update_section_data.py --update"
    )


def test_embedded_parser_names_are_current(wizard_html: str):
    """The Markdown import names each label and header with md_parser's own maps."""
    from wizard.update_section_data import serialize_parser_names

    start, end = "// === MD_PARSER_NAMES_START ===", "// === MD_PARSER_NAMES_END ==="
    match = re.search(
        rf"{re.escape(start)}\n\s*const MD_PARSER_NAMES = (.+?);\s*\n\s*{re.escape(end)}",
        wizard_html,
        re.DOTALL,
    )
    assert match, f"Could not find MD_PARSER_NAMES between {start} and {end} markers"
    assert json.loads(match.group(1)) == serialize_parser_names(), (
        "Run: PYTHONPATH=src python wizard/update_section_data.py --update"
    )


def test_embedded_applies_to_match(embedded_sections: list[dict]):
    """Embedded applies_to sets match template_sections."""
    from techfacts.cli.template_sections import ALL_SECTIONS

    for embedded, source in zip(embedded_sections, ALL_SECTIONS, strict=True):
        embedded_set = set(embedded["applies_to"])
        source_set = {pt.value for pt in source.applies_to}
        assert embedded_set == source_set, (
            f"Section {source.heading}: applies_to mismatch. "
            f"Embedded: {embedded_set}, Source: {source_set}"
        )


def test_embedded_disclosure_triggers_match(embedded_sections: list[dict]):
    """Embedded disclosure triggers match template_sections."""
    from techfacts.cli.template_sections import ALL_SECTIONS

    for embedded, source in zip(embedded_sections, ALL_SECTIONS, strict=True):
        embedded_triggers = {
            (t["field"], t["non_compliant_value"]) for t in embedded["disclosure_triggers"]
        }
        source_triggers = set(source.disclosure_triggers)
        assert embedded_triggers == source_triggers, (
            f"Section {source.heading}: disclosure triggers mismatch. "
            "Run: PYTHONPATH=src python wizard/update_section_data.py --update"
        )


def test_product_type_cards_present(wizard_html: str):
    """The wizard has product type selector cards for all 4 types."""
    for type_name in ("saas", "iot", "software", "appliance"):
        assert type_name in wizard_html.lower(), (
            f"Product type {type_name!r} not found in wizard HTML"
        )


def test_export_buttons_present(wizard_html: str):
    """The wizard has Markdown and JSON export buttons."""
    assert "export" in wizard_html.lower() or "download" in wizard_html.lower()


def test_localstorage_key_present(wizard_html: str):
    """The wizard uses localStorage with the expected key."""
    assert "techfacts-wizard-state" in wizard_html


def test_no_connected_mode_stub(wizard_html: str):
    """Connected mode stub buttons should not be present (removed per design spec)."""
    assert "validateConnected" not in wizard_html, (
        "Connected mode validateConnected() function should be removed"
    )
    assert "Connected Mode" not in wizard_html, "Connected Mode export card should be removed"


def test_starter_template_function_exists(wizard_html: str):
    """The wizard has a function to apply starter template data."""
    assert "applyStarterTemplates" in wizard_html, (
        "Expected applyStarterTemplates function in wizard HTML"
    )


def test_starter_template_clear_button(wizard_html: str):
    """The wizard has a 'Clear starter data' mechanism."""
    assert "clearStarterData" in wizard_html or "clear-starter" in wizard_html, (
        "Expected clear starter data capability in wizard HTML"
    )


def test_completeness_dots_container(wizard_html: str):
    """The wizard has a completeness dots container."""
    assert "completeness-dots" in wizard_html, "Expected completeness-dots element in wizard HTML"


def test_completeness_calculation_function(wizard_html: str):
    """The wizard has a function to calculate section completeness."""
    assert "calculateCompleteness" in wizard_html, (
        "Expected calculateCompleteness function in wizard HTML"
    )


def test_two_tier_table_functions(wizard_html: str):
    """The wizard has two-tier table rendering functions."""
    assert "buildTwoTierTableSection" in wizard_html, "Expected buildTwoTierTableSection function"
    assert "toggleDetailPanel" in wizard_html, "Expected toggleDetailPanel function"


def _extract_function_body(wizard_html: str, function_name: str) -> str:
    """Return a top-level function's body, matched to its closing brace at column 0.

    Every top-level function in this file closes with an unindented `}` on its own
    line, so this is safe against the nested if/else/forEach braces inside the body,
    which are always indented.
    """
    pattern = re.compile(
        r"function " + re.escape(function_name) + r"\([^)]*\) \{(.*?)\n\}",
        re.DOTALL,
    )
    match = pattern.search(wizard_html)
    assert match, f"Could not find function {function_name}() in the wizard script"
    return match.group(1)


def test_rebuild_table_body_is_two_tier_aware(wizard_html: str):
    """rebuildTableBody must render Network Rules via the two-tier row builder.

    Regression guard for the bug where every MUD merge, "+ Add Row", or per-row "x"
    on the Network Rules table corrupted its layout: rebuildTableBody rebuilt every
    section, including the two-tier one, with the generic flat buildTableRow.
    """
    body = _extract_function_body(wizard_html, "rebuildTableBody")
    assert "isTwoTierSection" in body, (
        "rebuildTableBody no longer branches on isTwoTierSection; "
        "Network Rules would be rebuilt with the generic flat row renderer again"
    )
    assert "buildTwoTierRow" in body, (
        "rebuildTableBody no longer calls buildTwoTierRow for two-tier sections"
    )


def test_add_table_row_is_two_tier_aware(wizard_html: str):
    """addTableRow (the native "+ Add Row" handler) must also stay two-tier-aware.

    Same bug class as rebuildTableBody, a separate code path: clicking "+ Add Row"
    on Network Rules appended a row built by the generic, single-tier renderer.
    """
    body = _extract_function_body(wizard_html, "addTableRow")
    assert "isTwoTierSection" in body, (
        "addTableRow no longer branches on isTwoTierSection; "
        "Network Rules would get a flat, generic row appended again"
    )
    assert "buildTwoTierRow" in body, (
        "addTableRow no longer calls buildTwoTierRow for two-tier sections"
    )


def test_two_tier_compact_toggle(wizard_html: str):
    """The wizard has a compact view toggle for power users."""
    assert (
        "compact-view" in wizard_html.lower()
        or "compactView" in wizard_html
        or "compact-toggle" in wizard_html
    ), "Expected compact view toggle capability"


def test_guided_row_creation_function(wizard_html: str):
    """The wizard has guided row creation for sections with presets."""
    assert "showAddRowDialog" in wizard_html, (
        "Expected showAddRowDialog function for guided row creation"
    )


def test_add_blank_row_fallback(wizard_html: str):
    """The wizard retains an 'Add blank row' fallback."""
    assert "addBlankRow" in wizard_html, "Expected addBlankRow fallback for power users"


def test_disclosure_shield_icon(wizard_html: str):
    """The wizard shows shield indicators on disclosure-triggering fields."""
    assert "disclosure-shield" in wizard_html, "Expected disclosure-shield CSS class in wizard HTML"


def test_procurement_context_in_help(wizard_html: str):
    """The wizard renders procurement context from extensions data."""
    assert "procurement-context" in wizard_html, (
        "Expected procurement-context CSS class in wizard HTML"
    )


def test_generate_markdown_uses_column_labels(wizard_html: str):
    """generateMarkdown extracts .label from column objects, not toString."""
    # The table_columns are objects with {label, col_type, ...}
    # generateMarkdown must map to .label, not use cols.join()
    assert "col.label" in wizard_html or "c.label" in wizard_html, (
        "generateMarkdown must extract .label from column objects for table headers"
    )


def test_import_template_card(wizard_html: str):
    """The wizard has an Import Template option on Step 0."""
    assert (
        "importTemplate" in wizard_html
        or "import-template" in wizard_html
        or "import-file-input" in wizard_html
    ), "Expected import template functionality in wizard HTML"


def test_import_parses_markdown(wizard_html: str):
    """The wizard has a markdown parser for template import."""
    assert "parseMarkdownTemplate" in wizard_html, "Expected parseMarkdownTemplate function"


def test_import_parses_json(wizard_html: str):
    """The wizard has a JSON parser for template import."""
    assert "parseJsonTemplate" in wizard_html, "Expected parseJsonTemplate function"


def test_css_custom_properties_defined(wizard_html: str):
    """The wizard CSS defines design token custom properties."""
    for token in ("--color-bg", "--color-surface", "--color-accent", "--color-text-primary"):
        assert token in wizard_html, f"Missing CSS custom property {token}"


def test_dark_mode_media_query(wizard_html: str):
    """The wizard supports dark mode via prefers-color-scheme."""
    assert "prefers-color-scheme: dark" in wizard_html


def test_reduced_motion_media_query(wizard_html: str):
    """The wizard respects prefers-reduced-motion."""
    assert "prefers-reduced-motion: reduce" in wizard_html


def test_print_media_query(wizard_html: str):
    """The wizard has a print stylesheet."""
    assert "@media print" in wizard_html


def test_skip_link_present(wizard_html: str):
    """The wizard has an accessible skip-to-content link."""
    assert "skip-link" in wizard_html
    assert "Skip to content" in wizard_html


def test_export_panel_not_gated_to_connected_mode(wizard_html: str):
    """The Generate Label card must render in disconnected mode too, not
    only inside an `if (window.TF_CONNECTED)` block.

    Regression guard for revealConnectedModeFeatures(), which controls the
    "export-card-label" card's visibility. A substring check for
    generateArtifactViaPyodide alone would stay green even if a
    TF_CONNECTED early return were reintroduced ahead of the reveal, since
    that name would still exist elsewhere in the file. Asserting on the
    function's own body closes that gap.
    """
    assert "generateArtifactViaPyodide" in wizard_html, (
        "Expected an offline generation path alongside generateArtifactViaServer"
    )
    body = _extract_function_body(wizard_html, "revealConnectedModeFeatures")
    assert "TF_CONNECTED" not in body, (
        "revealConnectedModeFeatures() must not gate the label-export card "
        "reveal behind a TF_CONNECTED check; disconnected mode needs the "
        "card too"
    )
    assert "export-card-label" in body, (
        "revealConnectedModeFeatures() no longer reveals the export-card-label card at all"
    )


def test_pyodide_loads_only_from_the_page_origin(wizard_html: str):
    """The page runs the Pyodide copy it ships, never one from a CDN.

    The page holds no digest for a CDN copy, so a fallback to one would run
    whatever that host served, with access to the vendor's draft answers.
    """
    body = _extract_function_body(wizard_html, "ensurePyodideLoaded")
    assert 'loadPyodideFromSource("./pyodide/")' in body
    assert "https://" not in body
    assert "jsdelivr" not in wizard_html.lower()


def _js_mapping(wizard_html: str, name: str) -> dict[str, str]:
    """Read a flat ``var NAME = {...};`` string mapping from the wizard script."""
    match = re.search(rf"var {name} = (\{{.*?\}});", wizard_html, re.DOTALL)
    assert match, f"{name} not found in {_WIZARD_HTML.name}"
    # Quote the bare identifier keys so the literal parses as JSON
    return json.loads(re.sub(r"^(\s*)(\w+):", r'\1"\2":', match.group(1), flags=re.MULTILINE))


def test_legacy_disclosure_keys_match_tf_generate(wizard_html: str):
    """The JSON import moves the same pre-1.0 keys as tf-generate, in the same order."""
    from techfacts.cli.legacy_template import _DISCLOSURE_FIELDS

    keys = _js_mapping(wizard_html, "LEGACY_DISCLOSURE_KEYS")

    assert list(keys.items()) == list(_DISCLOSURE_FIELDS.items())


def _js_words(wizard_html: str, name: str) -> list[str]:
    """Read a one-line ``var NAME = [...];`` list of strings from the wizard script."""
    match = re.search(rf"var {name} = (\[.*?\]);", wizard_html)
    assert match, f"{name} not found in {_WIZARD_HTML.name}"
    return json.loads(match.group(1))


def test_yes_no_words_match_tf_generate(wizard_html: str):
    """The Markdown import reads as Yes or No the words tf-generate reads as true or false."""
    from techfacts.cli.md_parser import _BOOL_FALSE, _BOOL_TRUE

    assert set(_js_words(wizard_html, "YES_WORDS")) == _BOOL_TRUE
    assert set(_js_words(wizard_html, "NO_WORDS")) == _BOOL_FALSE


def test_each_yes_no_question_reads_the_words_as_tf_generate_does(
    wizard_html: str, embedded_sections
):
    """tf-generate reads each word the same way under every yes/no field and column,
    so the import can store it as Yes or No."""
    from techfacts.cli.md_parser import parse_markdown_string
    from techfacts.cli.template_keys import table_lines

    def walk(node: object, path: str) -> object:
        for part in path.split("."):
            node = node.get(part) if isinstance(node, dict) else None
        return node

    words = [(True, word) for word in _js_words(wizard_html, "YES_WORDS")]
    words += [(False, word) for word in _js_words(wizard_html, "NO_WORDS")]
    misread = []
    for section in embedded_sections:
        heading = f"## {section['heading']}\n\n"
        for field in section["fields"] or ():
            if field["json_type"] != "bool":
                continue
            for value, word in words:
                data = parse_markdown_string(f"{heading}- **{field['label']}:** {word}\n")
                if walk(data, f"{section['json_path']}.{field['key']}") is not value:
                    misread.append((section["heading"], field["label"], word))
        columns = section["table_columns"] or ()
        for index, column in enumerate(columns):
            if column["json_type"] != "bool":
                continue
            for value, word in words:
                cells = [word if i == index else "" for i in range(len(columns))]
                lines = table_lines([col["label"] for col in columns], [cells])
                rows = walk(
                    parse_markdown_string(heading + "\n".join(lines) + "\n"), section["json_path"]
                )
                read = walk(rows[0], column["key"]) if isinstance(rows, list) and rows else None
                if read is not value:
                    misread.append((section["heading"], column["label"], word))

    assert misread == []


def test_compliance_fields_match_the_model(wizard_html: str):
    """The JSON import keeps keys of the removed section that name these fields."""
    from techfacts.models.artifact import ComplianceProfile

    match = re.search(r"var COMPLIANCE_FIELDS = (\[.*?\]);", wizard_html, re.DOTALL)
    assert match, f"COMPLIANCE_FIELDS not found in {_WIZARD_HTML.name}"

    assert json.loads(match.group(1)) == list(ComplianceProfile.model_fields)


def test_compliance_step_labels_name_model_fields(embedded_sections):
    """Each Compliance label becomes a ComplianceProfile field in tf-generate."""
    from techfacts.cli.md_parser import parse_markdown_string
    from techfacts.models.artifact import ComplianceProfile

    sample = {"number": "1", "bool": "Yes"}
    compliance = next(s for s in embedded_sections if s["heading"] == "Compliance")
    for field in compliance["fields"]:
        value = sample.get(field["field_type"], "x")
        data = parse_markdown_string(f"## Compliance\n\n- **{field['label']}:** {value}\n")
        (name,) = data["security_profiles"]["compliance"]
        assert name in ComplianceProfile.model_fields, field["label"]
