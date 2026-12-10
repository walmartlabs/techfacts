# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The core artifact-generation pipeline.

Extracted from generate_cmd.py so this module can be imported (including
inside a Pyodide/WebAssembly runtime for the disconnected wizard) without
pulling in click, which generate_cmd.py's CLI command needs but this
pipeline never does. See docs/superpowers/specs/2026-09-12-wizard-offline-
artifact-and-label-export-design.md.
"""

import functools
from collections.abc import Callable
from dataclasses import replace as dc_replace
from typing import Any, ParamSpec, TypeVar

import pydantic
from rich.console import Console
from rich.prompt import Confirm, Prompt

from techfacts.baselines.registry import Baseline, BaselineRegistry
from techfacts.cli.profile_factory import SecurityProfilesFactory
from techfacts.cli.terminal import one_line, safe_plain, safe_text
from techfacts.cli.workflows import ArtifactBuilder, BOMLoader, ValidationRunner
from techfacts.cli.workflows.artifact_builder import apply_disclosures_to_results
from techfacts.exceptions import NoAnswerError, TemplateError
from techfacts.models.artifact import (
    AssuranceLevel,
    Deviation,
    DeviationStatus,
    Meta,
    ProductIdentity,
    RiskLevel,
    TechFactsArtifact,
    VendorGovernance,
)
from techfacts.validation import (
    InteractiveDeviationCollector,
    SystemInventory,
    ValidationResult,
)
from techfacts.validation.engine import CheckResult, ControlCheckResult
from techfacts.validation.file_loaders import is_unfilled, template_items, template_profiles
from techfacts.validation.interactive import deviation_status
from techfacts.version import SCHEMA_URL

console = Console()

REQUIRED_SECTIONS = ("product_identity", "vendor_governance")

_Model = TypeVar("_Model", bound=pydantic.BaseModel)
_P = ParamSpec("_P")
_R = TypeVar("_R")

_NO_ANSWER = (
    "tf-generate asked a question but standard input is closed. "
    "Run it with --no-interactive and --input <vendor template>."
)


def _asks_questions(func: Callable[_P, _R]) -> Callable[_P, _R]:
    """Raise NoAnswerError where a question in ``func`` meets the end of standard input.

    A Rich prompt raises EOFError when standard input is closed or empty, as
    in a CI job or a pipe that runs out of answers. The decorated functions
    read no files, so an EOFError in them comes from a prompt.
    """

    @functools.wraps(func)
    def asking(*args: _P.args, **kwargs: _P.kwargs) -> _R:
        try:
            return func(*args, **kwargs)
        except EOFError as e:
            raise NoAnswerError(_NO_ANSWER) from e

    return asking


def _template_section_model(model: type[_Model], template: dict[str, Any], section: str) -> _Model:
    """Build ``model`` from a template section; raise TemplateError naming each bad field.

    An unfilled answer ("TODO: Your company name", "TBD") counts as missing.
    """
    answers = {key: value for key, value in template[section].items() if not is_unfilled(value)}
    try:
        return model(**answers)
    except pydantic.ValidationError as e:
        raise TemplateError(f"Template section {section}: {one_line(str(e))}") from None


def _fields_to_fill(sections: list[str]) -> str:
    """ " (fill in Vendor, Product Name, Version)" for the required fields of these sections.

    A Markdown section whose fields are all blank or TODO parses to nothing,
    so the error names what to fill in rather than only the section.
    """
    from techfacts.cli.template_sections import ALL_SECTIONS

    labels = [
        field.label
        for section in ALL_SECTIONS
        if section.json_path in sections
        for field in section.fields or ()
        if field.required
    ]
    return f" (fill in {', '.join(labels)})" if labels else ""


def check_required_sections(template: Any) -> None:
    """Raise TemplateError unless ``template`` holds each required section as an object.

    generate_artifact reads both sections as objects of fields. tf-generate,
    the wizard server and the offline wizard run this check before calling it.
    """
    if not isinstance(template, dict):
        raise TemplateError("Vendor template must be a JSON object of sections")
    missing = [name for name in REQUIRED_SECTIONS if name not in template]
    if missing:
        raise TemplateError(
            f"Vendor template missing required fields: {', '.join(missing)}"
            f"{_fields_to_fill(missing)}"
        )
    not_objects = [name for name in REQUIRED_SECTIONS if not isinstance(template[name], dict)]
    if not_objects:
        raise TemplateError(
            f"Vendor template sections must be objects of fields: {', '.join(not_objects)}"
        )


def missing_required_fields(template: dict[str, Any]) -> list[tuple[str, str]]:
    """(section heading, field label) for each required template field left blank.

    A field counts under the key md_parser gives its label, or under any
    other name of the same model field: ``default_credentials_exist`` fills
    "Default Credentials" as ``default_credentials_present`` does. Profile
    sections are found with or without a security_profiles object.
    """
    from techfacts.cli.md_parser import _normalize_key
    from techfacts.cli.profile_factory import _field_keys, _model_in
    from techfacts.cli.template_sections import ALL_SECTIONS
    from techfacts.models.artifact import SecurityProfiles

    profiles = template_profiles(template)
    profile_fields = SecurityProfiles.model_fields
    missing = []
    for section in ALL_SECTIONS:
        required = [f for f in section.fields or () if f.required]
        if not required:
            continue
        parts = section.json_path.split(".")
        model = None
        if parts[0] == "security_profiles" and len(parts) == 2:
            data = profiles.get(parts[1])
            if parts[1] in profile_fields:
                model = _model_in(profile_fields[parts[1]].annotation)
        else:
            data = template
            for part in parts:
                data = data.get(part) if isinstance(data, dict) else None
        data = data if isinstance(data, dict) else {}
        keys = _field_keys(model.model_fields) if model is not None else {}
        for field_def in required:
            key = _normalize_key(field_def.label)
            names = {key}
            if key in keys:
                names |= {name for name, field in keys.items() if field == keys[key]}
            values = [data.get(name) for name in names]
            if all(is_unfilled(v) for v in values):
                missing.append((section.heading, field_def.label))
    return missing


def normalize_compliance(vendor_template: dict[str, Any]) -> dict[str, Any]:
    """Return the template with its compliance section as the artifact stores it.

    The checkers read the template, while the artifact holds the compliance
    profile built from it. The builder drops values the schema rejects, such
    as a list for ``security_contact`` or "TBD" for a patch SLA, and reads
    "Yes" as true. A checker reading the raw section would credit a value
    the artifact leaves out, so this runs the section through the same
    builder first. The input template is not modified.
    """
    profiles = template_profiles(vendor_template)
    section = profiles.get("compliance")
    if not isinstance(section, dict) or not section:
        return vendor_template
    profile = SecurityProfilesFactory().builders["compliance"].build(vendor_template=section)
    # exclude_unset keeps the vendor's own fields only: the defaults would
    # replace values that BOM data adds to the profile later
    compliance = (
        profile.model_dump(mode="json", exclude_unset=True, exclude_none=True) if profile else {}
    )
    template = dict(vendor_template)
    if profiles is vendor_template:
        template["compliance"] = compliance
    else:
        template["security_profiles"] = {**profiles, "compliance": compliance}
    return template


_NOTHING = object()  # What is left of a value that holds no answer


def _answers_in(value: Any) -> Any:
    """``value`` without its unanswered parts, or _NOTHING when none are left.

    An object or list that held values and loses them all holds no answer.
    One that was empty as written stays. Keys that start with "_", such as
    _metadata, are notes and stay as written.
    """
    if is_unfilled(value):
        return _NOTHING
    if isinstance(value, dict):
        kept: dict[Any, Any] = {}
        for key, item in value.items():
            if isinstance(key, str) and key.startswith("_"):
                kept[key] = item
                continue
            answer = _answers_in(item)
            if answer is not _NOTHING:
                kept[key] = answer
        return kept if kept or not value else _NOTHING
    if isinstance(value, list):
        items = [answer for answer in map(_answers_in, value) if answer is not _NOTHING]
        return items if items or not value else _NOTHING
    return value


def normalize_unfilled(vendor_template: dict[str, Any]) -> dict[str, Any]:
    """Return the template without its unanswered values, as md_parser reads Markdown.

    md_parser leaves out a field, table cell or list item that holds no
    answer, such as "TODO: Source IP, CIDR or hostname" or "TBD", and a row
    left with no answers. A JSON template reaches tf-generate as written, so
    a TODO certification would reach the artifact as a certification and a
    TODO source would pass TF-NET-002 as an address. This drops each
    unanswered value at any depth, and each object or list it leaves empty,
    so a JSON template reads as its Markdown twin does. product_identity
    and vendor_governance stay as objects, so the error for a missing
    answer names its field. The input template is not modified.
    """
    answers = _answers_in(vendor_template)
    template: dict[str, Any] = answers if isinstance(answers, dict) else {}
    for name in REQUIRED_SECTIONS:
        if isinstance(vendor_template.get(name), dict):
            template.setdefault(name, {})
    return template


@_asks_questions
def collect_product_info(interactive: bool = True) -> ProductIdentity:
    """Collect product identity information."""
    if interactive:
        vendor = Prompt.ask("Vendor name")
        product_name = Prompt.ask("Product name")
        version = Prompt.ask("Version")
        cpe = Prompt.ask("CPE identifier (optional)", default="")

        return ProductIdentity(
            vendor=vendor,
            product_name=product_name,
            version=version,
            cpe=cpe if cpe else None,
        )
    else:
        # Non-interactive: require environment variables or defaults
        console.print("  [yellow]Non-interactive mode: Using default product info[/yellow]")
        return ProductIdentity(
            vendor="Unknown Vendor",
            product_name="Unknown Product",
            version="1.0.0",
        )


@_asks_questions
def collect_vendor_governance(interactive: bool = True) -> VendorGovernance:
    """Collect vendor governance information."""
    if interactive:
        certifications_str = Prompt.ask(
            "Security certifications (comma-separated, e.g., 'ISO 27001, SOC 2')", default=""
        )
        certifications = [c.strip() for c in certifications_str.split(",") if c.strip()]

        privacy_policy = Prompt.ask("Privacy policy URL (GDPR/CCPA)", default="")

        sdlc_attestation = Confirm.ask(
            "Do you use secure development lifecycle (SAST/DAST)?", default=True
        )

        background_checks = Confirm.ask(
            "Do you perform background checks on personnel?", default=False
        )

        return VendorGovernance(
            certifications=certifications,
            privacy_policy=privacy_policy if privacy_policy else None,
            sdlc_attestation=sdlc_attestation,
            background_checks=background_checks if background_checks else None,
        )
    else:
        console.print("  [yellow]Non-interactive mode: Using minimal vendor governance[/yellow]")
        return VendorGovernance(
            certifications=[],
            sdlc_attestation=False,
        )


def load_inventory(
    sbom: str | None,
    vex: str | None,
    vendor_template: dict[str, Any] | None,
    sbom_summary: bool,
    bom_files: tuple[str, ...],
) -> SystemInventory:
    """Load BOM files once into a SystemInventory, shared across every
    baseline a caller validates against. Loading is a separate concern
    from validation and must not repeat per baseline: re-parsing the same
    BOM files once per baseline wastes work and risks a set of baselines
    seeing inventories built at different times if loading ever gains
    side effects."""
    bom_loader = BOMLoader()

    bom_paths = list(bom_files) if bom_files else []
    if sbom:
        bom_paths.insert(0, sbom)
    if vex:
        bom_paths.append(vex)

    inventory = bom_loader.load_boms(bom_paths, vendor_template)

    if sbom_summary and inventory.sbom_summary:
        components = inventory.sbom_summary.get("components", [])
        console.print(f"\n  [dim]SBOM Components: {len(components)}[/dim]")

    return inventory


def run_validation(
    baseline_id: str, inventory: SystemInventory, vendor_template: dict[str, Any] | None
) -> tuple[Baseline, ValidationResult]:
    """Run validation against a baseline using an already-loaded inventory."""
    validation_runner = ValidationRunner()

    registry = BaselineRegistry()
    baseline = registry.get_baseline(baseline_id)
    if baseline is None:
        raise ValueError(f"Baseline not found: {baseline_id}")

    validation_result = validation_runner.run_validation(baseline_id, inventory, vendor_template)

    return baseline, validation_result


def disclosed_deviation(check_result: ControlCheckResult, requirement: str) -> Deviation:
    """The deviation for a failed control the vendor disclosed in the template.

    The control still failed, so it stays NON_COMPLIANT and counts against
    the compliance percentage. The vendor's reason and mitigation go into
    the artifact as written. Nobody rated the risk, so risk_level is
    UNASSESSED.
    """
    reason = str(check_result.details.get("reason") or "").strip()
    mitigation = str(check_result.details.get("mitigation") or "").strip()
    return Deviation(
        id=check_result.control_id,
        requirement=requirement,
        status=DeviationStatus.NON_COMPLIANT,
        justification=f"Vendor disclosure: {reason}"
        if reason
        else "Vendor disclosure, no reason given",
        mitigation=mitigation or None,
        risk_level=RiskLevel.UNASSESSED,
        notes="The vendor disclosed this failed control in the template.",
    )


@_asks_questions
def collect_deviations(
    validation_result: ValidationResult, baseline: Baseline, interactive: bool
) -> list[Deviation]:
    """Collect deviation justifications.

    A failed control the vendor disclosed in the template gets a deviation
    from the disclosure, with no prompt.
    """
    disclosed = []
    for check_result in validation_result.get_disclosed():
        control = baseline.get_control(check_result.control_id)
        requirement = control.description if control else f"Control {check_result.control_id}"
        disclosed.append(disclosed_deviation(check_result, requirement))

    if interactive:
        collector = InteractiveDeviationCollector(validation_result)
        collected = collector.collect_deviations()
        collector.display_summary()
        return [*collected, *disclosed]
    else:
        # Non-interactive mode: create default deviations
        console.print("  [yellow]Non-interactive mode: Creating default deviations[/yellow]")
        deviations: list[Deviation] = []
        for check_result in validation_result.get_deviations():
            control = baseline.get_control(check_result.control_id)
            requirement = control.description if control else f"Control {check_result.control_id}"

            justification = "Auto-generated: Review required"
            if check_result.status == CheckResult.ERROR:
                # The exception text stays on the console; the artifact names the type only
                console.print(
                    f"  [red]{safe_text(check_result.control_id)}: "
                    f"{safe_text(check_result.message)}[/red]"
                )
                justification = check_result.error_summary

            deviation = Deviation(
                id=check_result.control_id,
                requirement=requirement,
                status=deviation_status(check_result.status),
                justification=justification,
                risk_level=RiskLevel.UNASSESSED,
            )
            deviations.append(deviation)
        return [*deviations, *disclosed]


@_asks_questions
def collect_vendor_context(
    interactive: bool, inventory: SystemInventory, vendor_template: dict[str, Any] | None = None
) -> dict[str, str]:
    """Collect vendor-provided context about the component."""
    # Check vendor template first for context
    template_description = None
    if vendor_template and "product_identity" in vendor_template:
        prod = vendor_template["product_identity"]
        template_description = f"{prod['product_name']} - {prod.get('version', 'latest version')}"

    # Auto-detect defaults from discovered services
    detected_description = template_description
    detected_use_case = None
    detected_deployment = None

    if inventory.services:
        # Generate smart defaults based on discovered services
        if "nginx" in inventory.services or "apache" in inventory.services:
            detected_description = (
                "HTTP/HTTPS web server for serving web applications and static content"
            )
            detected_use_case = "Web Server"
            detected_deployment = "Cloud Service, Container Platform, or Edge Device"
        elif "postgresql" in inventory.services:
            detected_description = "PostgreSQL relational database management system"
            detected_use_case = "Database"
            detected_deployment = "Cloud Database, On-Premises Data Center"
        elif "redis" in inventory.services:
            detected_description = (
                "Redis in-memory data structure store for caching and message brokering"
            )
            detected_use_case = "Cache / Message Broker"
            detected_deployment = "Cloud Service, Container Platform"

    if interactive:
        console.print(
            "\n[cyan]Provide context about this component for procurement/security review.[/cyan]"
        )
        console.print(
            "[dim]This information is vendor-provided and will be verified against discovered system data.[/dim]\n"
        )

        # Show discovered services to help user
        if inventory.services:
            console.print("[green]Discovered services:[/green]")
            # Service names and versions come from the BOMs
            for svc_name, svc_config in inventory.services.items():
                version_str = f" v{svc_config.version}" if svc_config.version else ""
                console.print(f"  • {safe_text(svc_name)}{safe_text(version_str)}")
            console.print()

        # The default can quote the template's product name and version; Rich
        # prints a default as text, so only control characters need replacing
        description = Prompt.ask(
            "Component description",
            default=safe_plain(detected_description or "Operating system base image"),
        )

        use_case = Prompt.ask("Primary use case", default=detected_use_case or "Operating System")

        deployment_context = Prompt.ask(
            "Deployment context",
            default=detected_deployment or "Container Platform, Edge Device, or Cloud Service",
        )
    else:
        console.print("  [yellow]Non-interactive mode: Using auto-detected vendor context[/yellow]")
        description = detected_description or ""
        use_case = detected_use_case or "Operating System"
        deployment_context = (
            detected_deployment or "Container Platform, Edge Device, or Cloud Service"
        )

    return {
        "description": description,
        "use_case": use_case,
        "deployment_context": deployment_context,
    }


def generate_artifact(
    vendor_template: dict[str, Any] | None,
    bom_files: tuple[str, ...],
    sbom: str | None,
    vex: str | None,
    baselines: tuple[str, ...],
    tier_level: int = 2,
    assurance_level: str = "SELF_ATTESTED",
    interactive: bool = False,
    sbom_summary: bool = True,
) -> tuple[TechFactsArtifact, dict[str, Any]]:
    """Run the full generation pipeline and return (artifact, baseline_results).

    Extracted from generate()'s Steps 1-7 (product identity through
    artifact assembly) so the wizard's /api/generate handler can call the
    same pipeline the CLI uses, without signing or exporting. Both stay
    the caller's responsibility. Behavior-preserving: same steps, same
    order, same non-interactive fallbacks as the CLI path.

    vendor_template stays dict[str, Any] | None to match what the CLI
    already passes here (None when --input is omitted); every step that
    reads from it, including Step 3b's vendor disclosures, treats a
    missing template as "no disclosures/no extra context" rather than
    assuming a dict is always present. Vulnerability disclosure data
    reaches the artifact through the template's compliance profile.
    """
    if vendor_template:
        # A TODO or TBD anywhere in a JSON template reads as no answer, as in Markdown
        vendor_template = normalize_unfilled(vendor_template)
        # and the checkers credit only the compliance values the artifact stores
        vendor_template = normalize_compliance(vendor_template)

    # Step 1: Collect product information
    console.print("\n[bold]Step 1: Product Information[/bold]")
    if vendor_template:
        console.print("  [dim]Using product information from vendor template[/dim]")
        product_info = _template_section_model(ProductIdentity, vendor_template, "product_identity")
    else:
        product_info = collect_product_info(interactive)

    # Step 2: Collect vendor governance
    console.print("\n[bold]Step 2: Vendor Governance[/bold]")
    if vendor_template:
        console.print("  [dim]Using vendor governance from template[/dim]")
        vendor_gov = _template_section_model(VendorGovernance, vendor_template, "vendor_governance")
    else:
        vendor_gov = collect_vendor_governance(interactive)

    # Step 3: Run multi-baseline validation
    # Upper-case IDs, keep the caller's order, drop repeats
    baseline_list = list(dict.fromkeys(b.upper() for b in baselines))
    console.print("\n[bold]Step 3: Multi-Baseline Security Validation[/bold]")
    # Baseline IDs come from the command line or from plugin files
    console.print(f"  [cyan]Baselines:[/cyan] {', '.join(safe_text(b) for b in baseline_list)}")

    combined_inventory = load_inventory(sbom, vex, vendor_template, sbom_summary, bom_files)

    baseline_results: dict[str, dict[str, Any]] = {}
    for baseline_id in baseline_list:
        console.print(f"\n  [yellow]→ Validating against {safe_text(baseline_id)}...[/yellow]")
        baseline_obj, validation_result = run_validation(
            baseline_id, combined_inventory, vendor_template
        )
        baseline_results[baseline_id] = {
            "baseline": baseline_obj,
            "result": validation_result,
            "deviations": [],
        }

    # Step 3b: Apply vendor disclosures (FAIL → DISCLOSED)
    template_disclosures = template_items(vendor_template, "disclosures")
    if template_disclosures:
        console.print(
            f"\n  [yellow]→ Applying {len(template_disclosures)} vendor disclosure(s)...[/yellow]"
        )
        for _bid, result_data in baseline_results.items():
            vr = result_data["result"]
            updated_checks = apply_disclosures_to_results(vr.check_results, template_disclosures)
            disclosed_count = sum(1 for r in updated_checks if r.status == CheckResult.DISCLOSED)
            fail_count = sum(1 for r in updated_checks if r.status == CheckResult.FAIL)
            result_data["result"] = dc_replace(
                vr,
                check_results=updated_checks,
                failed=fail_count,
                disclosed=disclosed_count,
            )

    # Step 4: Collect deviations for each baseline
    console.print("\n[bold]Step 4: Multi-Baseline Deviation Analysis[/bold]")
    for baseline_id, result_data in baseline_results.items():
        console.print(f"\n  [cyan]Analyzing deviations for {safe_text(baseline_id)}...[/cyan]")
        deviations = collect_deviations(result_data["result"], result_data["baseline"], interactive)
        result_data["deviations"] = deviations

    # Step 5: Collect vendor context
    console.print("\n[bold]Step 5: Vendor Context[/bold]")
    vendor_context = collect_vendor_context(interactive, combined_inventory, vendor_template)

    # Step 6: Build component
    console.print("\n[bold]Step 6: Building Component Profile[/bold]")
    artifact_builder = ArtifactBuilder()
    component = artifact_builder.build_component(
        name=product_info.product_name,
        baseline_ids=baseline_list,
        baseline_results=baseline_results,
        inventory=combined_inventory,
        vendor_template=vendor_template,
        vendor_context=vendor_context,
        tier_level=tier_level,
    )

    # Step 7: Create artifact
    console.print("\n[bold]Step 7: Creating Artifact[/bold]")

    validation_runner = ValidationRunner()
    validation_results = [r["result"] for r in baseline_results.values()]
    aggregate_compliance = validation_runner.calculate_aggregate_compliance(validation_results)

    console.print(
        f"  [cyan]Aggregate Compliance:[/cyan] {aggregate_compliance:.1f}% of the controls "
        f"checked across {len(baseline_list)} baselines"
    )

    source_image = f"{product_info.vendor}/{product_info.product_name}:{product_info.version}"
    if combined_inventory and combined_inventory.bom_types:
        source_image += f" ({', '.join(combined_inventory.bom_types)})"

    sl_capability = artifact_builder.compute_sl_capability_from_results(baseline_results)

    artifact = TechFactsArtifact(
        schema_=SCHEMA_URL,
        meta=Meta(
            assurance_level=AssuranceLevel(assurance_level),
            baseline_standards=baseline_list,
            source_image=source_image,
        ),
        product_identity=product_info,
        vendor_governance=vendor_gov,
        components=[component],
        iec62443_sl_capability=sl_capability,
    )

    return artifact, baseline_results
