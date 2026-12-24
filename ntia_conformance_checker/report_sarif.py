# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""
SARIF report.

Clause numbers are those of SARIF 2.1.0 incorporating Errata 01:
https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html

Every checker reports the tool, the SBOM file, problems in the SBOM document,
and the verdict. A checker that evaluates a :class:`~.spec.Spec` also reports
its rules, their categories, and the result of each rule.

* A failure to parse the SBOM is a notification: it concerns the operation of
  the tool, and the run failed (§3.58.1, §3.58.6). Such a run has no results,
  as no rule was evaluated.
* Any other problem concerns the SBOM, so it is a result, not a notification
  (§3.58.1 "General").
"""

from __future__ import annotations

import base64
import os
import uuid
from importlib.metadata import PackageNotFoundError, version
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

    from .base_checker import BaseChecker
    from .model import RuleResult
    from .spec import Spec, SpecRule

_SARIF_VERSION = "2.1.0"
_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_TOOL_NAME = "ntia-conformance-checker"
_TOOL_URI = "https://github.com/spdx/ntia-conformance-checker"

_PARSING_ERROR = "spdx.parsing-error"

# Problems in the SBOM document that any checker can report, whatever the
# compliance standard: rule id -> (name, level, description).
_DOCUMENT_RULES: dict[str, tuple[str, str, str]] = {
    "spdx.validation-message": (
        "SpdxValidationMessage",
        "error",
        "An SBOM must be valid under its SPDX specification.",
    ),
    "spdx.unknown-pointer": (
        "SpdxUnknownPointer",
        "error",
        "An SBOM must define every element that its relationships refer to.",
    ),
    "spdx.floating-component": (
        "SpdxFloatingComponent",
        "warning",
        "A component that is not connected to the SBOM root is not checked.",
    ),
    "spdx.conformance-message": (
        "SpdxConformanceMessage",
        "warning",
        "The SBOM has a form that the compliance check cannot fully use.",
    ),
}


def _message(text: str) -> dict[str, str]:
    """
    Build a message object from literal text.

    Args:
        text: The text to show, which may come from the SBOM.

    Returns:
        dict[str, str]: The message, with braces doubled so that they are not
            placeholders (§3.11.5), and ``](`` escaped so that it does not
            make an embedded link (§3.11.6).
    """
    text = text.replace("{", "{{").replace("}", "}}")
    return {"text": text.replace("](", "\\](")}


def _maturity(checker: BaseChecker) -> int:
    """
    Get the maturity level that a checker evaluates.

    Args:
        checker: The checker.

    Returns:
        int: The level, 0 (the baseline) if the checker does not tell.
    """
    return int(getattr(checker, "maturity", 0))


# ---- Artifact and locations -----------------------------------------------


def _artifact(checker: BaseChecker, embed_sbom: bool) -> dict[str, Any]:
    """
    Describe the SBOM file (§3.24 "artifact object").

    Args:
        checker: The checker of the file.
        embed_sbom: Whether to include the contents of the file.

    Returns:
        dict[str, Any]: The artifact. It is located by file name only, so the
            log does not depend on, or disclose, the directory. The contents
            are left out if the file cannot be read.
    """
    name = os.fsencode(os.path.basename(checker.file))
    artifact: dict[str, Any] = {
        "location": {"uri": quote(name)},
        "roles": ["analysisTarget"],
    }
    if embed_sbom:
        try:
            with open(checker.file, "rb") as sbom_file:
                data = sbom_file.read()
        except OSError:
            return artifact
        try:
            artifact["contents"] = {"text": data.decode("utf-8")}
        except UnicodeDecodeError:  # §3.3.3 "binary property"
            encoded = base64.b64encode(data).decode("ascii")
            artifact["contents"] = {"binary": encoded}
    return artifact


def _locations(
    checker: BaseChecker, element_id: str = "", kind: str = "element", name: str = ""
) -> list[dict[str, Any]]:
    """
    Locate a result (§3.27.12 "locations property").

    Args:
        checker: The checker of the SBOM.
        element_id: SPDX ID of the element concerned; empty for the document.
        kind: The kind of the element (§3.33.7 "kind property").
        name: Name of the element, if known.

    Returns:
        list[dict[str, Any]]: One location, or none if there is no file and no
            element. The element is identified by its SPDX ID, as the fully
            qualified name of a top-level logical location equals its name
            (§3.33.5); its own name is in the property bag.
    """
    location: dict[str, Any] = {}
    if checker.file:
        uri = _artifact(checker, embed_sbom=False)["location"]["uri"]
        location["physicalLocation"] = {"artifactLocation": {"uri": uri, "index": 0}}
    if element_id or name:
        logical: dict[str, Any] = {"name": element_id or name, "kind": kind}
        if name:
            logical["properties"] = {"elementName": name}
        location["logicalLocations"] = [logical]
    return [location] if location else []


# ---- Problems in the SBOM document ----------------------------------------


def _document_problems(checker: BaseChecker) -> Iterator[tuple[str, str, str, str]]:
    """
    Collect the problems that do not depend on the rules of a standard.

    Args:
        checker: The checker of a parsed SBOM.

    Yields:
        tuple[str, str, str, str]: (rule id, text, SPDX ID of the element or
            an empty string, kind of the element).
    """
    for rule_id, messages in (
        ("spdx.validation-message", checker.validation_messages),
        ("spdx.conformance-message", checker.conformance_messages),
    ):
        for message in messages:
            context = message.context
            element_id = context.spdx_id or context.parent_id or ""
            yield rule_id, message.validation_message, element_id, "element"
    for source, targets in checker.unknown_pointer_edges.items():
        for target in targets:
            text = f"The relationship from '{source}' to '{target}' has an end "
            text += "that the SBOM does not define."
            yield "spdx.unknown-pointer", text, source, "element"
    for component_id in checker.floating_component_ids:
        text = f"Component '{component_id}' is not connected to the SBOM root, "
        text += "so it was not checked."
        yield "spdx.floating-component", text, component_id, "package"


def _document_results(checker: BaseChecker) -> list[dict[str, Any]]:
    """
    Report the problems that do not depend on the rules of a standard.

    Args:
        checker: The checker of a parsed SBOM.

    Returns:
        list[dict[str, Any]]: One result per problem, sorted, as problems may
            come from unordered collections.
    """
    return [
        {
            "ruleId": rule_id,
            "kind": "fail",
            "level": _DOCUMENT_RULES[rule_id][1],
            "message": _message(text),
            "locations": _locations(checker, element_id, kind),
        }
        for rule_id, text, element_id, kind in sorted(_document_problems(checker))
    ]


# ---- Rules and taxonomy ---------------------------------------------------


def _taxonomy_ref(spec: Spec) -> dict[str, str]:
    """
    Refer to the category taxonomy of a standard.

    Args:
        spec: A standard that names its category taxonomy.

    Returns:
        dict[str, str]: The name, and the GUID that the lookup needs (§3.54.2
            "toolComponent lookup"); derived from the name, so it is stable.
    """
    name = spec.taxonomies.category
    return {
        "name": name,
        "guid": str(uuid.uuid5(uuid.NAMESPACE_URL, f"{_TOOL_URI}#{name}")),
    }


def _taxonomy(spec: Spec) -> dict[str, Any]:
    """
    Describe the categories of a standard (§3.19.3 "Taxonomies").

    Args:
        spec: A standard that names its category taxonomy.

    Returns:
        dict[str, Any]: An element of ``run.taxonomies``, with a taxon for
            each category.
    """
    return {
        **_taxonomy_ref(spec),
        **({"informationUri": spec.uri} if spec.uri else {}),
        "shortDescription": _message(f"Categories of {spec.title}."),
        "taxa": [
            {
                "id": category.id,
                "name": category.title,
                "shortDescription": _message(
                    category.description or f"{category.title} of {spec.title}."
                ),
            }
            for category in spec.categories
        ],
    }


def _descriptor(spec: Spec, rule: SpecRule, checked: bool) -> dict[str, Any]:
    """
    Describe a rule of a standard (§3.49 "reportingDescriptor object").

    Args:
        spec: The standard.
        rule: A rule of the standard.
        checked: Whether the rule is in the scope of the check
            (§3.50.2 "enabled property").

    Returns:
        dict[str, Any]: The rule metadata.
    """
    short = rule.warning or f"{rule.element_description or rule.slug} is missing."
    clause = " ".join(filter(None, (rule.spec_clause_number, rule.spec_clause_name)))
    source = f"{spec.title}, {clause}" if clause else spec.title
    full = f"{short} This is a {rule.provision} of {spec.title}."
    if not checked:
        full += " The checker lists this rule but did not check it."
    properties = {
        "elementId": rule.element_id,
        "elementConceptUris": list(rule.element_concept_uris),
        "specClauseNumber": rule.spec_clause_number,
        "specClauseName": rule.spec_clause_name,
        "provision": rule.provision,
        "maturityLevel": rule.maturity,
        "maturity": spec.maturity_id(rule),
        "status": rule.status,
    }
    uri = spec.rule_uri(rule)
    relationships = []
    if spec.taxonomies.category:  # §3.53.3 "kinds property"
        target = {"id": rule.spec_category, "toolComponent": _taxonomy_ref(spec)}
        relationships.append({"target": target, "kinds": ["superset"]})
    return {
        "id": spec.rule_id(rule),
        "name": spec.report_name(rule),
        "shortDescription": _message(short),
        "fullDescription": _message(full),
        "help": _message(f"See {source}."),
        **({"helpUri": uri} if uri else {}),
        "defaultConfiguration": {"enabled": checked, "level": spec.severity(rule)},
        "relationships": relationships,
        "properties": properties,
    }


# ---- Results of rules -----------------------------------------------------


def _rule_results(
    checker: BaseChecker, spec: Spec, rule: SpecRule, result: RuleResult
) -> list[dict[str, Any]]:
    """
    Report the result of a rule (§3.27 "result object").

    ``kind`` is ``fail`` and ``level`` the severity of the rule if something is
    missing. Any other ``kind`` has the level ``none`` (§3.27.9, §3.27.10). An
    absent permission is not a problem, so its kind is ``informational``.

    Args:
        checker: The checker of a parsed SBOM.
        spec: The standard.
        rule: A rule of the standard.
        result: The result of the rule.

    Returns:
        list[dict[str, Any]]: One result per finding if ``missing``, one if
            ``present`` or ``not-applicable``, none if ``out-of-scope``.
    """
    what = rule.element_description or rule.slug
    entries: list[tuple[str, str, list[dict[str, Any]]]] = []
    level = "none"
    if result.outcome == "missing":
        level = spec.severity(rule)
        kind = "informational" if level == "none" else "fail"
        for finding in result.findings:
            element, name = finding.component_id, finding.component_name
            text = f"Component '{name or element}' is missing {what}."
            if finding.is_document_level:
                element, text = "", f"The SBOM document is missing {what}."
            place = _locations(checker, element, "package", name)
            entries.append((kind, finding.note or text, place))
    elif result.outcome == "present":
        entries.append(("pass", f"No missing {what} found.", _locations(checker)))
    elif result.outcome == "not-applicable":
        text = f"Not checked: {spec.title} does not cover {checker.sbom_spec} SBOMs."
        entries.append(("notApplicable", text, _locations(checker)))
    return [
        {
            "ruleId": result.rule_id,
            "kind": kind,
            "level": level,
            "message": _message(text),
            "locations": place,
        }
        for kind, text, place in entries
    ]


# ---- Log ------------------------------------------------------------------


def _driver() -> dict[str, Any]:
    """
    Describe the tool (§3.19 "toolComponent object").

    Returns:
        dict[str, Any]: The driver, with the rules that every checker has.
    """
    try:
        tool_version = version(_TOOL_NAME)
    except PackageNotFoundError:
        tool_version = "0.0.0"
    return {
        "name": _TOOL_NAME,
        "version": tool_version,
        "informationUri": _TOOL_URI,
        "notifications": [
            {
                "id": _PARSING_ERROR,
                "shortDescription": _message("The SBOM could not be parsed."),
            }
        ],
        "rules": [
            {
                "id": rule_id,
                "name": name,
                "shortDescription": _message(text),
                "defaultConfiguration": {"level": level},
            }
            for rule_id, (name, level, text) in _DOCUMENT_RULES.items()
        ],
    }


def _invocation(checker: BaseChecker) -> dict[str, Any]:
    """
    Describe the run of the tool (§3.20 "invocation object").

    Args:
        checker: The checker.

    Returns:
        dict[str, Any]: The invocation. It is not successful if the SBOM was
            not parsed, and then has a notification for each distinct error.
    """
    errors: list[str] = []
    if not checker.doc:
        errors = checker.parsing_errors or ["The SBOM could not be read."]
    return {
        "executionSuccessful": bool(checker.doc),
        "toolExecutionNotifications": [
            {
                "descriptor": {"id": _PARSING_ERROR, "index": 0},
                "level": "error",
                "message": _message(error),
            }
            for error in dict.fromkeys(errors)
        ],
    }


def report_sarif(
    checker: BaseChecker,
    spec: Spec | None = None,
    rule_results: Mapping[str, RuleResult] | None = None,
    embed_sbom: bool = False,
) -> dict[str, Any]:
    """
    Build a SARIF 2.1.0 log (§3.13 "sarifLog object").

    The same SBOM always gives the same log.

    Args:
        checker: The checker with results to report.
        spec: The standard that the checker evaluates, if it is rule-based.
        rule_results: Rule id to its result, for every rule of ``spec``.
        embed_sbom: Whether to include the contents of the SBOM file
            (§3.24.8 "contents property").

    Returns:
        dict[str, Any]: The log, with JSON types only.
    """
    outcomes = rule_results or {}
    driver = _driver()
    results: list[dict[str, Any]] = []
    properties: dict[str, Any] = {
        "conformant": checker.compliant,
        "complianceStandard": checker.compliance_standard,
        "sbomSpec": checker.sbom_spec,
        "sbomName": checker.sbom_name or "",
        "componentsEvaluated": checker.components_evaluated,
    }
    run: dict[str, Any] = {
        "tool": {"driver": driver},
        "invocations": [_invocation(checker)],
        "columnKind": "unicodeCodePoints",
        "results": results,
        "properties": properties,
    }
    if checker.file:
        run["artifacts"] = [_artifact(checker, embed_sbom)]
    if checker.doc:
        results += _document_results(checker)
    if spec is not None:
        properties["maturityTarget"] = _maturity(checker)
        properties["ruleOutcomes"] = {k: v.outcome for k, v in outcomes.items()}
        for rule in spec.emitted_rules():
            result = outcomes[spec.rule_id(rule)]
            checked = result.outcome != "out-of-scope"
            driver["rules"].append(_descriptor(spec, rule, checked))
            if checker.doc:
                results += _rule_results(checker, spec, rule, result)
        if spec.taxonomies.category:  # §3.14.8 "taxonomies property"
            run["taxonomies"] = [_taxonomy(spec)]
            driver["supportedTaxonomies"] = [_taxonomy_ref(spec)]
    rule_index = {rule["id"]: i for i, rule in enumerate(driver["rules"])}
    for entry in results:
        entry["ruleIndex"] = rule_index[entry["ruleId"]]
    return {"version": _SARIF_VERSION, "$schema": _SARIF_SCHEMA, "runs": [run]}
