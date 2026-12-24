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
  the tool, and the run failed (§3.58.1, §3.58.6). Such a run has no results.
  A checker with rules still gives their outcomes in ``run.properties``: each
  rule it would check is ``missing``, as nothing was found.
* Any other problem concerns the SBOM, so it is a result, not a notification
  (§3.58.1 "General").
"""

from __future__ import annotations

import base64
import logging
import os
import re
import uuid
from importlib.metadata import PackageNotFoundError, version
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Mapping

    from .base_checker import BaseChecker
    from .model import RuleResult
    from .spec import Spec, SpecRule

_SARIF_VERSION = "2.1.0"
_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_TOOL_NAME = "ntia-conformance-checker"
_TOOL_URI = "https://github.com/spdx/ntia-conformance-checker"

_PARSING_ERROR = "spdx.parsing-error"
_VALIDATION_MESSAGE = "spdx.validation-message"
_CONFORMANCE_MESSAGE = "spdx.conformance-message"

# URI base id of the directory of the SBOM file (§3.4.4 "uriBaseId property").
_SBOM_DIR = "SBOMDIR"

# Problems in the SBOM document that any checker can report, whatever the
# compliance standard: rule id -> (name, level, description).
_DOCUMENT_RULES: dict[str, tuple[str, str, str]] = {
    _VALIDATION_MESSAGE: (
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
    _CONFORMANCE_MESSAGE: (
        "SpdxConformanceMessage",
        "warning",
        "The compliance check has a remark on the SBOM or on the check itself.",
    ),
}


def _message(text: str) -> dict[str, str]:
    """
    Build a message object from literal text.

    Args:
        text: The text to show, which may come from the SBOM.

    Returns:
        dict[str, str]: The message, with braces doubled so that they are not
            placeholders (§3.11.5). If the text has ``](``, which every
            embedded link needs, its backslashes and square brackets are
            escaped so that none is a link; elsewhere they may appear
            unescaped (§3.11.6).
    """
    text = text.replace("{", "{{").replace("}", "}}")
    if "](" in text:
        text = re.sub(r"([\\\[\]])", r"\\\1", text)
    return {"text": text}


def _warn_of_link_syntax(run: dict[str, Any]) -> None:
    """
    Log one warning if a message of the run had link syntax.

    Args:
        run: The run. A message that :func:`_message` escaped has an escaped
            ``](``, which no other message has.
    """
    notifications = run["invocations"][0].get("toolExecutionNotifications", [])
    texts = [entry["message"]["text"] for entry in (*run["results"], *notifications)]
    count = sum(r"\](" in text for text in texts)
    if count:
        logging.warning(
            "%d message(s) that have link syntax are shown as plain text in the "
            "SARIF log.",
            count,
        )


def _folder_replacements(paths: list[str]) -> dict[str, str]:
    """
    Map the directories above the SBOM file to what a text shows for them.

    Args:
        paths: Paths of the SBOM file; the first one that has a directory
            decides what is shown for it.

    Returns:
        dict[str, str]: Directory prefix, also as ``repr()`` gives it, to its
            replacement: nothing for the directory of the file, ``../`` for
            each level above it. A directory directly under the root is
            included only if the file is in it. The path up to a ``#`` in it
            is included too, as a parser takes the rest for a fragment.
    """
    found: dict[str, str] = {}
    for path in paths:
        folder, up = os.path.dirname(path), ""
        deep = 1 if os.path.isabs(path) else -1
        while folder.strip(os.sep) and (not up or folder.count(os.sep) > deep):
            found.setdefault(folder + os.sep, up)
            folder, up = os.path.dirname(folder), up + "../"
        if "#" in os.path.dirname(path):
            found.setdefault(path.split("#", 1)[0], "")
    return {**{repr(key)[1:-1]: value for key, value in found.items()}, **found}


def _path_hider(file: str) -> Callable[[str], str]:
    """
    Make a function that hides the directory of the SBOM file.

    Args:
        file: The path of the file, as given to the checker.

    Returns:
        Callable[[str], str]: Replaces the path in a text by the file name.
            It finds the path as given, absolute, and resolved. The path
            of any other file becomes relative to the directory of the SBOM,
            as a parser resolves a relative reference in the SBOM against the
            path of the SBOM, absolute or as given without leading ``./`` and
            ``../``. Directories are also found in the escaped form that
            ``repr()`` gives in error messages.
    """
    name = os.path.basename(file)
    if not name:
        return lambda text: text
    start = r"(?<![\w./\\-])"  # Not a part of a longer path.
    patterns = []
    paths = {file, os.path.abspath(file), os.path.realpath(file)}
    for path in paths:
        if os.path.isabs(path) or path != name:
            patterns.append(rf"{start}{re.escape(path)}(?![\w/\\-])")
    pattern = re.compile("|".join(sorted(patterns, key=lambda p: (-len(p), p))))
    given = os.path.normpath(file)
    while given.startswith(os.pardir + os.sep):
        given = given[len(os.pardir + os.sep) :]
    folders = _folder_replacements(
        [os.path.abspath(file), os.path.realpath(file)]
        + ([] if os.path.isabs(given) else [given])
    )
    if not folders:
        return lambda text: pattern.sub(lambda _: name, text)
    prefixes = sorted(
        folders, key=lambda prefix: (-len(prefix), prefix.endswith(os.sep), prefix)
    )
    folder_pattern = re.compile(
        start
        + "(?:"
        + "|".join(
            re.escape(prefix) + ("" if prefix.endswith(os.sep) else "(?=#)")
            for prefix in prefixes
        )
        + ")"
    )
    return lambda text: folder_pattern.sub(
        lambda match: folders[match.group(0)], pattern.sub(lambda _: name, text)
    )


# ---- Artifact and locations -----------------------------------------------


def _artifact(checker: BaseChecker, embed_sbom: bool) -> dict[str, Any]:
    """
    Describe the SBOM file (§3.24 "artifact object").

    Args:
        checker: The checker of the file.
        embed_sbom: Whether to include the contents of the file.

    Returns:
        dict[str, Any]: The artifact. It is located by file name, relative to
            a base that the run does not resolve, so the log does not depend
            on, or disclose, the directory (§3.4.4, §3.14.14 NOTE 1). The
            contents are left out if the file cannot be read.
    """
    name = os.fsencode(os.path.basename(checker.file))
    artifact: dict[str, Any] = {
        "location": {"uri": quote(name), "uriBaseId": _SBOM_DIR},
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
        artifact = _artifact(checker, embed_sbom=False)
        location["physicalLocation"] = {
            "artifactLocation": {**artifact["location"], "index": 0}
        }
    if element_id or name:
        logical: dict[str, Any] = {"name": element_id or name, "kind": kind}
        if name:
            logical["properties"] = {"elementName": name}
        location["logicalLocations"] = [logical]
    return [location] if location else []


def _hide_path_in_locations(
    result: dict[str, Any], hide_path: Callable[[str], str]
) -> None:
    """
    Hide the directory of the SBOM file in the logical locations of a result.

    Args:
        result: The result to change.
        hide_path: Hides the directory of the SBOM file in a text.
    """
    for location in result["locations"]:
        for logical in location.get("logicalLocations", []):
            logical["name"] = hide_path(logical["name"]) or os.curdir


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
        (_VALIDATION_MESSAGE, checker.validation_messages),
        (_CONFORMANCE_MESSAGE, checker.conformance_messages),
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


def _document_level(checker: BaseChecker, rule_id: str, text: str) -> str:
    """
    Get the severity of a problem in the SBOM document (§3.27.10 "level property").

    A conformance message is a ``note``, "a minor problem or an opportunity to
    improve", if it is an advisory, as that never affects the verdict. Any
    other one is an ``error``, "a serious problem", if the SBOM is not
    conformant, as it may be the reason, and otherwise a ``warning``.

    Args:
        checker: The checker of a parsed SBOM.
        rule_id: A key of ``_DOCUMENT_RULES``.
        text: The text of the problem.

    Returns:
        str: The level; that of the rule if it is not a conformance message.
    """
    if rule_id == _CONFORMANCE_MESSAGE:
        if text.startswith("Advisory:"):
            return "note"
        if not checker.compliant:
            return "error"
    return _DOCUMENT_RULES[rule_id][1]


def _document_results(
    checker: BaseChecker, hide_path: Callable[[str], str]
) -> list[dict[str, Any]]:
    """
    Report the problems that do not depend on the rules of a standard.

    Args:
        checker: The checker of a parsed SBOM.
        hide_path: Hides the directory of the SBOM file in a text.

    Returns:
        list[dict[str, Any]]: One result per problem, sorted, as problems may
            come from unordered collections.
    """
    return [
        {
            "ruleId": rule_id,
            "kind": "fail",
            "level": _document_level(checker, rule_id, text),
            "message": _message(hide_path(text)),
            "locations": _locations(checker, element_id, kind),
        }
        for rule_id, text, element_id, kind in sorted(_document_problems(checker))
    ]


# ---- Rules and taxonomy ---------------------------------------------------


def _guid(name: str) -> str:
    """
    Derive a GUID-valued string (§3.5.3) from a name.

    Args:
        name: A name that is unique among the names used in the log.

    Returns:
        str: The GUID, always the same for the same name.
    """
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"{_TOOL_URI}#{name}"))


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
    return {"name": name, "guid": _guid(name)}


def _taxon_ref(spec: Spec, category_id: str) -> dict[str, str]:
    """
    Refer to a category within the taxonomy of a standard.

    Args:
        spec: A standard that names its category taxonomy.
        category_id: The id of the category.

    Returns:
        dict[str, str]: The id, and the GUID that a reference needs (§3.52.2
            "Constraints"); derived from the names, so it is stable.
    """
    guid = _guid(f"{spec.taxonomies.category}/{category_id}")
    return {"id": category_id, "guid": guid}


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
                **_taxon_ref(spec, category.id),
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
        taxon = _taxon_ref(spec, rule.spec_category)
        target = {**taxon, "toolComponent": _taxonomy_ref(spec)}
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
    checker: BaseChecker,
    spec: Spec,
    rule: SpecRule,
    result: RuleResult,
    hide_path: Callable[[str], str],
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
        hide_path: Hides the directory of the SBOM file in a text.

    Returns:
        list[dict[str, Any]]: One result per finding if ``missing``, one if
            ``present`` or ``not-applicable``, none if ``out-of-scope`` or
            ``not-checked``.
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
            "message": _message(hide_path(text)),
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


def _invocation(
    checker: BaseChecker, hide_path: Callable[[str], str]
) -> dict[str, Any]:
    """
    Describe the run of the tool (§3.20 "invocation object").

    Args:
        checker: The checker.
        hide_path: Hides the directory of the SBOM file in a text.

    Returns:
        dict[str, Any]: The invocation. It is not successful if the SBOM was
            not parsed, and then has a notification for each distinct error.
            If the user skipped validation, it disables that rule for the run
            (§3.20.5 "ruleConfigurationOverrides property", §3.50.2 "enabled
            property"); by default the rule is enabled.
    """
    errors: list[str] = []
    if not checker.doc:
        errors = checker.parsing_errors or ["The SBOM could not be read."]
    invocation: dict[str, Any] = {
        "executionSuccessful": bool(checker.doc),
        "toolExecutionNotifications": [
            {
                "descriptor": {"id": _PARSING_ERROR, "index": 0},
                "level": "error",
                "message": _message(error),
            }
            for error in dict.fromkeys(map(hide_path, errors))
        ],
    }
    if not checker.validate:
        index = list(_DOCUMENT_RULES).index(_VALIDATION_MESSAGE)
        invocation["ruleConfigurationOverrides"] = [
            {
                "descriptor": {"id": _VALIDATION_MESSAGE, "index": index},
                "configuration": {"enabled": False},
            }
        ]
    return invocation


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
    hide_path = _path_hider(checker.file)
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
        "invocations": [_invocation(checker, hide_path)],
        "columnKind": "unicodeCodePoints",
        "results": results,
        "properties": properties,
    }
    if checker.file:
        run["artifacts"] = [_artifact(checker, embed_sbom)]
        # §3.14.14: an absolute URI may be omitted.
        run["originalUriBaseIds"] = {
            _SBOM_DIR: {"description": _message("The directory of the SBOM file.")}
        }
    if checker.doc:
        results += _document_results(checker, hide_path)
    if spec is not None:
        properties["maturityTarget"] = checker.maturity
        properties["ruleOutcomes"] = {k: v.outcome for k, v in outcomes.items()}
        for rule in spec.emitted_rules():
            result = outcomes[spec.rule_id(rule)]
            checked = result.outcome not in ("out-of-scope", "not-checked")
            driver["rules"].append(_descriptor(spec, rule, checked))
            if checker.doc:
                results += _rule_results(checker, spec, rule, result, hide_path)
        if spec.taxonomies.category:  # §3.14.8 "taxonomies property"
            run["taxonomies"] = [_taxonomy(spec)]
            driver["supportedTaxonomies"] = [_taxonomy_ref(spec)]
    rule_index = {rule["id"]: i for i, rule in enumerate(driver["rules"])}
    for entry in results:
        entry["ruleIndex"] = rule_index[entry["ruleId"]]
        _hide_path_in_locations(entry, hide_path)
    _warn_of_link_syntax(run)
    return {"version": _SARIF_VERSION, "$schema": _SARIF_SCHEMA, "runs": [run]}
