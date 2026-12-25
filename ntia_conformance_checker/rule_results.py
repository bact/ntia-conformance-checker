# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""How the results of rules relate to each other, to elements and to report keys."""

from __future__ import annotations

from typing import TYPE_CHECKING

from .model import Finding, Outcome, RuleResult
from .spdx3_utils import SPDX3_KIND_CLASSES

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

    from .adapters.adapter_interface import SbomAdapter
    from .spec import Aggregation, Spec, SpecKind, SpecRule

# Outcomes of sub-rules that do not count for a roll-up, strongest first.
_UNCOUNTED: tuple[Outcome, ...] = ("not-applicable", "out-of-scope", "not-checked")


# Kinds of component that a system can be as well, as the reports name them.
ROOT_KINDS = {"ai_model": "an AI model", "dataset": "a dataset"}

# Keys of the JSON report of every checker, each with the element that it is about.
JSON_KEY_ELEMENTS = {
    "componentNames": "name",
    "componentVersions": "version",
    "componentIdentifiers": "unique_identifier",
    "componentSuppliers": "supplier",
    "componentConcludedLicenses": "concluded_license",
    "componentCopyrightTexts": "copyright_notice",
}


def element_id_of(rule: SpecRule) -> str:
    """
    Get the element that a rule checks.

    Args:
        rule: The rule.

    Returns:
        str: The element id that the rule's probe reads, or the rule's own
            ``element_id`` if the probe does not take an ``attribute``.
    """
    attribute = rule.probe.params.get("attribute") if rule.probe else None
    return str(attribute or rule.element_id)


def unread_json_keys(spec: Spec, sbom_spec: str) -> set[str]:
    """
    Get the keys of the JSON report about components that no rule reads.

    Args:
        spec: The spec.
        sbom_spec: The specification of the SBOM.

    Returns:
        set[str]: The keys of ``JSON_KEY_ELEMENTS`` whose element no active rule
            checks on ``sbom_spec``.
    """
    rules = (r for r in spec.active_rules() if spec.is_checked_on(r, sbom_spec))
    read = {element_id_of(rule) for rule in rules}
    return {key for key, element in JSON_KEY_ELEMENTS.items() if element not in read}


def rule_relations(spec: Spec) -> dict[str, dict[str, str]]:
    """
    Get how the rules of a spec relate to their sub-rules, for the JSON report.

    Args:
        spec: The spec.

    Returns:
        dict[str, dict[str, str]]: Rule id to the id of its rule in ``parent``,
            if it is a sub-rule, and its ``aggregation``, if it has one.
    """
    relations: dict[str, dict[str, str]] = {}
    for rule in spec.rules:
        relation: dict[str, str] = {}
        if parent := spec.parent_rule(rule):
            relation["parent"] = spec.rule_id(parent)
        if rule.aggregation:
            relation["aggregation"] = rule.aggregation
        relations[spec.rule_id(rule)] = relation
    return relations


def roll_up_result(
    rule_id: str, aggregation: Aggregation, subs: Sequence[RuleResult]
) -> RuleResult:
    """
    Derive the result of a roll-up from its sub-rules.

    Sub-rules that are ``not-applicable``, ``out-of-scope`` or
    ``not-checked`` do not count. If there is no other, the roll-up takes
    the first of these outcomes that a sub-rule has.

    Args:
        rule_id: The id of the roll-up.
        aggregation: Its aggregation, ``any-of`` or ``all-of``.
        subs: The results of its sub-rules.

    Returns:
        RuleResult: The outcome of the roll-up. Its findings are the
            components that every counted sub-rule (``any-of``), or at
            least one (``all-of``), finds; a finding about the document
            stands for every component.
    """
    counted = [
        {finding.component_id: finding for finding in sub.findings}
        for sub in subs
        if sub.outcome in ("present", "missing")
    ]
    if not counted:
        outcomes = {sub.outcome for sub in subs}
        for uncounted in _UNCOUNTED:
            if uncounted in outcomes:
                return RuleResult(rule_id=rule_id, outcome=uncounted)
        return RuleResult(rule_id=rule_id, outcome="not-checked")
    merged: dict[str, Finding] = {}
    for found in counted:
        for key, finding in found.items():
            merged.setdefault(key, finding)
    findings = tuple(
        finding
        for key, finding in merged.items()
        if aggregation == "all-of"
        or all(key in found or "document" in found for found in counted)
    )
    return RuleResult(
        rule_id=rule_id,
        outcome="missing" if findings else "present",
        findings=findings,
    )


def root_of_another_kind_note(kind: str, name: str, elements: str) -> str:
    """
    Say that a root that is the system is a component of another kind too.

    Args:
        kind: The other kind, a key of ``ROOT_KINDS``.
        name: The name of the root, or its SPDX ID.
        elements: The elements of the rules about the system, joined.

    Returns:
        str: The advisory message.
    """
    return (
        f"Advisory: {name!r}, a root of the SBOM, is read as {ROOT_KINDS[kind]}. "
        "This tool reads it as the system as well, so the rules about the system "
        f"were evaluated on it too: {elements}. This is the reading of this tool; "
        "it is not taken from the standard."
    )


def no_system_note(kinds: Iterable[SpecKind]) -> str:
    """
    Say why an SBOM has no system, also called the primary component.

    Args:
        kinds: The kinds that the spec defines (:attr:`~.spec.Spec.kinds`).

    Returns:
        str: That no root is a package, or which root the spec reads as the
            system, if it says so.
    """
    defined = next((kind for kind in kinds if kind.name == "system"), None)
    if defined is None:
        return "No root element of the SBOM is a package."
    note = (
        "The SBOM states no system: a system is a root element of type "
        f"{' or '.join(defined.types)}, or of a subclass"
    )
    if defined.not_types:
        note += f", but not of type {' or '.join(defined.not_types)}"
    return f"{note}."


def no_component_finding(spec: Spec, adapter: SbomAdapter, kind: str) -> Finding | None:
    """
    Explain why no component of a kind was evaluated, if that is a defect.

    Args:
        spec: The spec.
        adapter: The adapter of the SBOM.
        kind: A kind of component that no reachable component has.

    Returns:
        Finding | None: What is wrong, as an SBOM states a system, and
            a component must be reachable from the root to be checked. None
            if every root package is one that the spec does not read as the
            system, if the SBOM has no component of the kind and the
            spec does not require one (:attr:`~.spec.Spec.required_kinds`), or if
            the spec adds the kind: it tells some components from the others, and
            an SBOM need not have any.
    """
    if kind not in SPDX3_KIND_CLASSES:
        return None
    if kind == "system" and adapter.has_only_excluded_roots(kind):
        return None
    if kind == "system":
        note = no_system_note(spec.kinds)
    elif adapter.get_components_of_kind(kind, reachable_ids=None):
        note = f"No component of kind {kind!r} is reachable from the SBOM root."
    elif kind in spec.required_kinds:
        note = f"The SBOM has no component of kind {kind!r}."
    else:
        return None
    return Finding(component_id="document", note=note)


def others_advisories(
    kinds: Iterable[SpecKind], adapter: SbomAdapter, reachable_ids: set[str]
) -> list[str]:
    """
    Say which components are not of a kind, for the kinds that ask for it.

    Args:
        kinds: Kinds that the spec defines.
        adapter: The adapter of the SBOM.
        reachable_ids: IDs of the components that were checked.

    Returns:
        list[str]: The advisory message of each kind that has an
            :attr:`~.spec.SpecKind.others_advisory` and that a component is not of.
    """
    messages = []
    components = adapter.get_components_of_kind("component", reachable_ids)
    for kind in kinds:
        of_kind = set(adapter.get_components_of_kind(kind.name, reachable_ids))
        others = [
            name or ident for name, ident in components if (name, ident) not in of_kind
        ]
        if kind.others_advisory and others:
            messages.append(f"Advisory: {kind.others_advisory}: {', '.join(others)}")
    return messages
