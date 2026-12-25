# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Checks that the probe of a rule, and its overrides, fit the rule and the spec."""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING, get_args

from .constants import SUPPORTED_SBOM_SPECS
from .model import NO_ASSERTION_ELEMENT_IDS
from .probes import check_params, lookup, runs_on
from .spdx3_utils import SPDX3_KIND_CLASSES
from .spec import Acceptance

if TYPE_CHECKING:
    from .spec import ProbeRef, Spec, SpecRule


def _kinds_text(ref: ProbeRef) -> str:
    """Name what a probe is about: the document, or the kinds of component."""
    return ", ".join(map(repr, sorted(ref.component_kinds) or ["document"]))


def _unshared_attributes(rule: SpecRule, sbom_spec: str) -> set[str]:
    """
    Get the elements that a rule reads without sharing its result for them.

    Args:
        rule: A rule of a spec.
        sbom_spec: An SBOM specification.

    Returns:
        set[str]: Each ``attribute`` that the probe for ``sbom_spec`` reads in a
            ``require_any`` or as an override; that of the rule's own ``probe``
            is not one, as its result is what the reports show.
    """
    probe = rule.probe_for(sbom_spec)
    if probe is None or (probe is rule.probe and "attribute" in probe.params):
        return set()
    return {
        str(ref.params["attribute"])
        for ref in probe.alternatives
        if "attribute" in ref.params
    }


def _other_reader_problem(
    spec: Spec, rule: SpecRule, probe: ProbeRef, sbom_spec: str
) -> str:
    """
    Find a rule that would not agree with an override on what an element has.

    Args:
        spec: The spec of the rule.
        rule: A rule of the spec.
        probe: Its ``probe``, which has an override for ``sbom_spec``.
        sbom_spec: The SBOM specification of the override.

    Returns:
        str: The problem with the first other rule whose ``probe`` reads the
            same ``attribute`` with another override for ``sbom_spec``, or
            none, or that reads it on ``sbom_spec`` in a ``require_any`` or an
            override, which do not see what this override finds; empty if there
            is no such rule, or ``probe`` reads no ``attribute``.
    """
    attribute = probe.params.get("attribute")
    override = probe.overrides[sbom_spec]
    for other in spec.rules:
        if attribute is None or other is rule or other.probe is None:
            continue
        if attribute in _unshared_attributes(other, sbom_spec):
            return (
                f"rule {other.slug!r} reads {attribute!r} in a require_any probe or "
                f"an override, which does not see what the override for "
                f"{sbom_spec!r} finds"
            )
        reads = other.probe.params.get("attribute")
        if reads == attribute and other.probe.overrides.get(sbom_spec) != override:
            return (
                f"rule {other.slug!r} reads {attribute!r} too, with another "
                f"override for {sbom_spec!r} or none; reports show one result for "
                f"an element"
            )
    return ""


def _override_problem(
    spec: Spec, rule: SpecRule, probe: ProbeRef, sbom_spec: str
) -> str:
    """
    Find what is wrong with one override of the probe of a rule.

    Args:
        spec: The spec of the rule.
        rule: A rule of the spec.
        probe: Its ``probe``, which has an override for ``sbom_spec``.
        sbom_spec: The SBOM specification of the override.

    Returns:
        str: The problem; empty if there is none.
    """
    override = probe.overrides[sbom_spec]
    kinds = [_kinds_text(ref) for ref in (override, probe)]
    others = set(spec.sbom_specs or SUPPORTED_SBOM_SPECS) - {sbom_spec}
    what = f"the override for {sbom_spec!r}"
    problem = ""
    if sbom_spec not in SUPPORTED_SBOM_SPECS:
        problem = (
            f"{what} is for no SBOM specification; "
            f"use one of {sorted(SUPPORTED_SBOM_SPECS)!r}"
        )
    elif override.overrides:
        problem = f"{what} cannot have overrides"
    elif rule.status != "active":
        problem = f"the rule is not active, so {what} never runs"
    elif sbom_spec in rule.not_checked_on:
        problem = f"the rule is not checked on {sbom_spec!r}, so {what} never runs"
    elif not spec.covers_sbom_spec(sbom_spec) or not others:
        problem = (
            f"{what} needs a spec that is checked on {sbom_spec!r} and on another "
            f"SBOM specification; sbom_specs is {list(spec.sbom_specs)!r}"
        )
    elif override == replace(probe, overrides={}):
        problem = f"{what} is the same as the probe"
    elif kinds[0] != kinds[1]:
        problem = f"{what} is about {kinds[0]}, but the probe is about {kinds[1]}"
    else:
        problem = _other_reader_problem(spec, rule, probe, sbom_spec)
    return problem


def acceptance_values_problem(values: object) -> str:
    """
    Find what is wrong with the value of an ``accept_with_advisory``.

    Args:
        values: The value.

    Returns:
        str: The problem; empty if it is a list, or tuple, of distinct
            :data:`~.spec.Acceptance` values.
    """
    allowed = get_args(Acceptance)
    if (
        isinstance(values, (list, tuple))
        and all(isinstance(value, str) and value in allowed for value in values)
        and len(set(values)) == len(values)
    ):
        return ""
    return (
        f"accept_with_advisory must be a list of distinct values from "
        f"{sorted(allowed)!r}; got {values!r}"
    )


def _acceptance_problem(ref: ProbeRef) -> str:
    """
    Find what is wrong with the ``accept_with_advisory`` of a probe.

    Args:
        ref: The probe of a rule, or an override of it.

    Returns:
        str: The problem; empty if there is none. What it accepts is a value of
            an SPDX 3 property, or the other end of a relationship, that the
            probe reads; "no assertion" is accepted of a component, or for an
            element in ``NO_ASSERTION_ELEMENT_IDS``.
    """
    problem = acceptance_values_problem(ref.accept_with_advisory)
    if problem or not ref.accept_with_advisory:
        return problem
    try:
        lookup(ref.name)
        check_params(ref.name, ref.params)
    except (KeyError, ValueError) as err:  # No such probe, or bad values.
        return f"probe {ref.name!r}: {err.args[0]}"
    own = {str(ref.params.get("attribute"))}
    attributes = ref.attributes if ref.component_kinds else own
    told = bool(attributes) and attributes <= NO_ASSERTION_ELEMENT_IDS
    if not any(ref.sources) and told:
        if "imported" in ref.accept_with_advisory:
            problem = "accept_with_advisory: only no_assertion fits this attribute"
    elif not any(ref.sources):
        problem = (
            f"accept_with_advisory needs a probe of SPDX 3 properties, of the "
            f"relationships from a component, or of an attribute in "
            f"{sorted(NO_ASSERTION_ELEMENT_IDS)!r}; got {ref.name!r}"
        )
    elif "no_assertion" in ref.accept_with_advisory and not ref.component_kinds:
        problem = "accept_with_advisory: no_assertion needs a probe of components"
    return problem


def _reading(probe: ProbeRef) -> tuple[object, ...]:
    """Get what decides, besides the ``attribute``, what a probe finds: its other
    params, and, if it is about components, what it accepts."""
    params = {k: v for k, v in probe.params.items() if k not in ("attribute", "kind")}
    types = params.get("agent_types")
    if isinstance(types, (list, tuple)):  # Their order says nothing
        params["agent_types"] = sorted(types, key=str)
    return params, probe.component_kinds and set(probe.accept_with_advisory)


def _other_kind_problem(spec: Spec, rule: SpecRule, probe: ProbeRef) -> str:
    """
    Find a rule that reads the same element in another way.

    Args:
        spec: The spec of the rule.
        rule: A rule of the spec.
        probe: Its ``probe``.

    Returns:
        str: The problem with the first other rule whose ``probe`` reads the
            same ``attribute`` of another kind of component, with other params
            or with another ``accept_with_advisory``; empty if there is none, or
            ``probe`` reads no ``attribute``.
    """
    attribute, kinds = probe.params.get("attribute"), probe.component_kinds
    for other in spec.rules:
        if attribute is None or other is rule or other.probe is None:
            continue
        reads = other.probe.params.get("attribute")
        if reads == attribute and other.probe.component_kinds != kinds:
            return (
                f"rule {other.slug!r} reads {attribute!r} too, of kind "
                f"{_kinds_text(other.probe)}, not {_kinds_text(probe)}; "
                f"reports show one result for an element"
            )
        if reads == attribute and _reading(other.probe) != _reading(probe):
            return (
                f"rule {other.slug!r} reads {attribute!r} too, with other params or "
                f"another accept_with_advisory; reports show one result for an "
                f"element"
            )
    return ""


def _sbom_spec_problem(spec: Spec, rule: SpecRule) -> str:
    """
    Find an SBOM specification that a rule is checked on with a probe that does
    not read it.

    Args:
        spec: The spec of the rule.
        rule: A rule of the spec.

    Returns:
        str: The problem, also that ``not_checked_on`` lists every specification
            of the spec; empty if there is none, or the rule is not active.
    """
    if rule.status != "active":
        return ""
    covered = set(filter(spec.covers_sbom_spec, SUPPORTED_SBOM_SPECS))
    checked = covered - set(rule.not_checked_on)
    if not checked:
        return "not_checked_on leaves nothing to check; set status to catalogue-only"
    for sbom_spec in sorted(checked):
        probe = rule.probe_for(sbom_spec)
        for ref in probe.alternatives if probe else ():
            if not runs_on(ref.name, sbom_spec):
                return (
                    f"probe {ref.name!r} reads SPDX 3 only, but would run on "
                    f"{sbom_spec!r}; set sbom_specs to ['spdx3'], use it in an "
                    f"override for 'spdx3' only, or list {sbom_spec!r} in "
                    f"not_checked_on"
                )
    return ""


def _kind_problem(spec: Spec, ref: ProbeRef) -> str:
    """
    Find a kind that there is not.

    Args:
        spec: The spec of the rule.
        ref: The probe of a rule, or an override of it.

    Returns:
        str: The problem; empty if the adapter or the spec says what each kind is
            that the probe is about.
    """
    known = {*SPDX3_KIND_CLASSES, *(kind.name for kind in spec.kinds)}
    unknown = [kind for kind in ref.component_kinds if kind not in known]
    if unknown:
        return (
            f"probe {ref.name!r}: kind must be one of {sorted(known)!r}; "
            f"got {unknown[0]!r}"
        )
    return ""


def probe_problem(spec: Spec, rule: SpecRule) -> str:
    """
    Find what is wrong with the probe of a rule, and with its overrides.

    Args:
        spec: The spec of the rule.
        rule: A rule of the spec.

    Returns:
        str: The first problem; empty if there is none. An override is for an
            SBOM specification that the spec is checked on, next to another;
            it has no overrides, runs (the rule is active), differs from the
            probe and is about what the probe is about. Reports show one
            result for an element, so the rules whose ``probe`` reads the same
            ``attribute`` have the same override for a specification and are
            about the same kind of component, with the same params and
            ``accept_with_advisory``, and no ``require_any`` or
            override that runs on it reads the ``attribute``. A probe with
            ``accept_with_advisory`` fits :func:`_acceptance_problem`. The kinds
            that a probe is about are defined. A probe that reads SPDX 3 only does
            not run on another specification.
    """
    if rule.probe is None:
        return ""
    for ref in (rule.probe, *rule.probe.overrides.values()):
        problem = _kind_problem(spec, ref) or _acceptance_problem(ref)
        if problem:
            return problem
    problem = _other_kind_problem(spec, rule, rule.probe)
    if problem:
        return problem
    for sbom_spec in rule.probe.overrides:
        problem = _override_problem(spec, rule, rule.probe, sbom_spec)
        if problem:
            return problem
    return _sbom_spec_problem(spec, rule)
