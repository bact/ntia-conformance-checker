# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Checks that the probe of a rule fits the rule and the spec."""

from __future__ import annotations

from typing import TYPE_CHECKING, get_args

from .constants import SUPPORTED_SBOM_SPECS
from .model import NO_ASSERTION_ELEMENT_IDS
from .probes import runs_on
from .spec import Acceptance

if TYPE_CHECKING:
    from .spec import ProbeRef, Spec, SpecRule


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
        ref: The probe of a rule.

    Returns:
        str: The problem; empty if there is none. What it accepts is said of an
            element in ``NO_ASSERTION_ELEMENT_IDS``.
    """
    problem = acceptance_values_problem(ref.accept_with_advisory)
    if problem or not ref.accept_with_advisory:
        return problem
    if ref.params.get("attribute") not in NO_ASSERTION_ELEMENT_IDS:
        problem = (
            f"accept_with_advisory needs a probe of an attribute in "
            f"{sorted(NO_ASSERTION_ELEMENT_IDS)!r}; got {ref.name!r}"
        )
    return problem


def _sbom_spec_problem(spec: Spec, rule: SpecRule) -> str:
    """
    Find an SBOM specification that a rule is checked on with a probe that does
    not read it.

    Args:
        spec: The spec of the rule.
        rule: A rule of the spec.

    Returns:
        str: The problem; empty if there is none, or the rule is not active.
    """
    if rule.status != "active":
        return ""
    for sbom_spec in filter(spec.covers_sbom_spec, sorted(SUPPORTED_SBOM_SPECS)):
        ref = rule.probe
        if ref and not runs_on(ref.name, sbom_spec):
            return (
                f"probe {ref.name!r} reads SPDX 3 only, but would run on "
                f"{sbom_spec!r}; set sbom_specs to ['spdx3']"
            )
    return ""


def probe_problem(spec: Spec, rule: SpecRule) -> str:
    """
    Find what is wrong with the probe of a rule.

    Args:
        spec: The spec of the rule.
        rule: A rule of the spec.

    Returns:
        str: The first problem; empty if there is none. A probe with
            ``accept_with_advisory`` fits :func:`_acceptance_problem`. A probe
            that reads SPDX 3 only does not run on another specification.
    """
    if rule.probe is None:
        return ""
    return _acceptance_problem(rule.probe) or _sbom_spec_problem(spec, rule)
