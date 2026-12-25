# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Checks that the probe of a rule fits the rule and the spec."""

from __future__ import annotations

from typing import TYPE_CHECKING, get_args

from .model import NO_ASSERTION_ELEMENT_IDS
from .spec import Acceptance

if TYPE_CHECKING:
    from .spec import ProbeRef, SpecRule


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


def probe_problem(rule: SpecRule) -> str:
    """
    Find what is wrong with the probe of a rule.

    Args:
        rule: A rule of the spec.

    Returns:
        str: The problem; empty if there is none. A probe with
            ``accept_with_advisory`` fits :func:`_acceptance_problem`.
    """
    if rule.probe is None:
        return ""
    return _acceptance_problem(rule.probe)
