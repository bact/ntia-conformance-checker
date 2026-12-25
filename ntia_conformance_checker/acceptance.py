# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""What passes a rule with an advisory message; see :data:`~.spec.Acceptance`.

A probe about several kinds of component is met by any one of them, so what it
accepts is told kind by kind (:attr:`~.spec.ProbeRef.by_kind`).
"""

from __future__ import annotations

from copy import copy
from typing import TYPE_CHECKING

from .base_checker import _NO_ASSERTION_ATTRS
from .model import NO_ASSERTION_ELEMENT_IDS
from .probes import lookup

if TYPE_CHECKING:
    from .base_checker import BaseChecker
    from .model import Finding
    from .spec import Acceptance, ProbeRef


def _failing_ids(checker: BaseChecker, ref: ProbeRef) -> set[str]:
    """Get the IDs that the findings of a probe are about."""
    return {f.component_id for f in lookup(ref.name)(checker, **ref.params)}


def _ids_with_no_assertion(checker: BaseChecker, ref: ProbeRef) -> set[str]:
    """Get the IDs of the components that state "no assertion" for what a probe
    reads."""
    adapter = checker.adapter
    stated: set[str] = set()
    if any(ref.sources):
        stated |= adapter.get_ids_with_no_assertion(*ref.sources)
    for attribute in ref.attributes & NO_ASSERTION_ELEMENT_IDS:
        stated |= adapter.get_ids_with_no_assertion_for(attribute)
    return stated


def accept(
    checker: BaseChecker, ref: ProbeRef, findings: list[Finding]
) -> tuple[list[Finding], dict[Acceptance, set[str]]]:
    """
    Accept what ``accept_with_advisory`` of a probe lists.

    Args:
        checker: The checker of a parsed SBOM.
        ref: The probe that ran.
        findings: What it found.

    Returns:
        tuple[list[Finding], dict[Acceptance, set[str]]]: The findings that are
            left, and the SPDX IDs of what each acceptance let pass. If one of
            several kinds meets the rule, no finding is left and the IDs are
            those of that kind; of several such kinds, one that needs no
            advisory comes first, then one that needs none for "no assertion".
    """
    attr = _NO_ASSERTION_ATTRS.get(str(ref.params.get("attribute")))
    if attr:  # Present all the same, so in no finding
        return findings, {"no_assertion": set(getattr(checker, attr))}
    parts = ref.by_kind
    if len(parts) > 1:  # A kind without components does not meet the rule
        parts = tuple(p for p in parts if checker.has_components(*p.component_kinds))
    left: set[str] = set()
    accepted: dict[Acceptance, set[str]] = {"no_assertion": set(), "imported": set()}
    met: list[dict[Acceptance, set[str]]] = []
    for part in parts:
        failing = _failing_ids(checker, part)
        ids_of: dict[Acceptance, set[str]] = {"no_assertion": set(), "imported": set()}
        if "no_assertion" in ref.accept_with_advisory:
            ids_of["no_assertion"] = failing & _ids_with_no_assertion(checker, part)
        if "imported" in ref.accept_with_advisory:
            view = copy(checker)
            view.adapter = checker.adapter.without_imported()
            ids_of["imported"] = _failing_ids(view, part) - failing
        failing -= ids_of["no_assertion"]
        if not failing:
            met.append(ids_of)
        left |= failing
        for value, ids in ids_of.items():
            accepted[value] |= ids
    if met:
        return [], min(met, key=lambda ids: [bool(found) for found in ids.values()])
    findings = [f for f in findings if f.component_id in left]
    return findings, {value: ids - left for value, ids in accepted.items()}
