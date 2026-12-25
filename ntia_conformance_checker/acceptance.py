# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""What passes a rule with an advisory message; see :data:`~.spec.Acceptance`."""

from __future__ import annotations

from copy import copy
from typing import TYPE_CHECKING

from .base_checker import _NO_ASSERTION_ATTRS
from .probes import lookup

if TYPE_CHECKING:
    from .base_checker import BaseChecker
    from .model import Finding
    from .spec import Acceptance, ProbeRef


def _failing_ids(checker: BaseChecker, ref: ProbeRef) -> set[str]:
    """Get the IDs that the findings of a probe are about."""
    return {f.component_id for f in lookup(ref.name)(checker, **ref.params)}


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
            left, and the SPDX IDs of what each acceptance let pass.
    """
    attr = _NO_ASSERTION_ATTRS.get(str(ref.params.get("attribute")))
    if attr:  # Present all the same, so in no finding
        return findings, {"no_assertion": set(getattr(checker, attr))}
    view = copy(checker)
    view.adapter = checker.adapter.without_imported()
    return findings, {"imported": _failing_ids(view, ref) - _failing_ids(checker, ref)}
