# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""What passes a rule with an advisory message; see :data:`~.spec.Acceptance`."""

from __future__ import annotations

from typing import TYPE_CHECKING

from .base_checker import _NO_ASSERTION_ATTRS

if TYPE_CHECKING:
    from .base_checker import BaseChecker
    from .model import Finding
    from .spec import Acceptance, ProbeRef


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
    attr = _NO_ASSERTION_ATTRS[str(ref.params["attribute"])]
    # Present all the same, so in no finding
    return findings, {"no_assertion": set(getattr(checker, attr))}
