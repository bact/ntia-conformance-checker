# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""How the result of a rule follows from other results."""

from __future__ import annotations

from typing import TYPE_CHECKING

from .model import Finding, Outcome, RuleResult

if TYPE_CHECKING:
    from collections.abc import Sequence

    from .spec import Aggregation

# Outcomes of sub-rules that do not count for a roll-up, strongest first.
_UNCOUNTED: tuple[Outcome, ...] = ("not-applicable", "out-of-scope", "not-checked")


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
