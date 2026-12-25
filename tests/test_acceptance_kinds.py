# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Tests of ``accept_with_advisory`` and overrides with several kinds of component."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest

from ntia_conformance_checker import RuleBasedChecker

from .test_spdx3_probe_extensions import _any
from .test_spdx3_probes import (
    APPLICATION,
    BASE,
    CORE,
    IMPORTED,
    RULE_ID,
    _add,
    _check,
    _failing,
    _link,
    _set,
    _spec,
)

if TYPE_CHECKING:
    from pathlib import Path

    from ntia_conformance_checker.spec import Acceptance

    from .test_spdx3_probes import Edit

SUPPLIER = _any(
    "relationship kind: system, relationships: [availableFrom]",
    "relationship kind: ai_model, relationships: [availableFrom]",
)
BOTH: tuple[Acceptance, ...] = ("no_assertion", "imported")
_TWO_MODELS = [
    _add("ai_AIPackage", "other", name="B"),
    _link("app", "contains", "other"),
]
NOT_KNOWN = 'stated as not known ("no assertion")'
IMPORTED_ONLY = "given only by an element that the SBOM imports"
_NAMES = {"app": "App", "model": "Model", "other": "B"}


def _no_suppliers(graph: list[dict[str, Any]]) -> None:
    """Remove the supplier of every component."""
    for element in graph:
        element.pop("suppliedBy", None)


def _supplied(**suppliers: str) -> list[Edit]:
    """Make each component available from an agent of the SBOM (``agent``), one that
    it imports (``imported``) or no assertion (``unknown``)."""
    iris = {"agent": BASE + "maker", "imported": BASE + "imported"}
    values = {k: iris.get(v, CORE + "NoAssertionElement") for k, v in suppliers.items()}
    edits = [_link(k, "availableFrom", v) for k, v in values.items()]
    return [_add("Organization", "maker", name="M"), *IMPORTED, *edits]


def _accepting(  # pylint: disable=too-many-arguments
    tmp_path: Path,
    params: str,
    accept: tuple[Acceptance, ...],
    *edits: Edit,
    probe: str = "any",
) -> RuleBasedChecker:
    """Check the AI fixture, with edits, against a rule that accepts something."""
    file = _check(tmp_path, probe, params, *edits).file
    keys = f"accept_with_advisory: [{', '.join(accept)}]"
    spec = _spec(tmp_path, probe, params, keys=keys)
    return RuleBasedChecker(file, compliance=spec, sbom_spec="spdx3")


def _messages(checker: RuleBasedChecker) -> list[str]:
    """The conformance messages."""
    return [m.validation_message for m in checker.conformance_messages]


@pytest.mark.parametrize(
    ("accept", "edits", "failing", "advisories"),
    [
        (BOTH, [], ["app", "model"], []),
        # One kind is accepted, and the other one is not listed
        (BOTH, _supplied(app="unknown"), [], [(NOT_KNOWN, "app")]),
        (BOTH, _supplied(model="unknown"), [], [(NOT_KNOWN, "model")]),
        (BOTH, _supplied(model="imported"), [], [(IMPORTED_ONLY, "model")]),
        # Without the acceptance: missing, or present without an advisory
        (("imported",), _supplied(app="unknown"), ["app", "model"], []),
        (("no_assertion",), _supplied(app="imported"), [], []),
        # The kind that needs no advisory, else the one that says more
        (BOTH, _supplied(app="agent", model="unknown"), [], []),
        (BOTH, _supplied(app="agent", model="imported"), [], []),
        (
            BOTH,
            _supplied(app="unknown", model="imported"),
            [],
            [(IMPORTED_ONLY, "model")],
        ),
        # Every component of the kind must pass or be accepted
        (
            BOTH,
            [*_TWO_MODELS, *_supplied(model="unknown", other="imported")],
            [],
            [(NOT_KNOWN, "model"), (IMPORTED_ONLY, "other")],
        ),
        (
            BOTH,
            [*_TWO_MODELS, *_supplied(model="unknown")],
            ["app", "other"],
            [(NOT_KNOWN, "model")],
        ),
        # A model as the root is of both kinds; a kind without a component is not met
        (
            BOTH,
            [_set("sbom", rootElement=[BASE + "model"]), *_supplied(model="unknown")],
            [],
            [(NOT_KNOWN, "model")],
        ),
        (BOTH, APPLICATION, ["app"], []),
    ],
)
def test_acceptance_of_several_kinds(
    tmp_path: Path,
    accept: tuple[Acceptance, ...],
    edits: list[Edit],
    failing: list[str],
    advisories: list[tuple[str, str]],
) -> None:
    """The messages are about the components of the kind that meets the rule."""
    checker = _accepting(tmp_path, SUPPLIER, accept, _no_suppliers, *edits)
    assert sorted(_failing(checker)) == sorted(failing)
    assert checker.compliant is (not failing)
    messages = [m for m in _messages(checker) if "a root of the SBOM" not in m]
    assert len(messages) == len(advisories)
    for message, (text, component) in zip(messages, advisories):
        assert text in message and RULE_ID in message
        assert message.endswith(f": {_NAMES[component]}.")


def test_component_of_two_kinds_is_accepted_or_missing(tmp_path: Path) -> None:
    """No message says that a component is accepted for one kind if it is missing
    something as another kind."""
    params = _any(
        "relationship kind: system, relationships: [availableFrom]",
        "property kind: ai_model, properties: [comment]",
    )
    roots = _set("sbom", rootElement=[BASE + "app", BASE + "model"])
    edits = [_no_suppliers, roots, *_supplied(model="unknown")]
    checker = _accepting(tmp_path, params, BOTH, *edits)
    assert sorted(_failing(checker)) == ["app", "model"]
    assert not any(NOT_KNOWN in m for m in _messages(checker))
