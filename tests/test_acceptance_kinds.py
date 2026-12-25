# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Tests of ``accept_with_advisory`` and overrides with several kinds of component."""

from __future__ import annotations

import json
from dataclasses import replace
from typing import TYPE_CHECKING, Any

import pytest

from ntia_conformance_checker import RuleBasedChecker
from ntia_conformance_checker.spec import SpecKind
from ntia_conformance_checker.spec_loader import SpecLoadError

from .test_spdx3_probe_extensions import _any
from .test_spdx3_probes import (
    APPLICATION,
    BASE,
    CORE,
    IMPORTED,
    RULE_ID,
    SPDX2,
    _add,
    _check,
    _failing,
    _link,
    _set,
    _spec,
)

if TYPE_CHECKING:
    from pathlib import Path

    from ntia_conformance_checker.spec import Acceptance, Spec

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
NO_DATASET = (
    SpecKind(
        name="system",
        root=True,
        types=("software_Package",),
        not_types=("dataset_DatasetPackage",),
    ),
)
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
    kinds: tuple[SpecKind, ...] = (),
) -> RuleBasedChecker:
    """Check the AI fixture, with edits, against a rule that accepts something."""
    file = _check(tmp_path, probe, params, *edits).file
    keys = f"accept_with_advisory: [{', '.join(accept)}]"
    spec = replace(_spec(tmp_path, probe, params, keys=keys), kinds=kinds)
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


def test_acceptance_with_a_defined_system(tmp_path: Path) -> None:
    """A root that the spec does not read as the system is in no message."""
    roots = _set("sbom", rootElement=[BASE + "app", BASE + "dataset"])
    edits = [_no_suppliers, roots, *_supplied(app="agent", dataset="imported")]
    params = "kind: system, relationships: [availableFrom]"
    for kinds, advised in (((), True), (NO_DATASET, False)):
        checker = _accepting(
            tmp_path, params, BOTH, *edits, probe="relationship", kinds=kinds
        )
        assert not _failing(checker)
        found = [m for m in _messages(checker) if IMPORTED_ONLY in m]
        assert [m.endswith(": TrainingData.") for m in found] == [True] * advised


_ATTRIBUTES = _any(
    "component_attribute attribute: supplier",
    "component_attribute attribute: version, kind: system",
)
_PROPERTIES = _any(
    "relationship kind: component, relationships: [availableFrom]",
    "property kind: system, properties: [software_packageVersion]",
)
_REVERSED = _any(
    "property kind: system, properties: [software_packageVersion]",
    "relationship kind: component, relationships: [availableFrom]",
)


def _overridden(tmp_path: Path, params: str, more: str = "") -> Spec:
    """Load a rule about every component or the system, with an override."""
    override = f"spdx3: {{ name: require_any, params: {{ {params} }}{more} }}"
    return _spec(tmp_path, "any", _ATTRIBUTES, "[]", keys=override)


@pytest.mark.parametrize("override", [_PROPERTIES, _REVERSED])
def test_override_of_several_kinds(tmp_path: Path, override: str) -> None:
    """An override about the same kinds, in any order, runs on its specification."""
    file3 = _check(
        tmp_path,
        "any",
        SUPPLIER,
        _no_suppliers,
        _set("app", software_packageVersion=None),
        *_supplied(model="unknown"),
    ).file
    file2 = tmp_path / "sbom.spdx.json"
    spec = _overridden(tmp_path, override, ", accept_with_advisory: [no_assertion]")
    document = json.loads(SPDX2.read_text(encoding="utf-8"))
    outcomes = []
    for key in ("supplier", "versionInfo"):
        for package in document["packages"]:
            package.pop(key)
        file2.write_text(json.dumps(document), encoding="utf-8")
        checker = RuleBasedChecker(str(file2), compliance=spec, sbom_spec="spdx2")
        outcomes.append(checker.rule_results()[RULE_ID].outcome)
    assert outcomes == ["present", "missing"]
    checker = RuleBasedChecker(file3, compliance=spec, sbom_spec="spdx3")
    assert checker.rule_results()[RULE_ID].outcome == "missing"
    assert any(NOT_KNOWN in m for m in _messages(checker))


def test_loader_rejects_with_several_kinds(tmp_path: Path) -> None:
    """An override about other kinds, and an acceptance that is not of the whole
    probe or that nothing can meet, are load errors."""
    accept = "accept_with_advisory: [imported]"
    about = "is about 'system', but the probe is about 'component', 'system'"
    with pytest.raises(SpecLoadError, match=about):
        _overridden(tmp_path, _any(*["property kind: system, properties: [name]"] * 2))
    nested = SUPPLIER.replace(", params", f", {accept}, params")
    with pytest.raises(SpecLoadError, match="must be a mapping with a name and params"):
        _spec(tmp_path, "any", nested)
    with pytest.raises(SpecLoadError, match="needs a probe of SPDX 3 properties"):
        _spec(tmp_path, "any", _ATTRIBUTES, keys=accept)


def test_shared_list_of_a_system_that_is_left_out(tmp_path: Path) -> None:
    """If the only root is not a system, the list of components without an
    attribute of the system is empty, as the rule is not checked, and a message
    says so."""
    spec = _spec(tmp_path, "component_attribute", "attribute: supplier, kind: system")
    edits = [_set("sbom", rootElement=[BASE + "dataset"])]
    file = _check(tmp_path, "any", SUPPLIER, _no_suppliers, *edits).file
    for spec_kinds, outcome in (((), "missing"), (NO_DATASET, "not-checked")):
        checker = RuleBasedChecker(
            file, compliance=replace(spec, kinds=spec_kinds), sbom_spec="spdx3"
        )
        assert checker.rule_results()[RULE_ID].outcome == outcome
        assert bool(checker.components_without_suppliers) is (outcome == "missing")
        advised = any(f"were not checked: {RULE_ID}" in m for m in _messages(checker))
        assert advised is (outcome == "not-checked")
