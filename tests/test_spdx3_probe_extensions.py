# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Tests for types and alternatives in the probes of SPDX 3."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

import pytest
from spdx_python_model.bindings import v3_0_1 as spdx3

from ntia_conformance_checker import RuleBasedChecker
from ntia_conformance_checker.spdx3_utils import (
    get_spdx3_attribute_name,
    get_spdx3_concrete_classes,
    get_spdx3_property_names,
)
from ntia_conformance_checker.spec_loader import SpecLoadError

from .test_spdx3_probes import (
    APPLICATION,
    BASE,
    CORE,
    DATA,
    IMPORTED,
    NO_PACKAGE,
    RULE_ID,
    SPDX2,
    _add,
    _check,
    _drop,
    _failing,
    _identifier,
    _set,
    _spec,
)

if TYPE_CHECKING:
    from pathlib import Path

    from .test_spdx3_probes import Edit


def _hash(algorithm: str, value: str = "ab") -> dict[str, str]:
    return {"type": "Hash", "algorithm": algorithm, "hashValue": value}


def _code(algorithm: str, value: str = "ab") -> dict[str, str]:
    """A PackageVerificationCode, which has the same properties as a Hash."""
    return {**_hash(algorithm, value), "type": "PackageVerificationCode"}


AGENT = [_add("Person", "agent", name="A", externalIdentifier=_identifier("email"))]


@pytest.mark.parametrize(
    ("path", "value", "passes"),
    [
        # Only the values of the type, or of a subclass
        ("verifiedUsing@IntegrityMethod", [_code("sha512")], True),  # Abstract
        ("suppliedBy@Organization", BASE + "org", True),
        ("suppliedBy@Organization", BASE + "agent", False),
        ("suppliedBy@Organization", BASE + "unknown", False),
        *[
            ("suppliedBy@!Organization", supplier, passes)
            for supplier, passes in (
                (BASE + "org", False),
                (BASE + "agent", True),
                (BASE + "nameless", False),
                (BASE + "imported", True),
                (BASE + "undefined", False),
                (CORE + "NoneElement", False),
            )
        ],
        ("originatedBy@!Organization", [BASE + "org", BASE + "agent"], True),
    ],
)
def test_value_of_a_property(
    tmp_path: Path, path: str, value: object, passes: bool
) -> None:
    """A value must say something, be defined, and be of the type if one is asked."""
    checker = _check(
        tmp_path,
        "property",
        f"kind: ai_model, properties: [{path}]",
        _set("model", **{re.split("[.@]", path)[0]: value}),
        lambda graph: graph.extend(
            [{"@id": "_:hash", **_hash("sha512")}, {"@id": "_:code", **_code("sha512")}]
        ),
        _add("Organization", "nameless"),
        _add("Organization", "unknown", name="NOASSERTION"),
        _add("Organization", "known", externalIdentifier=_identifier("gitoid")),
        _add(
            "Organization",
            "unidentified",
            externalIdentifier=_identifier("gitoid", "NOASSERTION"),
        ),
        *AGENT,
        *IMPORTED,
    )
    assert _failing(checker) == ([] if passes else ["model"])


@pytest.mark.parametrize(
    ("path", "entry", "passes"),
    [
        ("import", {}, True),
        ("import", {"externalSpdxId": " "}, False),
    ],
)
def test_import(tmp_path: Path, path: str, entry: dict[str, str], passes: bool) -> None:
    """A property that is a Python keyword is named as in SPDX 3 JSON."""
    imports = [{"type": "ExternalMap", "externalSpdxId": BASE + "x", **entry}]
    edit = _set("doc", **{"import": imports})
    checker = _check(tmp_path, "document_property", f"properties: [{path}]", edit)
    assert _failing(checker) == ([] if passes else ["document"])


@pytest.mark.parametrize(
    ("path", "passes"),
    [
        ("createdBy@Person", False),
    ],
)
def test_type_of_a_value_of_the_document(
    tmp_path: Path, path: str, passes: bool
) -> None:
    """The document and its creation information can be asked for a type too."""
    edit = _set("doc", verifiedUsing=[_code("sha512")])
    checker = _check(tmp_path, "document_property", f"properties: [{path}]", edit)
    assert _failing(checker) == ([] if passes else ["document"])


def test_every_property_name_has_an_attribute() -> None:
    """The names in SPDX 3 JSON can all be read from the model bindings."""
    for cls in get_spdx3_concrete_classes(spdx3.SHACLObject):
        obj = cls()
        for name in get_spdx3_property_names(cls):
            assert hasattr(obj, get_spdx3_attribute_name(name)), (cls, name)


def _any(*probes: str) -> str:
    """Params of ``require_any``, from the name and params of each probe."""
    refs = (probe.partition(" ") for probe in probes)
    items = ", ".join(f"{{name: require_{n}, params: {{{p}}}}}" for n, _, p in refs)
    return f"probes: [{items}]"


INTENDED = "property kind: dataset, properties: [dataset_intendedUse]"
TRAINED = "relationship kind: dataset, relationships: [trainedOn], direction: to"
MODEL_COMMENT = "property kind: ai_model, properties: [comment]"
MODEL_NAME = "property kind: ai_model, properties: [name]"
ANY_DATASET = _any(INTENDED, TRAINED)
ANY_MODEL = _any(MODEL_COMMENT, MODEL_NAME)
ANY_COMPONENT = _any(
    "component_attribute attribute: version",
    "property kind: component, properties: [comment]",
)
NOT_FOUND = ("missing", ["document"])


@pytest.mark.parametrize(
    ("params", "edits", "outcome", "failing"),
    [
        (
            _any(INTENDED, "property kind: dataset, properties: [comment]"),
            [],
            "missing",
            ["test-dataset", "dataset"],
        ),
        # Only the dataset that no probe passes; the first finds both, the second one
        (ANY_MODEL, APPLICATION, "not-applicable", []),
        (ANY_MODEL, [_drop("rel-contains")], *NOT_FOUND),
        (
            _any(*[probe.replace("ai_model", "system") for probe in (MODEL_NAME,) * 2]),
            NO_PACKAGE,
            *NOT_FOUND,
        ),
        (ANY_COMPONENT, [], "missing", ["dataset"]),
        (ANY_COMPONENT, [_set("dataset", comment="x")], "present", []),
        # No component is evaluated
        (_any(*["component_attribute attribute: name"] * 2), NO_PACKAGE, *NOT_FOUND),
    ],
)
def test_require_any(
    tmp_path: Path, params: str, edits: list[Edit], outcome: str, failing: list[str]
) -> None:
    """A component, or the document, must pass one of the probes."""
    checker = _check(tmp_path, "any", params, *edits)
    assert checker.rule_results()[RULE_ID].outcome == outcome
    assert _failing(checker) == failing


def test_require_any_of_attributes_on_spdx2(tmp_path: Path) -> None:
    """Probes that do not need SPDX 3 can be combined for any SBOM; one without
    a reachable component does not pass."""
    unreachable = DATA / "missing_component_name/SPDXJsonExample.json"
    refs = [f"component_attribute attribute: {a}" for a in ("name", "version")]
    spec = _spec(tmp_path, "any", _any(*refs), sbom_specs="[]")
    for sbom, outcome in ((SPDX2, "present"), (unreachable, "missing")):
        checker = RuleBasedChecker(str(sbom), compliance=spec)
        assert checker.rule_results()[RULE_ID].outcome == outcome


@pytest.mark.parametrize(
    ("probe", "params", "message"),
    [
        *[
            ("property", f"kind: dataset, properties: [{path}]", message)
            for path, message in (
                ("verifiedUsing@Hsh", "'verifiedUsing@Hsh', but 'Hsh' is not an SPDX"),
                ("verifiedUsing@", "'' is not an SPDX 3 type"),
                ("verifiedUsing@Hash@Hash", "'Hash@Hash' is not an SPDX 3 type"),
                (
                    "verifiedUsing@Organization",
                    "'verifiedUsing' cannot be of type 'Org",
                ),
                ("originatedBy@!Element", "cannot be of type 'Element'"),
                ("originatedBy@!Nope", "'Nope' is not an SPDX 3 type"),
                ("originatedBy@!Agent", "every value of 'originatedBy' is of that"),
                ("name@Hash", "the values of 'name' have no type"),
                ("software_primaryPurpose@SoftwarePurpose", "have no type"),
                ("nope@Hash", r"names: \['nope'\]"),
                ("'@Hash'", r"names: \[''\]"),
            )
        ],
        ("any", _any(INTENDED), "at least two probes"),
        (
            "any",
            _any(INTENDED, "document_attribute attribute: author"),
            r"got \['dataset', 'document'\]",
        ),
        ("any", _any(INTENDED, f"any {ANY_DATASET}"), "item 2: .* cannot be nested"),
        ("any", _any(INTENDED, "nope x: 1"), "item 2: Probe 'require_nope' not"),
        ("any", _any("property kind: dataset", INTENDED), "item 1: params do not fit"),
        ("any", _any(INTENDED, "property kind: x, properties: [name]"), "kind must be"),
        ("any", _any("component_attribute attribute: x", INTENDED), "must be one of"),
        ("any", "probes: [require_property, x]", "item 1: must be a mapping"),
        ("any", "probes: [{name: x, param: {}}, x]", "item 1: must be a mapping"),
        ("any", "probes: [{name: x, params: []}, x]", "a mapping of params"),
    ],
)
def test_loader_rejects_params(
    tmp_path: Path, probe: str, params: str, message: str
) -> None:
    """A name, value or probe that cannot be checked is an error when loaded."""
    with pytest.raises(SpecLoadError, match=message) as caught:
        _spec(tmp_path, probe, params)
    assert "demo.yaml: rule 'demo-a': probe 'require_" in str(caught.value)
