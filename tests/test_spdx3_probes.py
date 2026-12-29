# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Tests for the probe of SPDX 3 properties of the document."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from ntia_conformance_checker import RuleBasedChecker
from ntia_conformance_checker.spec_loader import SpecLoadError, load_spec

if TYPE_CHECKING:
    from ntia_conformance_checker.spec import Spec

DATA = Path(__file__).parent / "data"
# The app (root) contains the model, trained on dataset and tested on test-dataset
AI = DATA / "graph_connectivity/ai_training_dataset/ai_training_dataset_spdx3.json"
SPDX2 = DATA / "no_elements_missing/SPDXJSONExample-v2.3.spdx.json"
BASE = "https://example.com/"
CORE = "https://spdx.org/rdf/3.0.1/terms/Core/"
RULE_ID = "CUSTOM-DEMO-C-001"

Edit = Callable[[list[dict[str, Any]]], None]


def _set(spdx_id: str, **props: object) -> Edit:
    """Set, or remove with None, properties of an element, given by ID or type."""

    def edit(graph: list[dict[str, Any]]) -> None:
        for obj in graph:
            if spdx_id in (obj.get("spdxId", "").removeprefix(BASE), obj["type"]):
                obj.update(props)
                for prop in [p for p, value in props.items() if value is None]:
                    del obj[prop]

    return edit


def _add(type_: str, spdx_id: str, **props: object) -> Edit:
    """Add an element."""
    element = {
        "type": type_,
        "spdxId": BASE + spdx_id,
        "creationInfo": "_:creationinfo",
    }
    return lambda graph: graph.append({**element, **props})


def _spec(
    tmp_path: Path,
    probe: str,
    params: str,
    sbom_specs: str = "[spdx3]",
) -> Spec:
    """Load a spec with one rule."""
    path = tmp_path / "demo.yaml"
    path.write_text(
        f"""
spec: {{ id: demo, title: Demo, sbom_specs: {sbom_specs} }}
categories: [{{ id: c, code: C, title: C }}]
rules:
  - number: 1
    slug: demo-a
    spec_category: c
    competency_question: A?
    probe: {{ name: require_{probe}, params: {{ {params} }} }}
""",
        encoding="utf-8",
    )
    return load_spec(path)


def _check(tmp_path: Path, probe: str, params: str, *edits: Edit) -> RuleBasedChecker:
    """Check the AI fixture, with edits, against a spec with one rule."""
    sbom = json.loads(AI.read_text(encoding="utf-8"))
    for edit in edits:
        edit(sbom["@graph"])
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(sbom), encoding="utf-8")
    checker = RuleBasedChecker(
        str(path), compliance=_spec(tmp_path, probe, params), sbom_spec="spdx3"
    )
    assert not checker.parsing_errors
    return checker


def _failing(checker: RuleBasedChecker) -> list[str]:
    """IDs of the findings of the only rule, without the base IRI."""
    findings = checker.rule_results()[RULE_ID].findings
    return [f.component_id.removeprefix(BASE) for f in findings]


IMPORTS = [{"type": "ExternalMap", "externalSpdxId": BASE + "imported"}]
IMPORTED = [_set("doc", **{"import": IMPORTS})]


def _identifier(type_: str, identifier: str = "x") -> list[dict[str, str]]:
    return [
        {
            "type": "ExternalIdentifier",
            "externalIdentifierType": type_,
            "identifier": identifier,
        }
    ]


def _reference(type_: str, locator: str) -> list[dict[str, object]]:
    reference = {"externalRefType": type_, "locator": [locator]}
    return [{"type": "ExternalRef", **reference}]


LICENSING = "https://spdx.org/rdf/3.0.1/terms/ExpandedLicensing/"
ALIASES = "https://spdx.org/rdf/3.0.1/terms/Licensing/"


def _expression(text: str) -> Edit:
    return _add(
        "simplelicensing_LicenseExpression",
        "expr",
        simplelicensing_licenseExpression=text,
    )


TOOL = [_set("CreationInfo", createdUsing=[BASE + "tool"])]
NONE_ELEMENT = CORE + "NoneElement"
by_imported = _set("CreationInfo", createdBy=[BASE + "imported"])
blank_identifier = _set("doc", externalIdentifier=_identifier("cve", " "))
blank_reference = _set("doc", externalRef=_reference("license", " "))
NO_HASH = {"type": "Hash", "algorithm": "sha256", "hashValue": " "}
blank_hash = _set("doc", verifiedUsing=[NO_HASH])
DATA_LICENSE = [_set("doc", dataLicense=BASE + "expr")]


def _inline_license(text: str) -> Edit:
    """Nest the license expression in the document."""
    nested: list[dict[str, Any]] = []
    _expression(text)(nested)
    return _set("doc", dataLicense=nested[0])


@pytest.mark.parametrize(
    ("prop", "edits", "passes"),
    [
        ("createdUsing", [], False),
        ("createdUsing", TOOL, False),
        ("createdUsing", [*TOOL, _add("Tool", "tool")], False),
        ("createdUsing", [*TOOL, _add("Tool", "tool", name="T")], True),
        ("description", [_set("doc", description="x")], True),
        ("description", [_set("sbom", description="x")], False),
        ("dataLicense", [_set("doc", dataLicense=LICENSING + "NoneLicense")], True),
        ("dataLicense", [_set("doc", dataLicense=ALIASES + "NoAssertion")], False),
        ("dataLicense", [_set("doc", dataLicense=BASE + "ghost")], False),
        ("dataLicense", [*DATA_LICENSE, _expression("CC0-1.0")], True),
        ("dataLicense", [*DATA_LICENSE, _expression("NOASSERTION")], False),
        ("dataLicense", [_inline_license("CC0-1.0")], True),
        ("dataLicense", [_inline_license("NOASSERTION")], False),
        ("externalIdentifier", [blank_identifier], False),
        ("externalRef", [blank_reference], False),
        ("verifiedUsing", [blank_hash], False),
        ("createdBy", [_set("org", name="NOASSERTION")], False),
        ("createdBy", [_set("CreationInfo", createdBy=[NONE_ELEMENT])], False),
        ("createdBy@!Person", [*IMPORTED, by_imported], True),
        ("createdBy@!Person", [by_imported], False),
        ("rootElement", [], True),
        ("createdBy@Organization", [], True),
        ("createdBy@!Organization", [], False),
        ("createdBy@!Person", [], True),
        ("rootElement", [_set("doc", rootElement=[BASE + "ghost"])], False),
    ],
)
def test_document_property(
    tmp_path: Path, prop: str, edits: list[Edit], passes: bool
) -> None:
    """The document and its creation information are read."""
    checker = _check(tmp_path, "document_property", f"properties: [{prop}]", *edits)
    assert _failing(checker) == ([] if passes else ["document"])


PROBES = [
    ("document_property", "properties: [createdUsing]"),
]


@pytest.mark.parametrize(("probe", "params"), PROBES)
def test_only_spdx3(tmp_path: Path, probe: str, params: str) -> None:
    """SPDX 2 is not applicable if the spec says so, and otherwise an error,
    whatever the SBOM; one that cannot be parsed is reported as such."""
    spec = _spec(tmp_path, probe, params)
    checker = RuleBasedChecker(str(SPDX2), compliance=spec)
    assert checker.rule_results()[RULE_ID].outcome == "not-applicable"
    assert not checker.compliant
    with pytest.raises(ValueError, match="Cannot evaluate an SPDX 3 property"):
        checker.document_declares(["name"])

    message = f"probe 'require_{probe}' reads SPDX 3 only, but would run on 'spdx2'"
    for sbom_specs in ("[]", "[spdx2]", "[spdx3, spdx2]"):
        with pytest.raises(SpecLoadError, match=message):
            _spec(tmp_path, probe, params, sbom_specs=sbom_specs)
    for_all = replace(spec, sbom_specs=())
    with pytest.raises(ValueError, match=f"{RULE_ID}: {message}"):
        RuleBasedChecker(str(AI), compliance=for_all, sbom_spec="spdx3")

    garbage = tmp_path / "garbage.json"
    garbage.write_text("{", encoding="utf-8")
    checker = RuleBasedChecker(str(garbage), compliance=spec, sbom_spec="spdx3")
    (finding,) = checker.rule_results()[RULE_ID].findings
    assert finding.note == "The SBOM could not be parsed."


@pytest.mark.parametrize(
    ("probe", "params", "message"),
    [
        ("document_property", "properties: [creationInfo]", "every element has"),
        ("document_property", "properties: []", "must be a non-empty list"),
        ("document_property", "properties: [1]", r"names: \[1\]"),
        ("document_property", "properties: [name@Hash]", "have no type"),
        ("document_property", "properties: [createdBy@Nope]", "is not an SPDX 3 type"),
        ("document_property", "properties: [createdBy@Hash]", "cannot be of type"),
        ("document_property", "properties: [createdBy@!Agent]", "is of that type"),
        ("document_property", "properties: [suppliedBy]", "'suppliedBy'"),
    ],
)
def test_loader_rejects_params(
    tmp_path: Path, probe: str, params: str, message: str
) -> None:
    """An unknown name is an error when the spec is loaded."""
    with pytest.raises(SpecLoadError, match=message):
        _spec(tmp_path, probe, params)


def test_properties_of_a_spec_not_loaded_from_a_file(tmp_path: Path) -> None:
    """The checker rejects a property that the loader has not seen."""
    spec = _spec(tmp_path, "document_property", "properties: [createdBy]")
    assert spec.rules[0].probe
    spec.rules[0].probe.params["properties"] = ["nope"]
    with pytest.raises(ValueError, match="unknown SPDX 3 names"):
        RuleBasedChecker(str(AI), compliance=spec, sbom_spec="spdx3")
