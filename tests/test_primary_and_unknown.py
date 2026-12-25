# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Tests for the primary component and for dependencies stated as not known."""

from __future__ import annotations

import json
from html import unescape
from typing import TYPE_CHECKING, Any

import pytest
from spdx_tools.spdx.model.actor import Actor, ActorType
from spdx_tools.spdx.parser import parse_anything

from ntia_conformance_checker import RuleBasedChecker, SbomChecker
from ntia_conformance_checker.adapters import Spdx2Adapter
from ntia_conformance_checker.spec_loader import load_spec

from .test_probe_overrides import (
    FILE,
    NO_ASSERTION,
    NOT_KNOWN,
    PACKAGE,
    SPDX3,
    _add,
    _link,
    _set,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


NO_ROOT = "No root element of the SBOM is a package."


def test_no_primary_component_on_spdx3(tmp_path: Path) -> None:
    """The license and the copyright notice are missing if no root is a package."""
    sbom = json.loads(SPDX3.read_text(encoding="utf-8"))
    dataset = next(o["spdxId"] for o in sbom["@graph"] if o["type"] == PACKAGE)
    _set("software_Sbom", rootElement=[FILE])(sbom["@graph"])
    _link("contains", dataset, FILE)(sbom["@graph"])
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(sbom), encoding="utf-8")
    _check_primary(path, "spdx3", [NO_ROOT] * 2)


def _check_primary(path: Path, sbom_spec: str, missing: list[str]) -> None:
    """Check what misses a license and a copyright notice, for ``fsct3``."""
    checker = SbomChecker(str(path), compliance="fsct3", sbom_spec=sbom_spec)
    assert not checker.parsing_errors and checker.components_evaluated
    report = checker.output_json()
    keys = ("componentConcludedLicenses", "componentCopyrightTexts")
    listed = [name for key in keys for name in report[key]["nonconformantComponents"]]
    named = [name for name in missing if name != NO_ROOT]
    assert listed == named
    assert [report[key]["allProvided"] for key in keys] == [not missing] * 2
    found = {
        r["id"]: [f["name"] or f["note"] for f in r["findings"]]
        for r in report["ruleResults"]
        if r["outcome"] == "missing"
    }
    both = [n for i in ("007", "008") for n in found.get(f"BOM-FSCT2024-COMP-{i}", [])]
    assert both == missing
    assert checker.compliant is (not missing)
    assert not checker.conformance_messages
    assert (NO_ROOT in unescape(checker.output_html())) is (missing != named)
    texts = json.dumps(checker.output_sarif()["runs"][0]["results"])
    for what in ("license", "copyright text"):
        passed = f"No missing primary component {what} found."
        assert (passed in texts) is (not missing)


def _spdx2(
    root: str, license_: str, to: str = "", dependent: str = "app"
) -> dict[str, Any]:
    """An SPDX 2 document that describes ``root``: a package ``app`` with a file
    in it and a package ``lib``, which has no license or copyright notice."""
    package: dict[str, Any] = {
        "versionInfo": "1",
        "supplier": "Organization: O",
        "downloadLocation": "NONE",
        "filesAnalyzed": False,
    }
    stated = {"licenseConcluded": license_, "copyrightText": license_}
    links = [("DOCUMENT", "DESCRIBES", root), ("file", "CONTAINS", "app")]
    links += [("app", "CONTAINS", "lib")]
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "demo",
        "documentNamespace": "https://example.com/demo",
        "creationInfo": {
            "created": "2024-01-01T00:00:00Z",
            "creators": ["Person: P"],
        },
        "packages": [
            {"SPDXID": "SPDXRef-app", "name": "app", **package, **stated},
            {"SPDXID": "SPDXRef-lib", "name": "lib", **package},
        ],
        "files": [
            {
                "SPDXID": "SPDXRef-file",
                "fileName": "./file",
                "checksums": [{"algorithm": "SHA1", "checksumValue": "0" * 40}],
            }
        ],
        "relationships": [
            {
                "spdxElementId": f"SPDXRef-{from_}",
                "relationshipType": type_,
                "relatedSpdxElement": f"SPDXRef-{target}",
            }
            for from_, type_, target in links
        ]
        + [
            {
                "spdxElementId": f"SPDXRef-{dependent}",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": to,
            }
            for _ in to[:1]
        ],
    }


@pytest.mark.parametrize(
    ("root", "license_", "missing"),
    [
        ("app", "MIT", []),
        ("app", "NONE", []),
        ("lib", "MIT", ["lib", "lib"]),
        ("file", "MIT", [NO_ROOT] * 2),
    ],
)
def test_primary_component_on_spdx2(
    tmp_path: Path, root: str, license_: str, missing: list[str]
) -> None:
    """Only the packages that the document describes need a license and a
    copyright notice."""
    path = tmp_path / "sbom.spdx.json"
    path.write_text(json.dumps(_spdx2(root, license_)), encoding="utf-8")
    _check_primary(path, "spdx2", missing)


AUTHOR = {"ntia": "DF-006", "fsct3": "META-001"}
SUPPLIER = {"ntia": "DF-001", "fsct3": "COMP-003"}
LICENSE = {"fsct3": "COMP-007"}
COPYRIGHT = {"fsct3": "COMP-008"}
NO_LICENSE: dict[str, str | None] = {"licenseConcluded": None}

# rules, creators or None, fields of the primary component, whether they pass,
# and what the advisory is about.
SPDX2_CASES: list[tuple[dict[str, str], list[str], dict[str, str | None], bool, str]]
SPDX2_CASES = [
    (AUTHOR, ["Tool: T"], {}, False, ""),
    (AUTHOR, ["Tool: T", "Organization: O"], {}, True, ""),
    (AUTHOR, ["Person: anonymous"], {}, True, ""),
    (AUTHOR, ["Person: NOASSERTION"], {}, False, ""),
    (AUTHOR, ["Tool: T", "Organization: noassertion ()"], {}, False, ""),
    (SUPPLIER, [], {"supplier": None}, False, ""),
    (SUPPLIER, [], {"supplier": ""}, False, ""),
    ({"ntia": "DF-001"}, [], {"supplier": "NOASSERTION"}, False, ""),
    (
        {"fsct3": "COMP-003"},
        [],
        {"supplier": "NOASSERTION"},
        True,
        "component supplier",
    ),
    ({"ntia": "DF-001"}, [], {"supplier": "Organization: NOASSERTION"}, False, ""),
    (
        {"fsct3": "COMP-003"},
        [],
        {"supplier": "Person: noassertion"},
        True,
        "component supplier",
    ),
    (LICENSE, [], {**NO_LICENSE, "licenseDeclared": "MIT"}, True, ""),
    (LICENSE, [], {**NO_LICENSE, "licenseDeclared": "NONE"}, True, ""),
    (LICENSE, [], NO_LICENSE, False, ""),
    (LICENSE, [], {"licenseConcluded": "", "licenseDeclared": ""}, False, ""),
    (
        LICENSE,
        [],
        {"licenseConcluded": "NOASSERTION", "licenseDeclared": "MIT"},
        True,
        "",
    ),
    (LICENSE, [], {"licenseDeclared": "NOASSERTION"}, True, ""),
    (
        LICENSE,
        [],
        {**NO_LICENSE, "licenseDeclared": "NOASSERTION"},
        True,
        "primary component license",
    ),
    (
        LICENSE,
        [],
        {"licenseConcluded": "NOASSERTION"},
        True,
        "primary component license",
    ),
    (COPYRIGHT, [], {"copyrightText": None}, False, ""),
    (COPYRIGHT, [], {"copyrightText": " "}, False, ""),
    (
        COPYRIGHT,
        [],
        {"copyrightText": "NOASSERTION"},
        True,
        "primary component copyright text",
    ),
    (
        COPYRIGHT,
        [],
        {"copyrightText": "noassertion"},
        True,
        "primary component copyright text",
    ),
]
# rule to the JSON key and the list or flag of the checker that show its result
SHOWN = {
    "DF-001": ("componentSuppliers", "components_without_suppliers"),
    "COMP-003": ("componentSuppliers", "components_without_suppliers"),
    "COMP-007": ("componentConcludedLicenses", "components_without_concluded_licenses"),
    "COMP-008": ("componentCopyrightTexts", "components_without_copyright_texts"),
}


@pytest.mark.parametrize(
    ("standard", "rule", "creators", "fields", "passes", "advisory"),
    [
        (standard, rule, *case)
        for rules, *case in SPDX2_CASES
        for standard, rule in rules.items()
    ],
)
def test_what_counts_on_spdx2(  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-locals
    tmp_path: Path,
    standard: str,
    rule: str,
    creators: list[str],
    fields: dict[str, str | None],
    passes: bool,
    advisory: str,
) -> None:
    """One rule decides the verdict, and the lists and the JSON report agree."""
    sbom = _spdx2("app", "MIT", "SPDXRef-lib")
    sbom["creationInfo"]["creators"] = creators or ["Person: P"]
    app = sbom["packages"][0]
    app.update(fields)
    sbom["packages"][0] = {k: v for k, v in app.items() if v is not None}
    path = tmp_path / "sbom.spdx.json"
    path.write_text(json.dumps(sbom), encoding="utf-8")
    checker = SbomChecker(str(path), compliance=standard, sbom_spec="spdx2")
    assert not checker.parsing_errors and not checker.validation_messages
    assert checker.compliant is passes
    report = checker.output_json()
    rule_id = f"BOM-{({'ntia': 'NTIA2021', 'fsct3': 'FSCT2024'})[standard]}-{rule}"
    [result] = [r for r in report["ruleResults"] if r["id"] == rule_id]
    assert result["outcome"] == ("present" if passes else "missing")
    if rule in SHOWN:
        key, attr = SHOWN[rule]
        assert getattr(checker, attr) == [("app", "SPDXRef-app")][passes:]
        listed = {"nonconformantComponents": ["app"][passes:], "allProvided": passes}
        assert report[key] == listed
        assert bool(checker.all_components_without_info) is not passes
    else:
        assert checker.doc_author is report["authorNameProvided"] is passes
    messages = [m.validation_message for m in checker.conformance_messages]
    expected = f"Advisory: {advisory} {NOT_KNOWN} ({rule_id}), for these "
    assert messages == [f"{expected}components: app."][: bool(advisory)]


def test_other_standards_read_the_shared_results_as_they_are(tmp_path: Path) -> None:
    """What ``ntia`` and ``fsct3`` do not count does not change the reports of
    ``bsi``, nor those of ``g7ai``, which does not cover SPDX 2."""
    sbom = _spdx2("app", "MIT")
    sbom["creationInfo"]["creators"] = ["Tool: T"]
    sbom["packages"][0]["supplier"] = "Organization: NOASSERTION"
    path = tmp_path / "sbom.spdx.json"
    path.write_text(json.dumps(sbom), encoding="utf-8")
    for standard, counts in (("bsi", True), ("g7ai", True), ("ntia", False)):
        checker = SbomChecker(str(path), compliance=standard, sbom_spec="spdx2")
        report = checker.output_json()
        assert checker.check_author()
        assert report["authorNameProvided"] is counts
        if standard == "g7ai":  # No rule of it reads the shared supplier list
            assert "componentSuppliers" not in report
        else:
            assert report["componentSuppliers"]["allProvided"] is counts


def test_supplier_named_no_assertion_of_each_component(tmp_path: Path) -> None:
    """Only reachable components are listed, and an ID that two packages have
    does not hide the first of them."""
    sbom = _spdx2("app", "MIT")
    app = sbom["packages"][0]
    stated = {"supplier": "Organization: NOASSERTION"}
    sbom["packages"] += [
        {**app, **stated, "SPDXID": "SPDXRef-far", "name": "far"},
        {**app, "name": "twin"},
    ]
    app.update(stated)
    path = tmp_path / "sbom.spdx.json"
    path.write_text(json.dumps(sbom), encoding="utf-8")
    checker = SbomChecker(str(path), False, "ntia", "spdx2")
    names = [name for name, _ in checker.get_components_without_suppliers()]
    assert "app" in names
    assert "far" not in names


def test_author_with_a_blank_name(tmp_path: Path) -> None:
    """A person without a name, as a document made in code can have, is no author."""
    path = tmp_path / "sbom.spdx.json"
    path.write_text(json.dumps(_spdx2("app", "MIT")), encoding="utf-8")
    doc = parse_anything.parse_file(str(path))
    for name, named in (("P", True), (" ", False)):
        doc.creation_info.creators = [Actor(ActorType.PERSON, name)]
        assert Spdx2Adapter(doc).has_author_of_type(["Person"]) is named
        assert not Spdx2Adapter(doc).has_author_of_type(["Organization"])


@pytest.mark.parametrize(
    ("name", "stated"), [("NOASSERTION", True), (" ", False), ("O", False)]
)
def test_supplier_with_a_blank_name(tmp_path: Path, name: str, stated: bool) -> None:
    """A supplier without a name, unlike ``NOASSERTION``, states nothing."""
    path = tmp_path / "sbom.spdx.json"
    path.write_text(json.dumps(_spdx2("app", "MIT")), encoding="utf-8")
    doc = parse_anything.parse_file(str(path))
    doc.packages[0].supplier = Actor(ActorType.ORGANIZATION, name)
    found = Spdx2Adapter(doc).get_ids_with_no_assertion_for("supplier")
    assert found == ({"SPDXRef-app"} if stated else set())


ATTRIBUTE_SPEC = """
spec: {{ id: demo, title: Demo }}
categories: [{{ id: c, code: C, title: C }}]
rules:
  - number: 1
    slug: demo-a
    spec_category: c
    probe: {probe}
"""


@pytest.mark.parametrize(
    ("sbom_specs", "missing"), [("[]", [("app", "SPDXRef-app")]), ("[spdx3]", [])]
)
def test_supplier_if_the_spec_does_not_cover_the_sbom(
    tmp_path: Path, sbom_specs: str, missing: list[tuple[str, str]]
) -> None:
    """A supplier named ``NOASSERTION`` is only read for a spec that covers the
    SBOM specification."""
    sbom = _spdx2("app", "MIT")
    sbom["packages"][0]["supplier"] = "Organization: NOASSERTION"
    path, rules = tmp_path / "sbom.spdx.json", tmp_path / "demo.yaml"
    path.write_text(json.dumps(sbom), encoding="utf-8")
    probe = "{ name: require_document_attribute, params: { attribute: author } }"
    text = ATTRIBUTE_SPEC.format(probe=probe)
    text = text.replace("title: Demo", f"title: Demo, sbom_specs: {sbom_specs}")
    rules.write_text(text, encoding="utf-8")
    checker = RuleBasedChecker(str(path), compliance=load_spec(rules))
    assert checker.components_without_suppliers == missing


NO_LICENSE_IRI = "https://spdx.org/rdf/3.0.1/terms/ExpandedLicensing/NoAssertionLicense"


@pytest.mark.parametrize(
    ("attribute", "edits"),
    [
        ("supplier", [_set(PACKAGE, suppliedBy=NO_ASSERTION)]),
        ("copyright_notice", [_set(PACKAGE, software_copyrightText="NOASSERTION")]),
        ("concluded_license", [_set("hasConcludedLicense", to=[NO_LICENSE_IRI])]),
        ("declared_license", [_set("hasDeclaredLicense", to=[NO_LICENSE_IRI])]),
    ],
)
def test_attributes_on_spdx3(
    tmp_path: Path, attribute: str, edits: list[Callable[[list[dict[str, Any]]], None]]
) -> None:
    """A rule file can accept no assertion for an attribute on SPDX 3 too, but
    ``suppliedBy`` has agents, and ``NoAssertionElement`` is not one."""
    sbom = json.loads(SPDX3.read_text(encoding="utf-8"))
    for edit in edits:
        edit(sbom["@graph"])
    path, rules = tmp_path / "sbom.json", tmp_path / "demo.yaml"
    path.write_text(json.dumps(sbom), encoding="utf-8")
    stated = attribute != "supplier"
    for accept, passes in (("[no_assertion]", stated), ("[]", False)):
        probe = f"{{ name: require_component_attribute, accept_with_advisory: {accept}"
        probe += f", params: {{ attribute: {attribute} }} }}"
        rules.write_text(ATTRIBUTE_SPEC.format(probe=probe), encoding="utf-8")
        checker = RuleBasedChecker(
            str(path), compliance=load_spec(rules), sbom_spec="spdx3"
        )
        assert checker.compliant is passes
        assert bool(checker.components_without(attribute)) is not passes
        assert len(checker.conformance_messages) == passes


@pytest.mark.parametrize(
    ("agent_types", "passes"),
    [("Person", True), ("Organization", False), ("Organization, Person", True)],
)
def test_agent_types_on_spdx3(tmp_path: Path, agent_types: str, passes: bool) -> None:
    """The author of the fixture is a person."""
    rules = tmp_path / "demo.yaml"
    probe = "{ name: require_document_attribute, params: { attribute: author, "
    probe += f"agent_types: [{agent_types}] }} }}"
    rules.write_text(ATTRIBUTE_SPEC.format(probe=probe), encoding="utf-8")
    checker = RuleBasedChecker(
        str(SPDX3), compliance=load_spec(rules), sbom_spec="spdx3"
    )
    assert checker.compliant is checker.doc_author is passes
    with pytest.raises(ValueError, match="'timestamp' has no agent types"):
        checker.document_has("timestamp", ["Person"])


@pytest.mark.parametrize("standard", ["ntia", "fsct3"])
@pytest.mark.parametrize("to", ["NOASSERTION", "NONE", "SPDXRef-lib"])
def test_unknown_dependencies_on_spdx2(tmp_path: Path, standard: str, to: str) -> None:
    """A dependency on no assertion passes with an advisory."""
    path = tmp_path / "sbom.spdx.json"
    path.write_text(json.dumps(_spdx2("app", "MIT", to)), encoding="utf-8")
    checker = SbomChecker(str(path), compliance=standard, sbom_spec="spdx2")
    assert checker.compliant and checker.dependency_relationships
    messages = [m.validation_message for m in checker.conformance_messages]
    rule_id = "BOM-" + ("NTIA2021-DF-005", "FSCT2024-COMP-006")[standard == "fsct3"]
    expected = f"Advisory: dependency relationships {NOT_KNOWN} ({rule_id}), "
    expected += "for these components: app."
    assert messages == [expected][: to == "NOASSERTION"]


def test_unknown_dependencies_of_a_file(tmp_path: Path) -> None:
    """A file is an element, not a component, and is called by its name."""
    sbom2 = _spdx2("file", "MIT", "NOASSERTION", dependent="file")
    sbom3 = json.loads(SPDX3.read_text(encoding="utf-8"))
    link = {"relationshipType": "dependsOn", "from": FILE, "to": [NO_ASSERTION]}
    _add("Relationship", **link)(sbom3["@graph"])
    for sbom, sbom_spec, name in (
        (sbom2, "spdx2", "./file"),
        (sbom3, "spdx3", "data.csv"),
    ):
        path = tmp_path / f"{sbom_spec}.spdx.json"
        path.write_text(json.dumps(sbom), encoding="utf-8")
        checker = SbomChecker(str(path), compliance="ntia", sbom_spec=sbom_spec)
        [message] = [m.validation_message for m in checker.conformance_messages]
        assert message.endswith(f"(BOM-NTIA2021-DF-005), for these elements: {name}.")
