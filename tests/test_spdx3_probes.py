# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Tests for the probes of SPDX 3 properties and relationships."""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from dataclasses import replace
from html import unescape
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from ntia_conformance_checker import BSIChecker, RuleBasedChecker
from ntia_conformance_checker.constants import SUPPORTED_COMPLIANCE_STANDARDS_DESC
from ntia_conformance_checker.model import RelationshipPattern
from ntia_conformance_checker.spec import ProbeRef, SpecRule
from ntia_conformance_checker.spec_loader import SpecLoadError, load_spec

if TYPE_CHECKING:
    from ntia_conformance_checker.probes import CheckerProtocol
    from ntia_conformance_checker.spec import Aggregation, Provision, Spec

DATA = Path(__file__).parent / "data"
# The app (root) contains the model, trained on dataset and tested on test-dataset
AI = DATA / "graph_connectivity/ai_training_dataset/ai_training_dataset_spdx3.json"
SPDX2 = DATA / "no_elements_missing/SPDXJSONExample-v2.3.spdx.json"
BASE = "https://example.com/"
CORE = "https://spdx.org/rdf/3.0.1/terms/Core/"
RULE_ID = "SBOM-DEMO-C-001"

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


def _link(from_: str, type_: str, to: str) -> Edit:
    """Add a relationship; ``to`` is an ID or the IRI of an individual."""
    to = to if "://" in to else BASE + to
    ends = {"from": BASE + from_, "relationshipType": type_, "to": [to]}
    return _add("Relationship", f"rel-{type_}-{from_}", **ends)


def _drop(name: str) -> Edit:
    """Remove an element."""
    return lambda graph: graph.remove(
        next(obj for obj in graph if obj.get("spdxId") == BASE + name)
    )


def _spec(  # pylint: disable=too-many-arguments
    tmp_path: Path,
    probe: str,
    params: str,
    sbom_specs: str = "[spdx3]",
    provision: str = "requirement",
    *,
    keys: str = "",
) -> Spec:
    """Load a spec with one rule; ``keys`` are more keys of its ``probe``."""
    path = tmp_path / "demo.yaml"
    path.write_text(
        f"""
spec: {{ id: demo, title: Demo, sbom_specs: {sbom_specs} }}
categories: [{{ id: c, code: C, title: C }}]
rules:
  - number: 1
    slug: demo-a
    spec_category: c
    provision: {provision}
    competency_question: A?
    probe: {{ name: require_{probe}, params: {{ {params} }}{keys and ", " + keys} }}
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
VERSION = "properties: [software_packageVersion]"
ALL = ["app", "model", "dataset", "test-dataset"]
APPLICATION = [_set("model", software_primaryPurpose="application")]
NO_PACKAGE = [_set("sbom", rootElement=[BASE + "file"]), _add("software_File", "file")]


@pytest.mark.parametrize(
    ("kind", "edits", "failing"),
    [
        ("component", [], ALL),
        ("ai_model", [], ["model"]),
        ("ai_model", [_set("model", software_primaryPurpose=None)], ["model"]),
        (
            "ai_model",
            [
                _set("model", software_primaryPurpose="application"),
                _set("model", software_additionalPurpose=["model"]),
            ],
            ["model"],
        ),
        ("ai_model", [_set("model", software_primaryPurpose="file")], ["model"]),
        ("dataset", [], ["dataset", "test-dataset"]),
        ("dataset", [_drop("rel-trained")], ["test-dataset"]),
        ("system", [], ["app"]),
        ("system", [_set("doc", rootElement=[BASE + "model"])], ["model"]),
        (
            "system",
            [_set("sbom", rootElement=[BASE + "app", BASE + "dataset"])],
            ["app", "dataset"],
        ),
        (
            "system",
            [_set("doc", rootElement=None), _link("doc", "describes", "app")],
            ["app"],
        ),
        (
            "system",
            [_set("doc", rootElement=None), _link("doc", "describes", "sbom")],
            ["app"],
        ),
    ],
)
def test_kinds(
    tmp_path: Path, kind: str, edits: list[Edit], failing: list[str]
) -> None:
    """A rule is about the reachable components of its kind."""
    params = f"kind: {kind}, properties: [comment]"
    found = _failing(_check(tmp_path, "property", params, *edits))
    assert sorted(found) == sorted(failing)


def _identifier(type_: str, identifier: str = "pkg:generic/x") -> list[dict[str, str]]:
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


def _energy(**props: str) -> dict[str, object]:
    description = {"type": "ai_EnergyConsumptionDescription", **props}
    return {
        "type": "ai_EnergyConsumption",
        "ai_trainingEnergyConsumption": [description],
    }


@pytest.mark.parametrize(
    ("prop", "value", "passes"),
    [
        ("ai_typeOfModel", None, False),
        ("ai_typeOfModel", ["transformer"], True),
        ("ai_typeOfModel", [" "], False),
        ("ai_useSensitivePersonalInformation", "no", True),
        ("ai_useSensitivePersonalInformation", "noAssertion", False),
        ("supportLevel", ["noAssertion"], False),
        ("supportLevel", ["noAssertion", "support"], True),
        ("supportLevel", ["noSupport"], True),
        ("software_copyrightText", "NONE", True),
        ("software_copyrightText", "NOASSERTION", False),
        ("name", "NoAssertionElement", True),
        ("name", " ", False),
        ("originatedBy", [BASE + "org"], True),
        ("originatedBy", [BASE + "nameless"], False),
        ("originatedBy", [BASE + "undefined"], False),
        ("originatedBy", [BASE + "imported"], True),
        ("originatedBy", [CORE + "SpdxOrganization"], True),
        ("suppliedBy", "https://spdx.org/", True),
        ("suppliedBy", BASE + "org", True),
        ("externalIdentifier", _identifier("packageUrl"), True),
        ("externalIdentifier", _identifier("other"), True),
        ("externalIdentifier", _identifier("packageUrl", " "), False),
        ("externalIdentifier", _identifier("cve"), False),
        ("externalIdentifier/packageUrl", _identifier("packageUrl"), True),
        ("externalIdentifier/packageUrl", _identifier("packageUrl", " "), False),
        ("externalIdentifier/packageUrl", _identifier("cpe23"), False),
        ("externalIdentifier/cve", _identifier("cve"), True),
        ("externalRef/securityPolicy", _reference("securityPolicy", "x"), True),
        ("externalRef/securityPolicy", _reference("securityPolicy", " "), False),
        ("externalRef/securityPolicy", _reference("license", "x"), False),
        ("software_primaryPurpose/model", "model", True),
        ("software_primaryPurpose/model", "file", False),
        ("software_primaryPurpose/model", None, False),
        ("software_additionalPurpose/data", ["model", "data"], True),
        ("externalRef", [{"type": "ExternalRef", "locator": ["x"]}], True),
        ("externalRef", [{"type": "ExternalRef", "comment": "x"}], False),
        (
            "ai_hyperparameter",
            [{"type": "DictionaryEntry", "key": "k", "value": "0"}],
            True,
        ),
        ("ai_hyperparameter", [{"type": "DictionaryEntry", "key": "k"}], False),
        (
            "ai_hyperparameter",
            [{"type": "DictionaryEntry", "key": "k", "value": " "}],
            False,
        ),
        ("ai_metric", [{"type": "DictionaryEntry", "key": "accuracy"}], False),
        ("ai_energyConsumption", {"type": "ai_EnergyConsumption"}, False),
        ("ai_energyConsumption", _energy(), False),
        (
            "ai_energyConsumption",
            _energy(ai_energyQuantity="0", ai_energyUnit="kilowattHour"),
            True,
        ),
        (
            "verifiedUsing",
            [{"type": "Hash", "algorithm": "sha256", "hashValue": "ab"}],
            True,
        ),
    ],
)
def test_property_values(
    tmp_path: Path, prop: str, value: object, passes: bool
) -> None:
    """A property counts only if its value says something."""
    checker = _check(
        tmp_path,
        "property",
        f"kind: ai_model, properties: [{prop}]",
        _set("model", **{prop.partition("/")[0]: value}),
        _add("Organization", "nameless"),
        *IMPORTED,
    )
    assert _failing(checker) == ([] if passes else ["model"])
    assert checker.compliant is passes
    assert checker.table_elements == [("A?", passes)]


def _entry(key: str) -> list[dict[str, str]]:
    return [{"type": "DictionaryEntry", "key": key}]


DISTRIBUTED = [
    _add("software_File", "file", software_copyrightText="(c)"),
    _link("dataset", "hasDistributionArtifact", "file"),
]


@pytest.mark.parametrize(
    ("params", "edits", "failing"),
    [
        ("properties: [dataset_datasetSize]", [], ["test-dataset", "dataset"]),
        (
            "properties: [dataset_datasetSize, dataset_knownBias]",
            [
                _set("dataset", dataset_datasetSize=0),
                _set("test-dataset", dataset_knownBias=["x"]),
            ],
            [],
        ),
        (
            "properties: [dataset_datasetType]",
            [_set("dataset", dataset_datasetType=["noAssertion"])],
            ["dataset"],
        ),
        # The key names the sensor
        (
            "properties: [dataset_sensor]",
            [
                _set("dataset", dataset_sensor=_entry("thermometer")),
                _set("test-dataset", dataset_sensor=_entry(" ")),
            ],
            ["test-dataset"],
        ),
        (
            "properties: [software_copyrightText]",
            DISTRIBUTED,
            ["test-dataset", "dataset"],
        ),
        (
            "properties: [software_copyrightText], via: [hasDistributionArtifact]",
            DISTRIBUTED,
            ["test-dataset"],
        ),
    ],
)
def test_any_property_and_via(
    tmp_path: Path, params: str, edits: list[Edit], failing: list[str]
) -> None:
    """One of the properties is enough, on a linked element too with ``via``."""
    checker = _check(tmp_path, "property", f"kind: dataset, {params}", *edits)
    assert _failing(checker) == failing


USED = "kind: dataset, relationships: [trainedOn, testedOn], direction: to"
PARENT = "kind: ai_model, relationships: [descendantOf]"
DESCENDED = f"{PARENT}, direction: to"
LICENSE = "kind: ai_model, relationships: [hasDeclaredLicense]"
CONCLUDED = "kind: ai_model, relationships: [hasConcludedLicense]"
LICENSING = "https://spdx.org/rdf/3.0.1/terms/ExpandedLicensing/"
ALIASES = "https://spdx.org/rdf/3.0.1/terms/Licensing/"
LISTED = "https://spdx.org/licenses/"


def _expression(text: str) -> Edit:
    return _add(
        "simplelicensing_LicenseExpression",
        "expr",
        simplelicensing_licenseExpression=text,
    )


def _link_to_license(text: str) -> Edit:
    """Add a license relationship with a license expression inside it."""
    license_ = {
        "type": "simplelicensing_LicenseExpression",
        "spdxId": BASE + "inside",
        "creationInfo": "_:creationinfo",
        "simplelicensing_licenseExpression": text,
    }
    ends = {"from": BASE + "model", "to": [license_]}
    return _add("Relationship", "rel", relationshipType="hasDeclaredLicense", **ends)


@pytest.mark.parametrize(
    ("params", "edits", "failing"),
    [
        (USED, [], []),
        (USED.replace(", testedOn", ""), [], ["test-dataset"]),
        (USED.replace("to", "from"), [], ["test-dataset", "dataset"]),
        ("kind: system, relationships: [contains, dependsOn]", [], []),
        (PARENT, [], ["model"]),
        (PARENT, [_link("app", "descendantOf", "model")], ["model"]),
        (PARENT, [_link("model", "descendantOf", CORE + "NoneElement")], []),
        (PARENT, [_link("model", "descendantOf", "dataset")], []),
        (PARENT, [_link("model", "descendantOf", "ghost")], ["model"]),
        (PARENT, [_link("model", "descendantOf", "model")], ["model"]),
        (PARENT, [*IMPORTED, _link("model", "descendantOf", "imported")], []),
        (LICENSE, [_link("model", "hasDeclaredLicense", "ghost")], ["model"]),
        (DESCENDED, [_link("ghost", "descendantOf", "model")], ["model"]),
        (DESCENDED, [_link("dataset", "descendantOf", "model")], []),
        # A component that the root does not reach, and a file, which is none
        (
            DESCENDED,
            [
                _add("software_Package", "floating"),
                _link("floating", "descendantOf", "model"),
            ],
            ["model"],
        ),
        (
            DESCENDED,
            [_add("software_File", "file"), _link("file", "descendantOf", "model")],
            [],
        ),
        (
            PARENT,
            [_link("model", "descendantOf", CORE + "NoAssertionElement")],
            ["model"],
        ),
        (
            LICENSE,
            [_link("model", "hasDeclaredLicense", LICENSING + "NoneLicense")],
            [],
        ),
        (
            LICENSE,
            [_expression("NOASSERTION"), _link("model", "hasDeclaredLicense", "expr")],
            ["model"],
        ),
        (LICENSE, [_link("model", "hasDeclaredLicense", LISTED + "MIT")], []),
        (CONCLUDED, [_link("model", "hasConcludedLicense", LISTED + "MIT")], []),
        *[
            (LICENSE, [_link("model", "hasDeclaredLicense", LISTED + id_)], ["model"])
            for id_ in ("", "NONE", "NOASSERTION", "MIT.html", "MIT.json", "a/MIT")
        ],
        # The license is written inside the relationship
        (LICENSE, [_link_to_license("MIT")], []),
        (LICENSE, [_link_to_license("NOASSERTION")], ["model"]),
        # Not a license relationship
        (PARENT, [_link("model", "descendantOf", LISTED + "MIT")], ["model"]),
        (LICENSE, [_link("model", "hasDeclaredLicense", ALIASES + "None")], []),
        (
            LICENSE,
            [_link("model", "hasDeclaredLicense", ALIASES + "NoAssertion")],
            ["model"],
        ),
    ],
)
def test_relationships(
    tmp_path: Path, params: str, edits: list[Edit], failing: list[str]
) -> None:
    """The component is at the given end, and the other end says something."""
    checker = _check(tmp_path, "relationship", params, *edits)
    assert _failing(checker) == failing


ANY_OF_TWO = (
    "probes: [{{name: require_property, params: {{kind: {0}, properties: [{1}]}}}}, "
    "{{name: require_relationship, params: "
    "{{kind: {0}, relationships: [trainedOn], direction: to}}}}]"
)


def test_reports_of_require_any(tmp_path: Path, reports: Reports) -> None:
    """Reports show the rule like one with a single probe."""
    checker = _check(
        tmp_path, "any", ANY_OF_TWO.format("dataset", "dataset_intendedUse")
    )
    for report in reports(checker):
        assert "A? (1): TestData" in report
    (result,) = checker.output_json()["ruleResults"]
    finding = {"id": f"{BASE}test-dataset", "name": "TestData", "note": ""}
    assert result == {"id": RULE_ID, "outcome": "missing", "findings": [finding]}
    results = checker.output_sarif()["runs"][0]["results"]
    (sarif,) = [r for r in results if r["ruleId"] == RULE_ID]
    (location,) = sarif["locations"]
    assert location["logicalLocations"][0]["name"] == f"{BASE}test-dataset"

    checker = _check(
        tmp_path, "any", ANY_OF_TWO.format("ai_model", "name"), *APPLICATION
    )
    (entry,) = checker.output_json()["conformanceMessages"]
    assert entry["message"].endswith("that they are about: ai_model.")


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
        ("description", [_set("sbom", description="x")], True),
        ("dataLicense", [_set("doc", dataLicense=LISTED + "CC0-1.0")], True),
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
        ("createdBy.name", [], True),
        ("createdBy.name", [_set("org", name=" ")], False),
        ("createdBy.externalIdentifier/email", [], False),
        (
            "createdBy.externalIdentifier/email",
            [_set("org", externalIdentifier=_identifier("email"))],
            True,
        ),
        ("createdUsing.name", [*TOOL, _add("Tool", "tool", name="T")], True),
        ("createdUsing.name", [*TOOL, _add("Tool", "tool")], False),
        ("rootElement", [], True),
        ("rootElement", [_set("doc", rootElement=[BASE + "ghost"])], False),
    ],
)
def test_document_property(
    tmp_path: Path, prop: str, edits: list[Edit], passes: bool
) -> None:
    """The document, its root SBOM and their creation information are read."""
    checker = _check(tmp_path, "document_property", f"properties: [{prop}]", *edits)
    assert _failing(checker) == ([] if passes else ["document"])


UNREACHABLE = "No component of kind 'ai_model' is reachable from the SBOM root."


@pytest.mark.parametrize(
    ("kind", "edits", "outcome", "note"),
    [
        ("ai_model", APPLICATION, "not-applicable", ""),
        ("ai_model", [_drop("rel-contains")], "missing", UNREACHABLE),
        (
            "system",
            [*NO_PACKAGE, _link("file", "dependsOn", "app")],
            "missing",
            "No root element of the SBOM is a package.",
        ),
        (
            "ai_model",
            NO_PACKAGE,
            "missing",
            "No component is reachable from the SBOM root, so none was evaluated.",
        ),
    ],
)
def test_no_component_of_the_kind(
    tmp_path: Path, kind: str, edits: list[Edit], outcome: str, note: str
) -> None:
    """A rule applies unless the SBOM has no component of its kind. A document
    to which no requirement applies is not conformant."""
    checker = _check(tmp_path, "property", f"kind: {kind}, properties: [name]", *edits)
    result = checker.rule_results()[RULE_ID]
    assert result.outcome == outcome
    assert [f.note for f in result.findings] == ([note] if note else [])
    listed = [("A?", [(note, "document")])] if note and edits != NO_PACKAGE else []
    assert checker.all_components_without_info == listed
    assert not checker.compliant
    advisory = f"Advisory: {note} So the rules about the system could not be met."
    messages = [m.validation_message for m in checker.conformance_messages]
    assert (advisory in messages) is (kind == "system")
    if outcome == "not-applicable":
        assert not checker.table_elements
        results = checker.output_sarif()["runs"][0]["results"]
        (sarif,) = [r for r in results if r["kind"] == "notApplicable"]
        assert "no component of the kind that the rule is about: ai_model" in (
            sarif["message"]["text"]
        )


def _root(*names: str) -> Edit:
    """Make elements the roots of the SBOM."""
    return _set("sbom", rootElement=[BASE + name for name in names])


ROOT_ADVISORY = (
    "Advisory: {}. This tool reads it as the system as well, so the rules about "
    "the system were evaluated on it too: SBOM-DEMO-C-001. This is the reading of "
    "this tool; it is not taken from the standard."
)
MODEL_ROOT = "'Model', a root of the SBOM, is read as an AI model"
DATASET_ROOT = "'TrainingData', a root of the SBOM, is read as a dataset"
UNNAMED_ROOT = f"'{BASE}model', a root of the SBOM, is read as an AI model"


@pytest.mark.parametrize(
    ("kind", "edits", "roots", "models"),
    [
        ("system", [], [], []),
        ("system", [_root("model")], [MODEL_ROOT], ["Model"]),
        ("system", [_root("dataset")], [DATASET_ROOT], []),
        (
            "system",
            [_root("dataset", "app", "model"), _set("model", name=None)],
            [UNNAMED_ROOT, DATASET_ROOT],
            [BASE + "model"],
        ),
        ("ai_model", [_root("model")], [], []),  # No rule about the system
    ],
)
def test_root_of_another_kind_is_reported(
    tmp_path: Path, kind: str, edits: list[Edit], roots: list[str], models: list[str]
) -> None:
    """A root that is a model or a dataset gets an advisory if a rule about the
    system was evaluated on it; the reports list such models."""
    checker = _check(tmp_path, "property", f"kind: {kind}, properties: [name]", *edits)
    messages = [m.validation_message for m in checker.conformance_messages]
    assert messages == [ROOT_ADVISORY.format(root) for root in roots]
    assert checker.system_judged_by_model == models
    assert checker.output_json().get("systemJudgedByModel", []) == models
    properties = checker.output_sarif()["runs"][0]["properties"]
    assert properties.get("systemJudgedByModel", []) == models


Reports = Callable[[RuleBasedChecker], tuple[str, str]]


@pytest.fixture(name="reports")
def fixture_reports(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> Reports:
    """Give the verbose text report and the HTML report, without escapes."""
    monkeypatch.setitem(SUPPORTED_COMPLIANCE_STANDARDS_DESC, "demo", "Demo")

    def render(checker: RuleBasedChecker) -> tuple[str, str]:
        checker.print_table_output(verbose=True)
        checker.print_components_missing_info()
        return capsys.readouterr().out, unescape(checker.output_html())

    return render


def test_reports_say_that_no_requirement_applies(
    tmp_path: Path, reports: Reports
) -> None:
    """Every report says why an SBOM without a component of the kind fails."""
    params = "kind: ai_model, properties: [name]"
    checker = _check(tmp_path, "property", params, *APPLICATION)
    message = "it has no component of the kinds that they are about: ai_model."
    (entry,) = checker.output_json()["conformanceMessages"]
    texts = [r["message"]["text"] for r in checker.output_sarif()["runs"][0]["results"]]
    for report in (entry["message"], " ".join(texts), *reports(checker)):
        assert message in report


@pytest.mark.parametrize(
    ("kind", "edits", "entry"),
    [
        ("dataset", [], "A? (2): TestData, TrainingData"),
        ("ai_model", [_set("model", name=None)], f"A? (1): {BASE}model"),
        ("ai_model", [_drop("rel-contains")], f"A? (1): {UNREACHABLE}"),
    ],
)
def test_reports_list_what_a_rule_found(
    tmp_path: Path, reports: Reports, kind: str, edits: list[Edit], entry: str
) -> None:
    """The text and HTML reports list the components, or the note, of a rule."""
    params = f"kind: {kind}, properties: [comment]"
    checker = _check(tmp_path, "property", params, *edits)
    for report in reports(checker):
        assert "Missing required information in these components:" in report
        assert entry in report


@pytest.mark.parametrize(
    ("provision", "listed", "sarif"),
    [
        ("recommendation", True, ("fail", "warning")),
        ("permission", False, ("informational", "none")),
    ],
)
def test_reports_tell_advisory_from_required_information(
    tmp_path: Path,
    reports: Reports,
    provision: str,
    listed: bool,
    sarif: tuple[str, str],
) -> None:
    """What a conformant SBOM lacks is listed only if it is recommended, whether
    the rule is about a kind of component or about all of them; the outcome is
    given for a permission too."""
    params = "kind: ai_model, properties: [comment]"
    spec = _spec(tmp_path, "property", params, provision=provision)
    attribute = ProbeRef(
        name="require_component_attribute", params={"attribute": "version"}
    )
    rule = replace(spec.rules[0], number=2, probe=attribute)
    checker = RuleBasedChecker(
        str(AI),
        compliance=replace(spec, rules=(*spec.rules, rule)),
        sbom_spec="spdx3",
    )
    assert checker.compliant
    assert not checker.all_components_without_info
    for report in reports(checker):
        assert "Missing required" not in report
        _, *lists = report.split("Missing recommended information in")
        assert len(lists) == listed
        for text in ("A? (1): Model", "version ("):
            assert (text in report) is listed
            assert all(text in entries for entries in lists)
    assert bool(checker.components_without_advisory_info) is listed
    assert checker.table_elements == [("A?", False)] * 2
    outcomes = [result["outcome"] for result in checker.output_json()["ruleResults"]]
    assert outcomes == ["missing"] * 2
    results = checker.output_sarif()["runs"][0]["results"]
    assert {
        (result["kind"], result["level"])
        for result in results
        if result["ruleId"].startswith("SBOM-DEMO")
    } == {sarif}


def _property(kind: str, name: str) -> ProbeRef:
    params = {"kind": kind, "properties": [name]}
    return ProbeRef(name="require_property", params=params)


def _attribute(name: str) -> ProbeRef:
    return ProbeRef(name="require_component_attribute", params={"attribute": name})


CREATED_USING = ProbeRef(
    name="require_document_property", params={"properties": ["createdUsing"]}
)
COMMENT = _property("dataset", "comment")
SUMMARY = _property("dataset", "summary")
ATTR_VERSION = _attribute("version")


def _check_sub_rules(  # pylint: disable=too-many-arguments
    tmp_path: Path,
    aggregation: Aggregation,
    probes: tuple[ProbeRef, ...],
    *,
    provision: Provision = "requirement",
    own_probe: ProbeRef | None = None,
    edits: Sequence[Edit] = (),
) -> RuleBasedChecker:
    """Check the AI fixture against rule A?, after its sub-rules A1?, A2? etc.
    in the spec, which are recommendations."""
    sbom = json.loads(AI.read_text(encoding="utf-8"))
    for edit in edits:
        edit(sbom["@graph"])
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(sbom), encoding="utf-8")
    spec = _spec(tmp_path, "property", "kind: dataset, properties: [name]")
    rule = replace(
        spec.rules[0],
        aggregation=aggregation,
        provision=provision,
        element_id="version",
        probe=own_probe,
    )
    subs = [
        SpecRule(
            number=1,
            sub=i,
            parent=rule.slug,
            slug=f"demo-a{i}",
            spec_category="c",
            competency_question=f"A{i}?",
            provision="recommendation",
            probe=probe,
        )
        for i, probe in enumerate(probes, 1)
    ]
    return RuleBasedChecker(
        str(path), compliance=replace(spec, rules=(*subs, rule)), sbom_spec="spdx3"
    )


@pytest.mark.parametrize(
    ("aggregation", "probes", "provision", "rows", "listed"),
    [
        ("any-of", (COMMENT, _property("dataset", "name")), "requirement", "TFT", ""),
        ("any-of", (COMMENT, SUMMARY), "requirement", "FFF", "TestData"),
        ("any-of", (COMMENT, SUMMARY), "recommendation", "FFF", "TestData"),
        ("all-of", (COMMENT, SUMMARY), "permission", "FFF", ""),
        ("any-of", (ATTR_VERSION, ATTR_VERSION), "permission", "FFF", ""),
        (
            "any-of",
            (ATTR_VERSION, ATTR_VERSION),
            "recommendation",
            "FFF",
            "TrainingData",
        ),
        ("any-of", (ATTR_VERSION, _attribute("name")), "requirement", "TFT", ""),
        (
            "all-of",
            (ATTR_VERSION, _attribute("name")),
            "requirement",
            "FFT",
            "TrainingData",
        ),
        ("any-of", (ATTR_VERSION, CREATED_USING), "requirement", "FFF", "TrainingData"),
        ("all-of", (CREATED_USING, COMMENT), "requirement", "FFF", "TestData"),
        ("any-of", (CREATED_USING, CREATED_USING), "requirement", "FFF", ""),
    ],
)
def test_reports_list_what_a_roll_up_found(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    tmp_path: Path,
    reports: Reports,
    aggregation: Aggregation,
    probes: tuple[ProbeRef, ...],
    provision: Provision,
    rows: str,
    listed: str,
) -> None:
    """The components of a roll-up are listed by its provision, not those of its
    sub-rules, whose rows are marked."""
    comment = _set("dataset", comment="c")
    checker = _check_sub_rules(
        tmp_path, aggregation, probes, provision=provision, edits=[comment]
    )
    assert checker.table_elements == [
        (label, row == "T") for label, row in zip(("A?", "A1?", "A2?"), rows)
    ]
    assert checker.sub_rule_rows == {1, 2}
    lists = [checker.all_components_without_info]
    lists.append(checker.components_without_advisory_info)
    if provision != "requirement":
        lists.reverse()
    assert [
        [(label, ", ".join(sorted(name for name, _ in found))) for label, found in part]
        for part in lists
    ] == [[("A?", listed)] if listed else [], []]
    for report in reports(checker):
        assert "  - A1?" in report
        assert "- A?" not in report
        assert 'Rows that start with "-" do not count on their own' in report
        assert ("in these components:" in report) is bool(listed)


def test_reports_of_a_self_only_rule(tmp_path: Path, reports: Reports) -> None:
    """The sub-rules of a self-only rule are reported like any other rule."""
    name = _property("dataset", "name")
    checker = _check_sub_rules(tmp_path, "self-only", (COMMENT,), own_probe=name)
    assert checker.table_elements == [("A?", True), ("A1?", False)]
    assert not checker.sub_rule_rows
    assert not checker.all_components_without_info
    assert [label for label, _ in checker.components_without_advisory_info] == ["A1?"]
    for report in reports(checker):
        assert "Rows that start" not in report


def test_kind_of_a_roll_up(tmp_path: Path) -> None:
    """The kind of its sub-rules is named if no component has it."""
    model = _property("ai_model", "name")
    checker = _check_sub_rules(tmp_path, "any-of", (model, model), edits=APPLICATION)
    (entry,) = checker.output_json()["conformanceMessages"]
    assert entry["message"].endswith("that they are about: ai_model.")
    results = checker.output_sarif()["runs"][0]["results"]
    (sarif,) = [r for r in results if r["kind"] == "notApplicable"]
    assert sarif["message"]["text"].endswith("that the rule is about: ai_model.")


def test_sarif_of_an_inapplicable_sub_rule(tmp_path: Path) -> None:
    """The results of a roll-up say nothing about a sub-rule without any."""
    probes = (_property("ai_model", "name"), CREATED_USING)
    checker = _check_sub_rules(tmp_path, "any-of", probes, edits=APPLICATION)
    rules = checker.output_sarif()["runs"][0]["tool"]["driver"]["rules"]
    kinds = {
        (rule["id"], link["target"]["id"]): link["kinds"]
        for rule in rules
        for link in rule.get("relationships", [])
        if link["target"]["id"].startswith(RULE_ID)
    }
    assert kinds == {
        (RULE_ID, f"{RULE_ID}.1"): ["relevant"],
        (f"{RULE_ID}.1", RULE_ID): ["relevant"],
        (RULE_ID, f"{RULE_ID}.2"): ["superset"],
        (f"{RULE_ID}.2", RULE_ID): ["subset"],
    }


PROBES = [
    ("property", f"kind: component, {VERSION}"),
    ("relationship", "kind: component, relationships: [contains]"),
    ("relationship_statement", "kind: component, relationships: [contains]"),
    ("document_property", "properties: [createdUsing]"),
    ("spec_version", "minimum: 3.0.1"),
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


def test_sarif_locates_a_component_as_a_package(tmp_path: Path) -> None:
    """A finding points at the component of the kind."""
    params = "kind: ai_model, properties: [comment]"
    run = _check(tmp_path, "property", params).output_sarif()["runs"][0]
    assert run["results"][0]["locations"][0]["logicalLocations"] == [
        {
            "name": BASE + "model",
            "kind": "package",
            "properties": {"elementName": "Model"},
        }
    ]


def test_element_id_does_not_widen_the_component_lists(tmp_path: Path) -> None:
    """A rule about datasets does not list other components without the element."""
    path = tmp_path / "demo.yaml"
    _spec(tmp_path, "property", f"kind: ai_model, {VERSION}")
    text = path.read_text(encoding="utf-8")
    path.write_text(
        text.replace("spec_category", "element_id: version\n    spec_category")
    )
    checker = RuleBasedChecker(str(AI), compliance=load_spec(path), sbom_spec="spdx3")
    assert checker.components_without_versions
    assert not checker.all_components_without_info
    assert checker.compliant


DEPENDS_ON = RelationshipPattern(relationships=("dependsOn",))


def test_every_checker_has_the_accessors() -> None:
    """A checker that is not rule-based can be read by the probes too."""
    checker: CheckerProtocol = BSIChecker(str(AI), sbom_spec="spdx3")
    model = [("Model", BASE + "model")]
    assert checker.components_without_property("ai_model", ["comment"]) == model
    assert checker.components_without_relationship("ai_model", DEPENDS_ON) == model
    assert not checker.document_declares(["createdUsing"])


@pytest.mark.parametrize(
    ("probe", "params", "message"),
    [
        ("property", f"kind: model, {VERSION}", "kind must be one of"),
        ("property", f"kind: [dataset], {VERSION}", "kind must be one of"),
        ("property", "kind: dataset, properties: []", "must be a non-empty list"),
        ("property", "kind: dataset, properties: name", "must be a non-empty list"),
        ("property", "kind: dataset, properties: [1]", r"names: \[1\]"),
        ("property", "kind: dataset, properties: [ai_domain]", "'ai_domain'"),
        ("property", "kind: dataset, properties: [packageVersion]", "'packageV"),
        ("property", "kind: dataset, properties: [get_id]", "'get_id'"),
        ("property", "kind: dataset, properties: [name], via: [has]", "via has"),
        ("property", "kind: dataset, properties: [spdxId, name]", r"\['spdxId'\]"),
        ("document_property", "properties: [creationInfo]", "every element has"),
        ("relationship", "kind: x, relationships: [contains]", "kind must be"),
        ("relationship", "kind: dataset, relationships: [CONTAINS]", "'CONTAINS'"),
        (
            "relationship",
            "kind: dataset, relationships: [contains], direction: up",
            "direction must be 'from' or 'to'; got 'up'",
        ),
        ("document_property", "properties: [suppliedBy]", "'suppliedBy'"),
        ("spec_version", "minimum: 3.0", "a version like '3.0.1'; got 3.0"),
        ("spec_version", "minimum: 3.0.1-rc1", "got '3.0.1-rc1'"),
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


def test_params_of_a_spec_not_loaded_from_a_file(tmp_path: Path) -> None:
    """A spec built in code has its params checked by the checker."""
    spec = _spec(tmp_path, *PROBES[1])
    assert spec.rules[0].probe
    spec.rules[0].probe.params["relationships"] = ["nope"]
    for sbom, sbom_spec in ((AI, "spdx3"), (SPDX2, "spdx2")):
        with pytest.raises(ValueError, match="unknown SPDX 3 names"):
            RuleBasedChecker(str(sbom), compliance=spec, sbom_spec=sbom_spec)

    spec = _spec(tmp_path, "property", "kind: ai_model, properties: [name]")
    assert spec.rules[0].probe
    spec.rules[0].probe.params.update(properties=("name",), via=None)
    assert RuleBasedChecker(str(AI), compliance=spec, sbom_spec="spdx3").compliant
