# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Tests for the overrides of a probe for an SBOM specification."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import replace
from html import unescape
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest

from ntia_conformance_checker import RuleBasedChecker, SbomChecker
from ntia_conformance_checker.constants import SUPPORTED_COMPLIANCE_STANDARDS_DESC
from ntia_conformance_checker.registry import get_spec
from ntia_conformance_checker.spec import ProbeRef, SpecMaturity
from ntia_conformance_checker.spec_loader import SpecLoadError, load_spec

if TYPE_CHECKING:
    from ntia_conformance_checker.spec import Spec, Status

DATA = Path(__file__).parent / "data"
RULES = Path(__file__).parent.parent / "ntia_conformance_checker" / "rules"
SPDX2 = DATA / "no_elements_missing/SPDXJSONExample-v2.3.spdx.json"
SPDX3 = DATA / "spdx3/no_elements_missing.json"
NO_SUPPLIER = DATA / "spdx3/missing_supplier_name.json"
NO_SUPPLIER2 = DATA / "missing_supplier_name/SPDXJSONExample-v2.3.spdx.json"
DATASET = "CO2 Emissions dataset"
TERMS = "https://spdx.org/rdf/3.0.1/terms/"
UNDEFINED = "https://example.com/undefined"

ATTRIBUTE = "{{ name: require_{0}_attribute, params: {{ attribute: {1} }}{2} }}"
PROPERTY = "{ name: require_property, params: { kind: component, properties: [%s] } }"
DOCUMENT = "{ name: require_document_property, params: { properties: [%s] } }"


def _probe(scope: str, attribute: str, override: str = "") -> str:
    """The ``probe`` key of a presence rule, with the keys of ``override``."""
    return "probe: " + ATTRIBUTE.format(scope, attribute, override and f", {override}")


def _supplier(override: str = "") -> str:
    """The ``probe`` key of a supplier rule."""
    return _probe("component", "supplier", override)


def _author(override: str = "") -> str:
    """The ``probe`` key of an author rule."""
    return _probe("document", "author", override)


SPEC = """
spec: {{ id: demo, title: Demo{sbom_specs} }}
categories: [{{ id: c, code: C, title: C }}]
rules:
  - {{ number: 1, slug: demo-a, spec_category: c, competency_question: "A?", {a} }}
  - {{ number: 2, slug: demo-b, spec_category: c, competency_question: "B?", {b} }}
"""


def _load(tmp_path: Path, a: str, b: str = _author(), sbom_specs: str = "") -> Spec:
    """Load a spec with two rules, given the keys that differ."""
    path = tmp_path / "demo.yaml"
    path.write_text(SPEC.format(a=a, b=b, sbom_specs=sbom_specs), encoding="utf-8")
    return load_spec(path)


@pytest.mark.parametrize(
    ("sbom", "supplier", "author", "passes"),
    [
        (SPDX3, "summary", "comment", False),  # stricter than presence
        (NO_SUPPLIER, "name", "name", True),  # weaker than presence
        (SPDX2, "summary", "comment", True),  # probe: SPDX 3 probes cannot read it
    ],
)
def test_reports_agree_with_the_rule_result(  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-locals
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    sbom: Path,
    supplier: str,
    author: str,
    passes: bool,
) -> None:
    """SPDX 3 is evaluated by its override, and every report shows its result."""
    monkeypatch.setitem(SUPPORTED_COMPLIANCE_STANDARDS_DESC, "demo", "Demo")
    spec = _load(
        tmp_path,
        _supplier(f"spdx3: {PROPERTY % supplier}"),
        _author(f"spdx3: {DOCUMENT % author}"),
    )
    sbom_spec = "spdx2" if sbom is SPDX2 else "spdx3"
    checker = RuleBasedChecker(str(sbom), compliance=spec, sbom_spec=sbom_spec)

    assert checker.MIN_ELEMENTS == ["supplier"]
    assert checker.compliant is passes
    assert checker.table_elements == [("A?", passes), ("B?", passes)]
    names = [DATASET][passes:]
    listed = [
        (info, [name for name, _ in components])
        for info, components in (checker.all_components_without_info)
    ]
    assert [name for name, _ in checker.components_without_suppliers] == names
    assert listed == ([] if passes else [("supplier", names)])
    assert checker.doc_author is passes

    report = checker.output_json()
    assert report["authorNameProvided"] is passes
    assert report["componentSuppliers"] == {
        "nonconformantComponents": names,
        "allProvided": passes,
    }
    outcome = "present" if passes else "missing"
    assert [r["outcome"] for r in report["ruleResults"]] == [outcome] * 2
    results = checker.output_sarif()["runs"][0]["results"]
    kind = "pass" if passes else "fail"
    assert {r["ruleId"]: r["kind"] for r in results} == {
        "SBOM-DEMO-C-001": kind,
        "SBOM-DEMO-C-002": kind,
    }

    checker.print_table_output(verbose=True)
    checker.print_components_missing_info()
    for text in (capsys.readouterr().out, unescape(checker.output_html())):
        assert (f"supplier (1): {DATASET}" in text) is not passes
        assert ("Missing required information" in text) is not passes


def test_override_for_spdx2(tmp_path: Path) -> None:
    """SPDX 2 is evaluated by its override, and SPDX 3 by the probe itself."""
    name = ATTRIBUTE.format("component", "name", "")
    spec = _load(tmp_path, _supplier(f"spdx2: {name}"))
    for sbom, sbom_spec, passes in (
        (NO_SUPPLIER2, "spdx2", True),
        (NO_SUPPLIER, "spdx3", False),
    ):
        checker = RuleBasedChecker(str(sbom), compliance=spec, sbom_spec=sbom_spec)
        assert checker.table_elements == [("A?", passes), ("B?", True)]
        assert (not checker.components_without_suppliers) is passes
        assert (not checker.all_components_without_info) is passes
        assert checker.output_json()["componentSuppliers"]["allProvided"] is passes


OTHER = _author(f"spdx3: {DOCUMENT % 'name'}")
DATASETS = (PROPERTY % "name").replace("component", "dataset")
TIMESTAMP = ATTRIBUTE.format("document", "timestamp", "")
NESTED = ATTRIBUTE.format("document", "timestamp", f", spdx2: {DOCUMENT % 'name'}")
ANY = ", ".join(ATTRIBUTE.format("component", e, "") for e in ("supplier", "name"))
ANY_ATTRIBUTE = f"{{ name: require_any, params: {{ probes: [{ANY}] }} }}"
SUPPLIER = ATTRIBUTE.format("component", "supplier", "")
AUTHOR = ATTRIBUTE.format("document", "author", "")
UNSHARED = (
    "rule 'demo-b' reads 'supplier' in a require_any probe or an override, which "
    "does not see what the override for 'spdx3' finds"
)
ACCEPT = "accept_with_advisory: [%s]"
TRAINED = (
    "{ name: require_relationship, params: { kind: component, "
    "relationships: [trainedOn], direction: to } }"
)


def _accept(probe: str, value: str) -> str:
    """The YAML of a probe, with a value of ``accept_with_advisory``."""
    return probe.replace(", params:", f", accept_with_advisory: {value}, params:", 1)


DEPENDENCIES = ATTRIBUTE.format("document", "dependency_relationship", "")
ANY_DEPENDENCY = (
    f"{{ name: require_any, params: {{ probes: [{DEPENDENCIES}, {DEPENDENCIES}] }} }}"
)
SPDX3_ONLY = ", sbom_specs: [spdx3]"
SPDX2_ONLY = ", sbom_specs: [spdx2]"
ABOUT = "the override for 'spdx3' is about {0!r}, but the probe is about {1!r}"
# case: (keys of rule demo-a, of rule demo-b, sbom_specs, start of the message)
_REJECTED = {
    "not a probe": (_author("spdx3: 3"), _author(), "", "probe.spdx3: probe must"),
    "unknown probe": (
        _author("spdx3: { name: nope }"),
        _author(),
        "",
        "probe.spdx3: probe.name 'nope' is not a registered probe",
    ),
    "unknown property": (
        _author(f"spdx3: {DOCUMENT % 'nope'}"),
        _author(),
        "",
        "probe.spdx3: probe 'require_document_property'",
    ),
    "another element": (
        _author(f"spdx3: {TIMESTAMP}") + ", element_id: author",
        _supplier(),
        "",
        "probe.spdx3: element_id 'author' differs",
    ),
    "unknown override": (
        _author(f"spdx4: {DOCUMENT % 'name'}"),
        _supplier(),
        "",
        "unknown key(s) in probe: ['spdx4']; besides ['accept_with_advisory', "
        "'name', 'params'], it can have an override for one of ['spdx2', 'spdx3']",
    ),
    "nested override": (
        _author(f"spdx3: {NESTED}"),
        _supplier(),
        "",
        "probe.spdx3: an override cannot have overrides",
    ),
    "document and component": (
        _author(f"spdx3: {PROPERTY % 'name'}"),
        _supplier(),
        "",
        ABOUT.format("component", "document"),
    ),
    "another kind": (
        _supplier(f"spdx3: {DATASETS}"),
        _author(),
        "",
        ABOUT.format("dataset", "component"),
    ),
    "only spdx3": (
        OTHER,
        _supplier(),
        SPDX3_ONLY,
        "the override for 'spdx3' needs a spec that is checked on 'spdx3' and on "
        "another SBOM specification; sbom_specs is ['spdx3']",
    ),
    "only spdx2": (
        OTHER,
        _supplier(),
        SPDX2_ONLY,
        "the override for 'spdx3' needs a spec that is checked on 'spdx3' and",
    ),
    "same as probe": (
        _author(f"spdx3: {ATTRIBUTE.format('document', 'author', '')}"),
        _supplier(),
        "",
        "the override for 'spdx3' is the same as the probe",
    ),
    "same element in require_any": (
        _supplier(f"spdx3: {PROPERTY % 'name'}"),
        f"probe: {ANY_ATTRIBUTE}",
        "",
        UNSHARED,
    ),
    "same element in the require_any of an override": (
        _supplier(f"spdx3: {PROPERTY % 'name'}"),
        _probe("component", "name", f"spdx3: {ANY_ATTRIBUTE}"),
        "",
        UNSHARED,
    ),
    "same element in an override": (
        _supplier(f"spdx3: {PROPERTY % 'name'}"),
        _probe("component", "name", f"spdx3: {SUPPLIER}"),
        "",
        UNSHARED,
    ),
    "same element of the document in an override": (
        OTHER,
        _probe("document", "timestamp", f"spdx3: {AUTHOR}"),
        "",
        "rule 'demo-b' reads 'author' in a",
    ),
    "same element, another kind": (
        _supplier(),
        _supplier().replace("supplier }", "supplier, kind: system }"),
        "",
        "rule 'demo-b' reads 'supplier' too, of kind 'system', not 'component'",
    ),
    "not a kind of SPDX 2": (
        _supplier().replace("supplier }", "supplier, kind: dataset }"),
        _author(),
        "",
        "probe 'require_component_attribute': kind must be one of ['component', "
        "'system']; got 'dataset'",
    ),
    "second override": (
        _supplier(f"spdx2: {PROPERTY % 'name'}, spdx3: {SUPPLIER}"),
        _author(),
        "",
        "the override for 'spdx3' is the same as the probe",
    ),
    **{
        f"accept {value}": (
            _author(f"spdx3: {_accept(DOCUMENT % 'createdBy', value)}"),
            _supplier(),
            "",
            f"probe.spdx3: probe.accept_with_advisory must be a list {message}",
        )
        for value, message in {
            "true": "of distinct values from ['imported', 'no_assertion']; got True",
            "[nope]": "of distinct",
            "[imported, imported]": "of distinct",
        }.items()
    },
    "accept in a probe without sources": (
        _probe("component", "name", ACCEPT % "no_assertion"),
        _author(),
        "",
        "accept_with_advisory needs a probe of SPDX 3 properties, of the ",
    ),
    "accept an imported attribute": (
        _supplier(ACCEPT % "imported"),
        _author(),
        "",
        "accept_with_advisory: only no_assertion fits this attribute",
    ),
    **{
        f"agent_types {types} of {attribute}": (
            _probe("document", attribute).replace(
                " }", f", agent_types: {types} }}", 1
            ),
            _supplier(),
            "",
            f"probe 'require_document_attribute': agent_types {message}",
        )
        for attribute, types, message in (
            ("author", "[Tool]", "must be a list of distinct values from ['Person'"),
            ("author", "Person", "must be a list"),
            ("author", "[]", "must be a list"),
            ("author", "[Person, Person]", "must be a list"),
            ("timestamp", "[Person]", "needs the attribute 'author'"),
        )
    },
    "same element, another type of agent": (
        _author().replace(" }", ", agent_types: [Person] }", 1),
        _author(),
        "",
        "rule 'demo-b' reads 'author' too, with other params or another accept_with",
    ),
    "accept in a require_any of the document": (
        f"probe: {_accept(ANY_DEPENDENCY, '[no_assertion]')}",
        _supplier(),
        "",
        "accept_with_advisory needs a probe of SPDX 3 properties, of the ",
    ),
    "same element, another acceptance": (
        _supplier(ACCEPT % "no_assertion"),
        _supplier(),
        "",
        "rule 'demo-b' reads 'supplier' too, with other params or another accept_with",
    ),
    "accept without sources, relationship to it": (
        _supplier(f"spdx3: {_accept(TRAINED, '[no_assertion]')}"),
        _author(),
        "",
        "accept_with_advisory needs a probe of SPDX 3 properties, of the ",
    ),
    "accept no assertion of the document": (
        _author(f"spdx3: {_accept(DOCUMENT % 'createdBy', '[no_assertion]')}"),
        _supplier(),
        "",
        "accept_with_advisory: no_assertion needs a probe of components",
    ),
    "accept imported dependencies": (
        _probe("document", "dependency_relationship", ACCEPT % "imported"),
        _supplier(),
        "",
        "accept_with_advisory: only no_assertion fits this attribute",
    ),
    "SPDX 3 probe for SPDX 2": (
        _supplier(f"spdx2: {PROPERTY % 'suppliedBy'}"),
        _author(),
        "",
        "probe 'require_property' reads SPDX 3 only, but would run on 'spdx2'",
    ),
    "SPDX 3 probe for SPDX 2 in require_any": (
        "probe: { name: require_any, params: { probes: "
        f"[{SUPPLIER}, {PROPERTY % 'suppliedBy'}] }} }}",
        _author(),
        "",
        "probe 'require_property' reads SPDX 3 only, but would run on 'spdx2'",
    ),
    "same element, another result": (
        OTHER,
        _author(),
        "",
        "rule 'demo-b' reads 'author' too, with another override for 'spdx3'",
    ),
}


@pytest.mark.parametrize(
    ("a", "b", "sbom_specs", "message"), _REJECTED.values(), ids=_REJECTED.keys()
)
def test_loader_rejects(
    tmp_path: Path, a: str, b: str, sbom_specs: str, message: str
) -> None:
    """An override that is not a probe, or does not fit, is a load error."""
    expected = re.escape(f"demo.yaml: rule 'demo-a': {message}")
    with pytest.raises(SpecLoadError, match=expected):
        _load(tmp_path, a, b, sbom_specs)


def test_loader_accepts(tmp_path: Path) -> None:
    """Rules that read the same element can share an override."""
    spec = _load(tmp_path, OTHER, OTHER, ", sbom_specs: [spdx2, spdx3]")
    first, second = (rule.probe for rule in spec.rules)
    assert first and second and first.overrides == second.overrides
    assert list(first.overrides) == ["spdx3"]
    assert spec.rules[0].probe_for("spdx2") is first
    assert spec.rules[0].probe_for("spdx3") is first.overrides["spdx3"]
    types = ("[Person, Organization]", "[Organization, Person]")
    a, b = (_author().replace(" }", f", agent_types: {t} }}", 1) for t in types)
    assert len(_load(tmp_path, a, b).rules) == 2
    example = load_spec(RULES / "_example.yaml")
    overridden = [r.slug for r in example.rules if r.probe and r.probe.overrides]
    assert overridden == ["demo-author-missing"]
    with pytest.raises(
        SpecLoadError, match=r"unknown key\(s\) in rules\[\]: \['probe_"
    ):
        _load(tmp_path, f"{_author()}, probe_spdx3: {DOCUMENT % 'name'}")


@pytest.mark.parametrize(
    ("a", "b"),
    [
        # Rule a reads the element in its own override
        (_supplier(f"spdx3: {ANY_ATTRIBUTE}"), _author()),
        # Rule b reads it in a require_any, but not on SPDX 3
        (
            _supplier(f"spdx3: {PROPERTY % 'name'}"),
            f"probe: {ANY_ATTRIBUTE[:-1]}, spdx3: {PROPERTY % 'summary'} }}",
        ),
        # Neither probe reads an attribute
        (
            f"probe: {(PROPERTY % 'name')[:-1]}, spdx2: {SUPPLIER} }}",
            f"probe: {(PROPERTY % 'summary')[:-1]}, spdx2: "
            f"{ATTRIBUTE.format('component', 'name', '')} }}",
        ),
    ],
)
def test_loader_accepts_unrelated_overrides(tmp_path: Path, a: str, b: str) -> None:
    """Overrides are compared only where two rules read the same element."""
    assert all(
        rule.probe and rule.probe.overrides for rule in _load(tmp_path, a).rules[:1]
    )
    assert _load(tmp_path, a, b).rules[1].probe


def test_sbom_types_are_kept(tmp_path: Path) -> None:
    """The SBOM types are not a flag, so no rule result replaces them."""
    spec = _load(
        tmp_path, _probe("document", "sbom_type", f"spdx3: {DOCUMENT % 'name'}")
    )
    checker = RuleBasedChecker(str(SPDX3), compliance=spec, sbom_spec="spdx3")
    assert checker.table_elements[0] == ("A?", True)
    assert checker.sbom_gen_context and isinstance(checker.sbom_gen_context, list)


NAME = ProbeRef(name="require_property", params={"kind": "component"})
CREATED_BY_NAME = ProbeRef(
    name="require_document_property", params={"properties": ["createdBy.name"]}
)
WITH_OVERRIDE = replace(CREATED_BY_NAME, overrides={"spdx2": CREATED_BY_NAME})
FOR_SPDX3 = "the override for 'spdx3'"


@pytest.mark.parametrize(
    ("overrides", "status", "message"),
    [
        ({"spdx3": NAME}, "active", f"{FOR_SPDX3} is about 'component', but the"),
        ({"spdx2": ProbeRef(name="nope")}, "active", "Probe 'nope' not registered"),
        ({"spdx4": NAME}, "active", "the override for 'spdx4' is for no SBOM spec"),
        ({"spdx3": WITH_OVERRIDE}, "active", f"{FOR_SPDX3} cannot have overrides"),
        (
            {"spdx3": CREATED_BY_NAME},
            "catalogue-only",
            f"the rule is not active, so {FOR_SPDX3} never runs",
        ),
    ],
)
def test_checker_rejects(
    tmp_path: Path, overrides: dict[str, ProbeRef], status: Status, message: str
) -> None:
    """A spec that is not loaded from a file is checked when it is used, also
    the overrides for another SBOM specification than that of the SBOM."""
    spec = _load(tmp_path, _supplier())
    rule = spec.rules[1]
    assert rule.probe
    probe = replace(rule.probe, overrides=overrides)
    rules = (spec.rules[0], replace(rule, probe=probe, status=status))
    with pytest.raises(ValueError, match=f"'demo', rule SBOM-DEMO-C-002: {message}"):
        RuleBasedChecker(
            str(SPDX3), compliance=replace(spec, rules=rules), sbom_spec="spdx3"
        )


@pytest.mark.parametrize(
    ("ref", "message"),
    [
        (
            replace(CREATED_BY_NAME, accept_with_advisory=cast("Any", ("nope",))),
            "accept_with_advisory must be a list of distinct values from",
        ),
        (
            ProbeRef(
                name="require_document_property",
                params={"properties": 5},
                accept_with_advisory=("imported",),
            ),
            "probe 'require_document_property': properties must be a non-empty list",
        ),
        (
            ProbeRef(name="nope", accept_with_advisory=("imported",)),
            "probe 'nope': Probe 'nope' not registered",
        ),
    ],
)
def test_checker_rejects_acceptance(
    tmp_path: Path, ref: ProbeRef, message: str
) -> None:
    """``accept_with_advisory`` is checked in a spec not loaded from a file."""
    spec = _load(tmp_path, _supplier())
    rules = (spec.rules[0], replace(spec.rules[1], probe=ref))
    with pytest.raises(ValueError, match=f"rule SBOM-DEMO-C-002: {message}"):
        RuleBasedChecker(
            str(SPDX3), compliance=replace(spec, rules=rules), sbom_spec="spdx3"
        )


@pytest.mark.parametrize("values", ["no_assertion", ("no_assertion",) * 2])
def test_checker_checks_a_spec_made_in_code(values: object) -> None:
    """What an ``accept_with_advisory`` lists is checked without the loader too."""
    spec = get_spec("ntia")
    [rule] = [r for r in spec.rules if r.element_id == "dependency_relationship"]
    assert rule.probe
    probe = replace(rule.probe, accept_with_advisory=cast("Any", values))
    spec = replace(spec, rules=(replace(rule, probe=probe),))
    with pytest.raises(ValueError, match="DF-005: accept_with_advisory must be a list"):
        RuleBasedChecker(str(SPDX3), compliance=spec, sbom_spec="spdx3")


@pytest.mark.parametrize("types", [None, 5])
def test_checker_rejects_agent_types_that_are_no_list(
    tmp_path: Path, types: object
) -> None:
    """Also if two rules read the author, whose probes are compared."""
    spec = _load(tmp_path, _author(), _author())
    ref = ProbeRef(
        name="require_document_attribute",
        params={"attribute": "author", "agent_types": types},
    )
    rules = tuple(replace(rule, probe=ref) for rule in spec.rules)
    with pytest.raises(ValueError, match="agent_types must be a list"):
        RuleBasedChecker(
            str(SPDX3), compliance=replace(spec, rules=rules), sbom_spec="spdx3"
        )


LEVELS = (SpecMaturity(level=0, id="a"), SpecMaturity(level=1, id="b"))


@pytest.mark.parametrize(("maturity", "adopted"), [(0, False), (1, True)])
def test_rule_out_of_scope_keeps_the_probe_result(
    tmp_path: Path, maturity: int, adopted: bool
) -> None:
    """The override of a rule above the maturity level is not run or adopted."""
    spec = _load(tmp_path, _supplier(f"spdx3: {PROPERTY % 'name'}"))
    rules = (replace(spec.rules[0], maturity=1), spec.rules[1])
    spec = replace(spec, maturity_levels=LEVELS, rules=rules)
    checker = RuleBasedChecker(
        str(NO_SUPPLIER), compliance=spec, sbom_spec="spdx3", maturity=maturity
    )
    outcome = checker.rule_results()["SBOM-DEMO-C-001"].outcome
    assert outcome == ("present" if adopted else "out-of-scope")
    assert bool(checker.components_without_suppliers) is not adopted
    assert checker.output_json()["componentSuppliers"]["allProvided"] is adopted
    assert checker.compliant


Edit = Callable[[list[dict[str, Any]]], None]


def _set(type_: str, **props: object) -> Edit:
    """Set, or remove with None, properties of the first object of a type."""

    def edit(graph: list[dict[str, Any]]) -> None:
        obj = next(o for o in graph if type_ in (o["type"], o.get("relationshipType")))
        obj.update(props)
        for prop in [p for p, value in props.items() if value is None]:
            del obj[prop]

    return edit


def _drop(relationship_type: str) -> Edit:
    """Remove the relationship of a type."""
    return lambda graph: graph.remove(
        next(o for o in graph if o.get("relationshipType") == relationship_type)
    )


def _add(type_: str, **props: object) -> Edit:
    """Add an element, with the ID ``UNDEFINED`` unless ``props`` has one."""
    element = {"type": type_, "spdxId": UNDEFINED, "creationInfo": "_:creationinfo"}
    return lambda graph: graph.append({**element, **props})


def _link(relationship_type: str, to: str, from_: str = "") -> Edit:
    """Add a relationship, from the dataset unless ``from_`` is given."""

    def edit(graph: list[dict[str, Any]]) -> None:
        dataset = next(o["spdxId"] for o in graph if o["type"] == PACKAGE)
        link = {"relationshipType": relationship_type, "from": from_ or dataset}
        spdx_id = f"https://example.com/link{len(graph)}"
        _add("Relationship", spdxId=spdx_id, to=[to], **link)(graph)

    return edit


PACKAGE = "dataset_DatasetPackage"
IMPORTS = [{"type": "ExternalMap", "externalSpdxId": UNDEFINED}]
imported = _set("SpdxDocument", **{"import": IMPORTS})
TOOL: list[Edit] = [
    _add("Tool", name="Tool"),
    _set("CreationInfo", createdUsing=[UNDEFINED]),
]
NONE_ELEMENT = TERMS + "Core/NoneElement"
NO_ASSERTION = TERMS + "Core/NoAssertionElement"
NO_LICENSE = TERMS + "ExpandedLicensing/NoAssertionLicense"
NO_LICENSE_ALIAS = TERMS + "Licensing/NoAssertion"
SPDX_ORG = TERMS + "Core/SpdxOrganization"
SPDX_ORG_ALIAS = "https://spdx.org/"
ORG = "https://spdx.org/spdxdocs/Organization1-cb617656-1023-45e7-84c7-a9311644337b"
PERSON = "https://spdx.org/spdxdocs/Person1-1000e6a2-0229-4875-baa7-c99be213b6e1"
FILE = "https://spdx.org/spdxdocs/File1-d029fccb-7ee9-42be-a445-5e2066db0de8"
LIB = "https://example.com/lib"
NTIA_SUPPLIER = {"ntia": "DF-001"}
FSCT_SUPPLIER = {"fsct3": "COMP-003"}
SUPPLIED_BY = NTIA_SUPPLIER | FSCT_SUPPLIER
NTIA_AUTHOR = {"ntia": "DF-006"}
FSCT_AUTHOR = {"fsct3": "META-001"}
CREATED_BY = NTIA_AUTHOR | FSCT_AUTHOR
LICENSE = {"fsct3": "COMP-007"}
COPYRIGHT = {"fsct3": "COMP-008"}
DEPENDENCY = {"ntia": "DF-005", "fsct3": "COMP-006"}
NOT_KNOWN = 'stated as not known ("no assertion")'
IMPORTED_ONLY = (
    "given only by an element that the SBOM imports, whose name is not in this "
    "document and was not verified"
)
# The fixture without a supplier or originator, without licenses, and without
# relationships to parts.
no_suppliers = _set(PACKAGE, suppliedBy=None, originatedBy=None)
NO_LICENSES = [_drop("hasDeclaredLicense"), _drop("hasConcludedLicense")]
no_parts = _drop("contains")
FROM_UNKNOWN = [no_suppliers, _link("availableFrom", NO_ASSERTION)]
# A second component, that misses all but its name and version.
WITH_LIB = [
    _add("software_Package", spdxId=LIB, name="lib", software_packageVersion="1"),
    _link("contains", LIB),
]


def _supplied(supplier: str) -> Edit:
    """Set the supplier of the dataset, and no originator."""
    return _set(PACKAGE, suppliedBy=supplier, originatedBy=None)


def _available(name: str | None, type_: str = "Organization") -> list[Edit]:
    """Make the dataset available from an agent only."""
    agent = _add(type_, **({"name": name} if name else {}))
    return [no_suppliers, agent, _link("availableFrom", UNDEFINED)]


def _expression(text: str) -> list[Edit]:
    """Make a license expression the only license."""
    expression = {"simplelicensing_licenseExpression": text}
    return [
        *NO_LICENSES,
        _add("simplelicensing_LicenseExpression", **expression),
        _link("hasDeclaredLicense", UNDEFINED),
    ]


# The fixture: the Organization is supplier and originator, the author is the
# Person, and the dataset, which is the root, has a declared and a concluded
# license. case: (rules, edits, whether they pass, end of the advisory)
CASES: list[tuple[dict[str, str], list[Edit], bool, str]] = [
    (SUPPLIED_BY | CREATED_BY | LICENSE | COPYRIGHT | DEPENDENCY, [], True, ""),
    (SUPPLIED_BY, [_supplied(UNDEFINED)], False, ""),
    (SUPPLIED_BY, [_set("Organization", name=None)], False, ""),
    (SUPPLIED_BY, [no_suppliers], False, ""),
    (SUPPLIED_BY, [_supplied(NONE_ELEMENT)], False, ""),
    (SUPPLIED_BY, [_supplied(SPDX_ORG)], True, ""),
    (SUPPLIED_BY, [_supplied(SPDX_ORG_ALIAS)], True, ""),
    # No assertion
    (SUPPLIED_BY, [_supplied(NO_ASSERTION)], False, ""),
    (SUPPLIED_BY, [_supplied(NO_LICENSE)], False, ""),
    (SUPPLIED_BY, [_supplied(NO_LICENSE_ALIAS)], False, ""),
    (SUPPLIED_BY, [_set("Organization", name="NOASSERTION")], False, ""),
    (NTIA_SUPPLIER, FROM_UNKNOWN, False, ""),
    (FSCT_SUPPLIER, FROM_UNKNOWN, True, f"{NOT_KNOWN}: {DATASET}"),
    (
        FSCT_SUPPLIER,
        [*FROM_UNKNOWN, *WITH_LIB, _set("software_Package", suppliedBy=ORG)],
        True,
        f"{NOT_KNOWN}: {DATASET}",
    ),
    (
        FSCT_SUPPLIER,
        [*FROM_UNKNOWN, *WITH_LIB, _link("availableFrom", NO_ASSERTION, LIB)],
        True,
        f"{NOT_KNOWN}: {DATASET}, lib",
    ),
    (SUPPLIED_BY, [*WITH_LIB], False, ""),
    # The originator is a supplier for NTIA only
    (NTIA_SUPPLIER, [_set(PACKAGE, suppliedBy=None)], True, ""),
    (FSCT_SUPPLIER, [_set(PACKAGE, suppliedBy=None)], False, ""),
    (NTIA_SUPPLIER, [_set(PACKAGE, suppliedBy=NO_ASSERTION)], True, ""),
    (
        NTIA_SUPPLIER,
        [_set(PACKAGE, suppliedBy=None, originatedBy=[NONE_ELEMENT])],
        False,
        "",
    ),
    # Another supplier
    (SUPPLIED_BY, _available("Shop"), True, ""),
    (SUPPLIED_BY, _available(None), False, ""),
    (SUPPLIED_BY, _available("NOASSERTION"), False, ""),
    (SUPPLIED_BY, _available("Shop", "Tool"), False, ""),
    (SUPPLIED_BY, [no_suppliers, _link("availableFrom", NONE_ELEMENT)], False, ""),
    (SUPPLIED_BY, [no_suppliers, _link("availableFrom", SPDX_ORG)], False, ""),
    (
        SUPPLIED_BY,
        [no_suppliers, imported, _link("availableFrom", UNDEFINED)],
        False,
        "",
    ),
    (
        SUPPLIED_BY,
        [no_suppliers, _link("availableFrom", ORG), _set(PACKAGE, suppliedBy=None)],
        True,
        "",
    ),
    # Imported
    (
        SUPPLIED_BY,
        [_supplied(UNDEFINED), imported],
        True,
        f"{IMPORTED_ONLY}: {DATASET}",
    ),
    (
        SUPPLIED_BY,
        [_supplied(UNDEFINED), imported, _link("availableFrom", ORG)],
        True,
        "",
    ),
    (NTIA_SUPPLIER, [_set(PACKAGE, suppliedBy=UNDEFINED), imported], True, ""),
    (CREATED_BY, [_set("CreationInfo", createdBy=[UNDEFINED])], False, ""),
    (
        CREATED_BY,
        [_set("CreationInfo", createdBy=[UNDEFINED]), imported],
        True,
        IMPORTED_ONLY,
    ),
    (
        CREATED_BY,
        [_set("CreationInfo", createdBy=[UNDEFINED, PERSON]), imported],
        True,
        "",
    ),
    # Author
    (CREATED_BY, [_set("Person", name=None)], False, ""),
    (CREATED_BY, [_set("Person", name=None), *TOOL], False, ""),
    (CREATED_BY, [_set("Person", name="NOASSERTION")], False, ""),
    (CREATED_BY, [_set("CreationInfo", createdBy=[NONE_ELEMENT])], False, ""),
    (CREATED_BY, [_set("CreationInfo", createdBy=[SPDX_ORG_ALIAS])], True, ""),
    (CREATED_BY, [_set("Person", type="Agent")], True, ""),
    (NTIA_AUTHOR, [_set("Person", type="SoftwareAgent")], True, ""),
    (FSCT_AUTHOR, [_set("Person", type="SoftwareAgent")], False, ""),
    # License
    (LICENSE, [_drop("hasConcludedLicense")], True, ""),
    (LICENSE, [_drop("hasDeclaredLicense")], True, ""),
    (LICENSE, NO_LICENSES, False, ""),
    (LICENSE, _expression("MIT"), True, ""),
    (LICENSE, _expression("NOASSERTION"), True, f"{NOT_KNOWN}: {DATASET}"),
    (
        LICENSE,
        [_drop("hasDeclaredLicense"), _link("hasDeclaredLicense", NO_LICENSE)],
        True,
        "",
    ),
    (LICENSE, _expression(" "), False, ""),
    *[
        (LICENSE, [*NO_LICENSES, _link("hasDeclaredLicense", to)], passes, advisory)
        for to, passes, advisory in (
            (UNDEFINED, False, ""),
            (FILE, False, ""),
            (PERSON, False, ""),
            (NONE_ELEMENT, False, ""),
            (SPDX_ORG, False, ""),
            (TERMS + "ExpandedLicensing/NoneLicense", True, ""),
            ("https://spdx.org/licenses/MIT", True, ""),
            (NO_LICENSE, True, f"{NOT_KNOWN}: {DATASET}"),
        )
    ],
    (
        LICENSE,
        [*NO_LICENSES, imported, _link("hasDeclaredLicense", UNDEFINED)],
        True,
        "",
    ),
    # Copyright notice
    (COPYRIGHT, [_set(PACKAGE, software_copyrightText=None)], False, ""),
    (COPYRIGHT, [_set(PACKAGE, software_copyrightText=" ")], False, ""),
    (COPYRIGHT, [_set(PACKAGE, software_copyrightText="NONE")], True, ""),
    (
        COPYRIGHT,
        [_set(PACKAGE, software_copyrightText="NOASSERTION")],
        True,
        f"{NOT_KNOWN}: {DATASET}",
    ),
    # Only the primary component needs a license and a copyright notice
    (
        LICENSE | COPYRIGHT,
        [*WITH_LIB, _set("software_Package", suppliedBy=ORG)],
        True,
        "",
    ),
    # Dependencies
    (DEPENDENCY, [no_parts], False, ""),
    (DEPENDENCY, [no_parts, _link("dependsOn", NONE_ELEMENT)], True, ""),
    (
        DEPENDENCY,
        [no_parts, _link("dependsOn", NO_ASSERTION)],
        True,
        f"{NOT_KNOWN}: {DATASET}",
    ),
    (DEPENDENCY, [_link("contains", NO_ASSERTION)], True, f"{NOT_KNOWN}: {DATASET}"),
]


def _advisory(rule_id: str, advisory: str) -> str:
    """The end of an advisory message, with the rule that it is about."""
    text, colon, names = advisory.partition(": ")
    return f"{text} ({rule_id}){colon and ', for these components: '}{names}."


# What the JSON report says of the element of each rule.
_LISTS = {
    "DF-001": "componentSuppliers",
    "COMP-003": "componentSuppliers",
    "COMP-007": "componentConcludedLicenses",
    "COMP-008": "componentCopyrightTexts",
}
_FLAGS = {
    "DF-005": "dependencyRelationshipsProvided",
    "COMP-006": "dependencyRelationshipsProvided",
    "DF-006": "authorNameProvided",
    "META-001": "authorNameProvided",
}


@pytest.mark.parametrize(
    ("standard", "rule", "edits", "passes", "advisory"),
    [
        (standard, rule, edits, passes, advisory)
        for rules, edits, passes, advisory in CASES
        for standard, rule in rules.items()
    ],
)
def test_standards_on_spdx3(  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-locals
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    standard: str,
    rule: str,
    edits: list[Edit],
    passes: bool,
    advisory: str,
) -> None:
    """The rule passes or not in every report, and so does the SBOM; an advisory
    is in every report, and there is no other."""
    sbom = json.loads(SPDX3.read_text(encoding="utf-8"))
    for edit in edits:
        edit(sbom["@graph"])
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(sbom), encoding="utf-8")
    checker = SbomChecker(str(path), compliance=standard, sbom_spec="spdx3")

    assert not checker.parsing_errors
    report = checker.output_json()
    missing = [r["id"] for r in report["ruleResults"] if r["outcome"] == "missing"]
    assert [rule_id.split("-", 2)[2] for rule_id in missing] == [rule][passes:]
    assert checker.compliant is passes
    stated = report.get(_FLAGS.get(rule, "")), report.get(_LISTS.get(rule, ""))
    assert (stated[0] if rule in _FLAGS else stated[1]["allProvided"]) is passes

    messages = [m.validation_message for m in checker.conformance_messages]
    checker.print_table_output()
    sarif = checker.output_sarif()["runs"][0]["results"]
    if not advisory:
        assert not messages
        return
    [message] = messages
    rule_id = f"{'BOM-NTIA2021' if standard == 'ntia' else 'BOM-FSCT2024'}-{rule}"
    assert message.startswith("Advisory: ")
    assert message.endswith(_advisory(rule_id, advisory))
    assert message in capsys.readouterr().out
    assert message in unescape(checker.output_html())
    assert message in json.dumps(report, ensure_ascii=False).replace('\\"', '"')
    assert [r["message"]["text"] for r in sarif if r["level"] == "note"] == [message]


TOOL_WITH_ID = (
    "{ name: require_relationship, params: { kind: component, relationships: "
    "[usesTool], target: { types: [Tool], has: [%s] } } }"
)
UNNAMED = [
    *WITH_LIB,
    _set("software_Package", name=None, software_copyrightText="NOASSERTION"),
]
_level = _set(PACKAGE, supportLevel=["noAssertion"])
_named = _set("Organization", name="NOASSERTION")


@pytest.mark.parametrize(
    ("probe", "edits", "names"),
    [
        (PROPERTY % "software_copyrightText", UNNAMED, LIB),
        (PROPERTY % "supportLevel", [_level], DATASET),
        (PROPERTY % "supportLevel/support", [_level], DATASET),
        # Neither an agent nor the name of an element is "no assertion"
        *[
            (PROPERTY % f'"{prop}"', [_supplied(NO_ASSERTION)], None)
            for prop in ("suppliedBy", "suppliedBy@Person", "suppliedBy.name")
        ],
        (PROPERTY % "originatedBy", [_set(PACKAGE, originatedBy=[NO_ASSERTION])], None),
        (PROPERTY % "suppliedBy", [_named], None),
        *[
            (
                TOOL_WITH_ID % prop,
                [_add("Tool", name="NOASSERTION"), _link("usesTool", UNDEFINED)],
                names,
            )
            for prop, names in (("externalIdentifier", None), ("name", ""))
        ],
        (PROPERTY % "name", [_set(PACKAGE, name="NOASSERTION")], ""),
    ],
)
def test_no_assertion_in_any_probe(
    tmp_path: Path, probe: str, edits: list[Edit], names: str | None
) -> None:
    """No assertion is found where the probe looks for a value, if the property
    allows it; a component without a name is called by its ID."""
    spec = _load(tmp_path, _supplier(f"spdx3: {_accept(probe, '[no_assertion]')}"))
    sbom = json.loads(SPDX3.read_text(encoding="utf-8"))
    for edit in edits:
        edit(sbom["@graph"])
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(sbom), encoding="utf-8")
    checker = RuleBasedChecker(str(path), compliance=spec, sbom_spec="spdx3")
    assert checker.table_elements == [("A?", names is not None), ("B?", True)]
    messages = [m.validation_message for m in checker.conformance_messages]
    expected = f"Advisory: demo-a {NOT_KNOWN} (SBOM-DEMO-C-001), for these "
    expected += f"components: {names}."
    assert messages == [expected][: bool(names)]


@pytest.mark.parametrize(
    ("sbom", "sbom_spec"),
    [
        (DATA / "missing_concluded_license/SPDXJSONExample-v2.3.spdx.json", "spdx2"),
        (DATA / "bsi/missing_concluded_license.json", "spdx3"),
    ],
)
def test_fsct3_calls_the_license_rule_by_its_clause(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], sbom: Path, sbom_spec: str
) -> None:
    """The text and HTML reports say "license", as FSCT 3rd ed. §2.2.2.7 does,
    in the table and in the list of missing information."""
    if sbom_spec == "spdx2":  # Its packages have a declared license
        text = sbom.read_text(encoding="utf-8")
        sbom = tmp_path / "sbom.spdx.json"
        text = re.sub(r'"licenseDeclared"\s*:\s*"[^"]*"\s*,', "", text)
        sbom.write_text(text, encoding="utf-8")
    checker = SbomChecker(str(sbom), compliance="fsct3", sbom_spec=sbom_spec)
    assert checker.components_without_concluded_licenses
    assert "concluded_license" in dict(checker.all_components_without_info)
    checker.print_table_output(verbose=True)
    checker.print_components_missing_info()
    for report in (capsys.readouterr().out, unescape(checker.output_html())):
        assert "Primary component license provided?" in report
        assert "\nlicense (" in report or "<li>license (" in report
        assert "concluded" not in report.replace(str(sbom), "")
