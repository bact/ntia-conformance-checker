# SPDX-FileCopyrightText: 2026 SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for the declarative-rules model: rule ids, maturity target
scoping, provision -> severity, blocking compliance, and loader validation."""

# pylint: disable=missing-function-docstring,protected-access

from __future__ import annotations

import copy
import dataclasses
import json
import pickle
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
import yaml

from ntia_conformance_checker import registry
from ntia_conformance_checker.probes import _registry as probe_registry
from ntia_conformance_checker.registry import get_spec, spec_ids
from ntia_conformance_checker.spec import (
    ProbeRef,
    Spec,
    SpecCategory,
    SpecMaturity,
    SpecRule,
)
from ntia_conformance_checker.spec_loader import (
    SpecLoadError,
    _UniqueKeyLoader,
    load_spec,
)
from ntia_conformance_checker.spec_probes import probe_problem

_RULES_DIR = Path(registry.__file__).parent / "rules"
# Rules of the BOM vocabulary, the source of truth for ids, slugs and levels
_ONTOLOGY = Path(__file__).parent / "data" / "ontology_rules.json"

if TYPE_CHECKING:
    from ntia_conformance_checker.model import Finding


def _demo_spec() -> Spec:
    return Spec(
        id="demo",
        title="Demo",
        categories=(SpecCategory(id="c", code="C", title="C"),),
        maturity_levels=(
            SpecMaturity(level=0, id="base"),
            SpecMaturity(level=1, id="deep"),
        ),
        rules=(
            SpecRule(
                number=1,
                slug="demo-a",
                spec_category="c",
                maturity=0,
                provision="requirement",
            ),
            SpecRule(
                number=2,
                slug="demo-b",
                spec_category="c",
                maturity=1,
                provision="requirement",
            ),
            SpecRule(
                number=3,
                slug="demo-c",
                spec_category="c",
                maturity=0,
                provision="recommendation",
            ),
            SpecRule(
                number=4,
                slug="demo-d",
                spec_category="c",
                maturity=0,
                provision="permission",
            ),
            SpecRule(
                number=5,
                slug="demo-e",
                spec_category="c",
                status="catalogue-only",
            ),
        ),
    )


def _ids(spec: Spec, rules: tuple[SpecRule, ...]) -> set[str]:
    return {spec.rule_id(r) for r in rules}


# ---- rule id ------------------------------------------------------------


def test_rule_id_derivation() -> None:
    s = _demo_spec()
    assert s.rule_id(s.rules[0]) == "CUSTOM-DEMO-C-001"
    assert s.rule_id(s.rules[1]) == "CUSTOM-DEMO-C-002"


# ---- maturity target scoping --------------------------------------------


def test_active_rules_scoped_by_target() -> None:
    s = _demo_spec()
    # target 0: maturity-0 active rules only (1, 3, 4); excludes mat-1 (2) and
    # catalogue-only (5).
    assert _ids(s, s.active_rules(0)) == {
        "CUSTOM-DEMO-C-001",
        "CUSTOM-DEMO-C-003",
        "CUSTOM-DEMO-C-004",
    }
    # target 1: rule 2 comes into scope.
    assert _ids(s, s.active_rules(1)) == {
        "CUSTOM-DEMO-C-001",
        "CUSTOM-DEMO-C-002",
        "CUSTOM-DEMO-C-003",
        "CUSTOM-DEMO-C-004",
    }
    # None: no maturity filter (all active rules).
    assert _ids(s, s.active_rules()) == _ids(s, s.active_rules(1))


def test_blocking_rules_requirement_and_in_scope_only() -> None:
    s = _demo_spec()
    # target 0: only requirement + maturity<=0 -> rule 1 (3 recommendation,
    # 4 permission, 2 out of scope).
    assert _ids(s, s.blocking_rules(0)) == {"CUSTOM-DEMO-C-001"}
    assert _ids(s, s.blocking_rules(1)) == {"CUSTOM-DEMO-C-001", "CUSTOM-DEMO-C-002"}


def test_emitted_rules_not_maturity_filtered() -> None:
    s = _demo_spec()
    # Catalogue = every non-TBD rule regardless of tier (all 5 here).
    assert len(s.emitted_rules()) == 5


def test_max_maturity_and_ordinals() -> None:
    s = _demo_spec()
    assert s.max_maturity == 1
    assert s.maturity_ordinals() == (0, 1)


# ---- provision -> severity ----------------------------------------------


def test_provision_severity_mapping() -> None:
    s = _demo_spec()
    sev = {s.rule_id(r): s.severity(r) for r in s.rules}
    assert sev["CUSTOM-DEMO-C-001"] == "error"  # requirement (default)
    assert sev["CUSTOM-DEMO-C-003"] == "warning"  # recommendation
    assert sev["CUSTOM-DEMO-C-004"] == "none"  # permission


def test_default_provision_is_requirement() -> None:
    assert SpecRule(number=1, slug="x", spec_category="c").provision == "requirement"


def test_maturity_id_resolution() -> None:
    s = _demo_spec()
    assert s.maturity_id(s.rules[0]) == "base"  # level 0
    assert s.maturity_id(s.rules[1]) == "deep"  # level 1


# ---- real shipped specs -------------------------------------------------


def test_ntia_is_flat_with_default_required_level() -> None:
    n = get_spec("ntia")
    assert [(m.level, m.id) for m in n.maturity_levels] == [(0, "required")]
    assert n.severity(n.rules[0]) == "error"
    assert all(r.maturity == 0 for r in n.rules)


def test_fsct3_declares_three_levels() -> None:
    f = get_spec("fsct3")
    assert f.maturity_ordinals() == (0, 1, 2)


def test_report_name_derived_from_slug() -> None:
    s = _demo_spec()
    # PascalCase of the kebab slug; no whitespace (SARIF reportingDescriptor.name).
    assert s.report_name(s.rules[0]) == "DemoA"  # slug "demo-a"
    ntia = get_spec("ntia")
    for rule in ntia.rules:
        rn = ntia.report_name(rule)
        assert " " not in rn
        assert rn == "".join(seg.capitalize() for seg in rule.slug.split("-"))


def test_shipped_specs_taxonomy_names() -> None:
    n = get_spec("ntia")
    assert (n.taxonomies.category, n.taxonomies.clause) == (
        "ntia-minimum-elements",
        "ntia-clauses",
    )
    f = get_spec("fsct3")
    assert (f.taxonomies.category, f.taxonomies.clause) == (
        "fsct3-baseline-attributes",
        "fsct3-clauses",
    )


# ---- loader validation --------------------------------------------------


_GOOD = """\
spec:
  id: demo
  title: Demo
categories:
  - id: c
    code: C
    title: C
rules:
  - number: 1
    slug: demo-a
    spec_category: c
    probe: { name: require_document_attribute, params: { attribute: author } }
"""

# For rules with a probe that reads SPDX 3 only
_FOR_SPDX3 = ("id: demo", "id: demo\n  sbom_specs: [spdx3]", 1)


def _write(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "demo.yaml"
    p.write_text(text, encoding="utf-8")
    return p


def test_loader_flat_spec_gets_default_level(tmp_path: Path) -> None:
    s = load_spec(_write(tmp_path, _GOOD))
    assert [(m.level, m.id) for m in s.maturity_levels] == [(0, "required")]
    assert s.rule_id(s.rules[0]) == "CUSTOM-DEMO-C-001"


def test_element_concept_uris_defaults_empty_and_round_trips(tmp_path: Path) -> None:
    # Reserved semantic-mapping slot: empty by default, opaque when set.
    assert load_spec(_write(tmp_path, _GOOD)).rules[0].element_concept_uris == ()
    uris = [
        "https://example.org/vocab#doc-author",
        "https://example.org/other-vocab#author",
    ]
    with_uris = _GOOD.replace(
        "spec_category: c",
        f"spec_category: c\n    element_concept_uris: {uris}",
    )
    rule = load_spec(_write(tmp_path, with_uris)).rules[0]
    assert rule.element_concept_uris == tuple(uris)


_PROBE = "probe: { name: require_document_attribute, params: { attribute: author } }"


def _rule(number: int, slug: str, extra: str = "") -> str:
    return (
        f"  - {{ number: {number}, slug: {slug}, spec_category: c, {_PROBE}"
        f"{extra} }}\n"
    )


def _with(extra: str) -> str:  # _GOOD with extra keys on its rule
    return _GOOD.replace("slug: demo-a", f"slug: demo-a\n    {extra}")


def _roll_up(subs: str) -> str:  # _GOOD with its rule turned into a roll-up
    return _with("aggregation: any-of").replace(f"    {_PROBE}\n", "") + subs


_PARENT = ", parent: demo-a"
_SUB = _rule(1, "demo-b", f"{_PARENT}, sub: 1")
_INACTIVE_SUB = _SUB.replace(f"{_PROBE}, ", "status: catalogue-only, ")
_DATASET_PROBE = (
    "probe: { name: require_property, params: { kind: dataset, "
    "properties: [dataset_datasetSize] } }"
)
_NAME_PROBE = _PROBE.replace("document", "component").replace("author", "name")
_TWO_LEVELS = "maturity_levels:\n  - {level: 0, id: a}\n  - {level: 1, id: b}\n"
_DATASET_RULE = _rule(2, "demo-b").replace(_PROBE, _DATASET_PROBE)
_REQUIRES_DATASET = _GOOD.replace("id: demo", "id: demo\n  required_kinds: [dataset]")


def _requires(kinds: str, probe: str) -> str:  # _GOOD with kinds and a rule about them
    text = _GOOD.replace("id: demo", f"id: demo\n  required_kinds: {kinds}")
    return text + _rule(2, "demo-b").replace(_PROBE, probe)


_TWO_KINDS_PROBE = (
    "probe: { name: require_any, params: { probes: ["
    "{ name: require_property, params: { kind: dataset, properties: [name] } }, "
    "{ name: require_property, params: { kind: ai_model, properties: [name] } }] } }"
)

_REJECTED = {
    # enums / references
    "unknown sbom_specs": _GOOD.replace("id: demo", "id: demo\n  sbom_specs: [spdx4]"),
    "duplicate sbom_specs": _GOOD.replace(
        "id: demo", "id: demo\n  sbom_specs: [spdx3, spdx3]"
    ),
    "sbom_specs scalar": _GOOD.replace("id: demo", "id: demo\n  sbom_specs: spdx3"),
    "unknown required kind": _GOOD.replace(
        "id: demo", "id: demo\n  required_kinds: [model]"
    ),
    "duplicate required kind": _requires("[dataset, dataset]", _DATASET_PROBE),
    "required_kinds scalar": _requires("dataset", _DATASET_PROBE),
    # A rule about a component or the system is missing without one anyway.
    "required kind component": _requires("[component]", _NAME_PROBE),
    "required kind system": _requires(
        "[system]",
        "probe: { name: require_property, params: { kind: system, "
        "properties: [name] } }",
    ),
    # It would require nothing.
    "required kind without a rule": _REQUIRES_DATASET,
    "required kind without an active rule": _REQUIRES_DATASET
    + _DATASET_RULE.replace(f"{_DATASET_PROBE}", "status: catalogue-only"),
    "advisory is not text": _GOOD.replace("id: demo", "id: demo\n  advisory: [a]"),
    "blank advisory": _GOOD.replace("id: demo", "id: demo\n  advisory: '  '"),
    "bad provision": _with("provision: shall"),
    "bad status": _with("status: enabled"),
    "undeclared maturity": _with("maturity: 1"),
    "bad spec id token": _GOOD.replace("id: demo", "id: Demo-3"),
    "lowercase rule_prefix": _GOOD.replace("id: demo", "id: demo\n  rule_prefix: bom"),
    "rule_prefix trailing hyphen": _GOOD.replace(
        "id: demo", "id: demo\n  rule_prefix: BOM-"
    ),
    "rule_prefix null": _GOOD.replace("id: demo", "id: demo\n  rule_prefix:"),
    "unknown category": _GOOD.replace("spec_category: c", "spec_category: nope"),
    "unregistered probe": _GOOD.replace("require_document_attribute", "nope"),
    "unknown element_id": _with("element_id: bogus"),
    "concept uris bare string": _with("element_concept_uris: https://example.org/x"),
    # YAML 1.1 coercions and wrong scalar types
    "category code NO -> False": _GOOD.replace("code: C", "code: NO"),
    "unquoted clause 1.10 -> float": _with("spec_clause_number: 1.10"),
    "maturity true == level 1": _with("maturity: true").replace(
        "categories:", _TWO_LEVELS + "categories:"
    ),
    "maturity 0.0 float": _with("maturity: 0.0"),
    "number as string": _GOOD.replace("number: 1", "number: '1'"),
    "number bool": _GOOD.replace("number: 1", "number: true"),
    "title int": _GOOD.replace("title: Demo", "title: 5"),
    "json_key int": _with("json_key: 5"),
    "empty level id": _GOOD.replace(
        "categories:", "maturity_levels:\n  - {level: 0, id: ''}\ncategories:"
    ),
    # unhashable / wrong container
    "maturity list": _with("maturity: [0]"),
    "provision list": _with("provision: [x]"),
    "categories scalar": "spec: { id: demo, title: D }\ncategories: 5\n",
    "rules scalar": _GOOD.split("rules:", maxsplit=1)[0] + "rules: 7\n",
    "levels scalar": _GOOD.replace("categories:", "maturity_levels: 5\ncategories:"),
    "spec id with trailing newline": _GOOD.replace("id: demo", 'id: "demo\\n"'),
    "category code with trailing newline": _GOOD.replace("code: C", 'code: "C\\n"'),
    "unknown top-level key": _GOOD + "rulez: []\n",
    "negative maturity level": _GOOD.replace(
        "categories:",
        "maturity_levels:\n  - {level: 0, id: a}\n  - {level: -1, id: b}\ncategories:",
    ),
    "probe on catalogue-only rule": _with("status: catalogue-only"),
    "mixed-type unknown keys": _GOOD + "1: a\nfoo: b\n",
    "duplicate YAML key": _with("number: 2"),
    "invalid YAML": "spec: [unclosed\n",
    "level false": _GOOD.replace(
        "categories:", "maturity_levels:\n  - {level: false, id: a}\ncategories:"
    ),
    "level string": _GOOD.replace(
        "categories:", "maturity_levels:\n  - {level: '0', id: a}\ncategories:"
    ),
    "concept uri not a string": _with("element_concept_uris: [1]"),
    "concept uris null": _with("element_concept_uris:"),
    # probe wiring
    "probe params as list": _GOOD.replace("{ attribute: author }", "[]"),
    "probe key typo": _GOOD.replace("params:", "parms:"),
    "probe attribute not a string": _GOOD.replace("attribute: author", "attribute: 5"),
    "probe attribute at wrong level": _GOOD.replace(
        "attribute: author", "attribute: supplier"
    ),
    "probe attribute != element_id": _with("element_id: timestamp"),
    # missing required keys
    "spec without title": _GOOD.replace("title: Demo", "uri: u"),
    "category without code": _GOOD.replace("    code: C\n", ""),
    "rule without slug": _GOOD.replace("    slug: demo-a\n", ""),
    # value constraints
    "number zero": _GOOD.replace("number: 1", "number: 0"),
    "number negative": _GOOD.replace("number: 1", "number: -5"),
    "number over 999": _GOOD.replace("number: 1", "number: 1000"),
    "category code not uppercase": _GOOD.replace("code: C", "code: d-f"),
    "slug without spec prefix": _GOOD.replace("demo-a", "other-a"),
    "slug not kebab": _GOOD.replace("demo-a", "demo_A"),
    "active rule without probe": _GOOD.replace(f"    {_PROBE}\n", ""),
    "probe param typo": _GOOD.replace("attribute:", "attribut:"),
    "probe param missing": _GOOD.replace("{ attribute: author }", "{}"),
    "probe param extra": _GOOD.replace("attribute: author", "attribute: author, x: 1"),
    # duplicates that would collide in output
    "same rule number": _GOOD + _rule(1, "demo-b"),
    "same slug": _GOOD + _rule(2, "demo-a"),
    "same json_key": _with("json_key: k") + _rule(2, "demo-b", ", json_key: k"),
    "same category id": _GOOD.replace(
        "    title: C\n", "    title: C\n  - { id: c, code: D, title: D }\n"
    ),
    "same category code -> same rule id": _GOOD.replace(
        "    title: C\n", "    title: C\n  - { id: d, code: C, title: D }\n"
    )
    + _rule(1, "demo-b").replace("spec_category: c", "spec_category: d"),
}


@pytest.mark.parametrize("text", _REJECTED.values(), ids=_REJECTED.keys())
def test_loader_rejects_bad_values(tmp_path: Path, text: str) -> None:
    with pytest.raises(SpecLoadError):  # never a raw TypeError/ValueError
        load_spec(_write(tmp_path, text))


# case: (rule file, part of the message)
_BAD_SUB_RULES = {
    "unknown aggregation": (_roll_up(_SUB).replace("any-of", "one-of"), "one of"),
    "no sub": (_roll_up(_SUB + _rule(2, "demo-c", _PARENT)), "both a parent and"),
    "no parent": (_roll_up(_SUB + _rule(1, "demo-c", ", sub: 2")), "both a parent and"),
    "sub over 99": (_roll_up(_SUB.replace("sub: 1", "sub: 100")), "sub 100"),
    "same sub": (_roll_up(_SUB + _SUB.replace("demo-b", "demo-c")), "duplicate"),
    "unknown parent": (_roll_up(_SUB.replace(_PARENT, ", parent: x")), "'x' must be"),
    "parent without aggregation": (_GOOD + _SUB, "'demo-a' must be"),
    "sub-rule of a sub-rule": (
        _roll_up(
            _SUB.replace("sub: 1", "sub: 1, aggregation: self-only")
            + _rule(1, "demo-c", ", parent: demo-b, sub: 2")
        ),
        "'demo-b' must be",
    ),
    "another number": (_roll_up(_SUB.replace("number: 1", "number: 2")), "number of"),
    "no sub-rules": (_roll_up(""), "needs a sub-rule"),
    "roll-up not checked on a specification": (
        _roll_up(_SUB).replace(
            "aggregation: any-of", "aggregation: any-of\n    not_checked_on: [spdx2]"
        ),
        "set it on its sub-rules",
    ),
    "self-only without probe": (
        _roll_up(_SUB).replace("any-of", "self-only"),
        "has no probe",
    ),
    "roll-up with probe": (_with("aggregation: any-of") + _SUB, "must not have a"),
    "no active sub-rule": (_roll_up(_INACTIVE_SUB), "must be active if"),
    "inactive roll-up": (
        _roll_up(_SUB).replace("any-of", "any-of\n    status: catalogue-only"),
        "must be active if",
    ),
    "another maturity": (
        _roll_up(_SUB.replace("sub: 1", "sub: 1, maturity: 1")).replace(
            "categories:", _TWO_LEVELS + "categories:"
        ),
        "must have the maturity",
    ),
    "two kinds": (
        _roll_up(
            _SUB.replace(_PROBE, _NAME_PROBE)
            + _SUB.replace("demo-b", "demo-c")
            .replace("sub: 1", "sub: 2")
            .replace(_PROBE, _DATASET_PROBE)
        ),
        r"one component kind; got \['component', 'dataset'\]",
    ),
    "sub-rule about two kinds": (
        _roll_up(_SUB.replace(_PROBE, _TWO_KINDS_PROBE)),
        r"one component kind; got \['ai_model', 'dataset'\]",
    ),
}


@pytest.mark.parametrize(
    ("text", "message"), _BAD_SUB_RULES.values(), ids=_BAD_SUB_RULES.keys()
)
def test_loader_rejects_bad_sub_rules(tmp_path: Path, text: str, message: str) -> None:
    with pytest.raises(SpecLoadError, match=message):
        load_spec(_write(tmp_path, text))


@pytest.mark.parametrize(
    ("text", "roll_up"),
    [
        (_roll_up(_SUB), True),
        (_roll_up(_SUB).replace("any-of", "all-of"), True),
        (_with("aggregation: self-only") + _SUB, False),
        (_with("aggregation: self-only") + _INACTIVE_SUB, False),
        (
            _roll_up(_INACTIVE_SUB).replace(
                "any-of", "any-of\n    status: catalogue-only"
            ),
            True,
        ),
    ],
)
def test_sub_rules(tmp_path: Path, text: str, roll_up: bool) -> None:
    spec = load_spec(_write(tmp_path, text))
    parent, sub = spec.rules
    assert [spec.rule_id(r) for r in spec.rules] == [
        "CUSTOM-DEMO-C-001",
        "CUSTOM-DEMO-C-001.1",
    ]
    assert (spec.parent_rule(sub), spec.parent_rule(parent)) == (parent, None)
    assert (spec.sub_rules(parent), spec.sub_rules(sub)) == ((sub,), ())
    assert (spec.is_rolled_up(sub), spec.is_rolled_up(parent)) == (roll_up, False)
    assert (sub in spec.blocking_rules()) == (sub.status == "active" and not roll_up)


@pytest.mark.parametrize(
    ("probes", "kinds"),
    [
        ([_PROBE, _PROBE], ()),
        (
            [_NAME_PROBE, _DATASET_PROBE.replace("dataset,", "component,")],
            ("component",),
        ),
        ([_NAME_PROBE, _PROBE], ("component",)),
        ([_PROBE, _DATASET_PROBE], ("dataset",)),
    ],
)
def test_component_kinds(
    tmp_path: Path, probes: list[str], kinds: tuple[str, ...]
) -> None:
    """Sub-rules about the document fit those about one kind of component."""
    subs = [
        _rule(1, f"demo-{i}", f"{_PARENT}, sub: {i}").replace(_PROBE, probe)
        for i, probe in enumerate(probes, 1)
    ]
    text = _roll_up("".join(subs)).replace("dataset_datasetSize", "name")
    text = text.replace(*_FOR_SPDX3)
    spec = load_spec(_write(tmp_path, text))
    assert spec.component_kinds(spec.rules[0]) == kinds


@pytest.mark.parametrize("kind", ["ai_model", "dataset"])
def test_rule_about_several_kinds(tmp_path: Path, kind: str) -> None:
    """The kinds of a rule are sorted, whatever the order of its probes. Such a
    rule is not enough to require one of the kinds."""
    text = _requires("[]", _TWO_KINDS_PROBE).replace(*_FOR_SPDX3)
    spec = load_spec(_write(tmp_path, text))
    rule = spec.rules[1]
    assert rule.component_kinds == ("dataset", "ai_model")
    assert spec.component_kinds(rule) == ("ai_model", "dataset")
    text = _requires(f"[{kind}]", _TWO_KINDS_PROBE).replace(*_FOR_SPDX3)
    with pytest.raises(SpecLoadError, match=rf"no active rule is about: \['{kind}'\]"):
        load_spec(_write(tmp_path, text))


def test_component_kinds_of_active_sub_rules(tmp_path: Path) -> None:
    """A sub-rule that is not active may be about another kind."""
    subs = _SUB.replace(_PROBE, _NAME_PROBE) + _rule(1, "demo-c", f"{_PARENT}, sub: 2")
    parent, active, inactive = load_spec(_write(tmp_path, _roll_up(subs))).rules
    dataset = ProbeRef(name="require_property", params={"kind": "dataset"})
    inactive = dataclasses.replace(inactive, status="catalogue-only", probe=dataset)
    spec = dataclasses.replace(_demo_spec(), rules=(parent, active, inactive))
    spec.check_sub_rules()
    assert spec.component_kinds(parent) == ("component",)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ([{"aggregation": "one-of"}, {}], "C-001: aggregation must be one of"),
        ([{}, {"aggregation": "one-of"}], r"C-001\.1: aggregation must be one of"),
        ([{}, {"sub": True}], r"C-001\.True: a sub-rule needs both"),
        ([{}, {"sub": "1"}], r"C-001\.1: a sub-rule needs both .* sub '1'"),
        ([{}, {"sub": 100}], r"C-001\.100: a sub-rule needs both"),
        ([{"sub": False}, {}], "C-001: a sub-rule needs both"),
    ],
)
def test_sub_rules_of_a_spec_not_loaded_from_a_file(
    tmp_path: Path, changes: list[dict[str, Any]], message: str
) -> None:
    """The values that the loader rejects are errors in a spec built in code."""
    spec = load_spec(_write(tmp_path, _roll_up(_SUB)))
    rules = tuple(dataclasses.replace(r, **c) for r, c in zip(spec.rules, changes))
    with pytest.raises(ValueError, match=message):
        dataclasses.replace(spec, rules=rules).check_sub_rules()


def test_example_rule_file_loads() -> None:
    spec = load_spec(_RULES_DIR / "_example.yaml")
    assert spec.rule_id(spec.rules[-1]) == "CUSTOM-DEMO-DF-003.2"


def test_loader_accepts_probeless_tbd_and_catalogue_rules(tmp_path: Path) -> None:
    probeless = _GOOD.replace(f"    {_PROBE}\n", "")
    for status in ("tbd", "catalogue-only"):
        spec = load_spec(
            _write(
                tmp_path,
                probeless.replace(
                    "slug: demo-a", f"slug: demo-a\n    status: {status}"
                ),
            )
        )
        assert spec.rules[0].probe is None


def test_loader_rejects_non_utf8_file(tmp_path: Path) -> None:
    path = tmp_path / "demo.yaml"
    path.write_bytes(b"spec: {id: x\xff}\n")
    with pytest.raises(SpecLoadError):
        load_spec(path)


@pytest.mark.xfail(
    yaml.__version__ == "6.0.4",
    reason="PyYAML 6.0.4 merge-key precedence bug (yaml/pyyaml#953, #1013)",
    strict=True,
)
def test_unique_key_loader_allows_chained_merge_keys() -> None:
    text = "base: &B {x: 1}\nouter:\n  mid: &A {<<: *B, x: 2}\ntop: {<<: *A}\n"
    loaded = yaml.load(text, Loader=_UniqueKeyLoader)  # nosec B506
    assert loaded["top"] == loaded["outer"]["mid"] == {"x": 2}


def test_probe_registration_contract(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(probe_registry, "_PROBES", {})
    scoped = frozenset({"supplier"})

    def kwargs_probe(  # pylint: disable=unused-argument
        checker: Any, **kw: Any
    ) -> list[Finding]:
        return []

    def plain_probe(checker: Any) -> list[Finding]:  # pylint: disable=unused-argument
        return []

    for fn, attributes in (
        (kwargs_probe, None),
        (plain_probe, scoped),
    ):
        with pytest.raises(ValueError):
            probe_registry.probe("p", attributes=attributes)(fn)
    assert not probe_registry.registered_names()


def test_scoped_probe_attribute_must_be_given_explicitly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def dflt(  # pylint: disable=unused-argument
        checker: Any, *, attribute: str = "supplier"
    ) -> list[Finding]:
        return []

    monkeypatch.setitem(probe_registry._PROBES, "dflt", dflt)
    monkeypatch.setitem(
        probe_registry._ATTRIBUTE_SCOPES, "dflt", frozenset({"supplier"})
    )
    text = _GOOD.replace(
        "require_document_attribute, params: { attribute: author }", "dflt"
    )
    with pytest.raises(SpecLoadError):  # default is not enough: no raw KeyError
        load_spec(_write(tmp_path, text))


def test_loaded_spec_survives_copy_and_pickle() -> None:
    spec = get_spec("fsct3")
    assert copy.deepcopy(spec) == spec
    assert pickle.loads(pickle.dumps(spec)) == spec  # nosec B301
    assert dataclasses.asdict(spec)["rules"][0]["slug"] == spec.rules[0].slug


def test_loader_keeps_quoted_scalars_as_strings(tmp_path: Path) -> None:
    text = _with("spec_clause_number: '1.10'").replace("code: C", "code: 'NO'")
    s = load_spec(_write(tmp_path, text))
    assert s.rules[0].spec_clause_number == "1.10"
    assert s.rule_id(s.rules[0]) == "CUSTOM-DEMO-NO-001"


def test_loader_requires_baseline_level_zero(tmp_path: Path) -> None:
    bad = _GOOD.replace(
        "categories:",
        "maturity_levels:\n  - level: 1\n    id: deep\ncategories:",
    )
    with pytest.raises(SpecLoadError):
        load_spec(_write(tmp_path, bad))


# ---- cross-spec consistency (every packaged rules/*.yaml) ------------------


@pytest.mark.parametrize("spec_id", spec_ids())
def test_rule_ids_unique_per_spec(spec_id: str) -> None:
    spec = get_spec(spec_id)
    ids = [spec.rule_id(r) for r in spec.rules]
    assert len(ids) == len(set(ids)), f"duplicate rule ids in {spec_id!r}: {ids}"


@pytest.mark.parametrize("spec_id", spec_ids())
def test_active_rules_have_a_probe(spec_id: str) -> None:
    spec = get_spec(spec_id)
    missing = [
        spec.rule_id(r)
        for r in spec.rules
        if r.status == "active" and r.probe is None and not r.is_roll_up
    ]
    assert not missing, f"{spec_id!r} has active rules with no probe: {missing}"


@pytest.mark.parametrize("spec_id", spec_ids())
def test_shipped_rules_have_filename_and_prose(spec_id: str) -> None:
    spec = get_spec(spec_id)
    assert (_RULES_DIR / f"{spec_id}.yaml").is_file()  # filename == spec id
    for rule in spec.rules:
        assert rule.competency_question and rule.warning, rule.slug
        checked_by_id = rule.element_id or rule.status == "catalogue-only"
        assert checked_by_id or spec_id == "g7ai", rule.slug


# Rule ids, their elements and status are public contract: changing one is
# deliberate, so it must show up here.
_CATALOGUE = {
    "ntia": "DF-001 supplier, DF-002 name, DF-003 version, DF-004 unique_identifier,"
    " DF-005 dependency_relationship, DF-006 author, DF-007 timestamp",
    "fsct3": "META-001 author, META-002 timestamp, META-003 sbom_type,"
    " META-004 primary_component!,"
    " COMP-001 name, COMP-002 version, COMP-003 supplier, COMP-004 unique_identifier,"
    " COMP-005 cryptographic_hash!, COMP-006 dependency_relationship,"
    " COMP-007 concluded_license, COMP-008 copyright_notice",
    "cisa2026": "META-001 author, META-002!, META-003 spec_version,"
    " META-004 spec_version, META-005 sbom_type, META-006 timestamp,"
    " META-007 tool_name, META-008 tool_version, META-009!, COMP-001 producer,"
    " COMP-002 dependency_relationship, COMP-003 cryptographic_hash,"
    " COMP-004 hash_algorithm, COMP-005 software_identifier,"
    " COMP-006 concluded_license, COMP-007 name, COMP-008 version",
    "g7ai": "MD-001, MD-002!, MD-003!, MD-004 spec_version, MD-005!, MD-006, MD-007!,"
    " MD-008 sbom_type, MD-009 timestamp, MD-010, SLP-001, SLP-002, SLP-003, SLP-004,"
    " SLP-005, SLP-006!, SLP-007!, SLP-008!, SLP-008.1!, SLP-008.2!, SLP-008.3!,"
    " SLP-009, MDL-001, MDL-002, MDL-003, MDL-004, MDL-005, MDL-006, MDL-006.1!,"
    " MDL-006.2, MDL-006.3, MDL-006.4, MDL-006.5, MDL-007, MDL-008, MDL-009, MDL-009.1,"
    " MDL-009.2!, MDL-009.3!, MDL-009.4, MDL-010!, MDL-010.1!, MDL-010.2!, MDL-010.3!,"
    " MDL-010.4!, MDL-011, MDL-011.1, MDL-011.2!, MDL-012, MDL-012.1!, MDL-013, DP-001,"
    " DP-002, DP-002.1, DP-002.2, DP-002.3, DP-003, DP-003.1!, DP-003.2, DP-003.3,"
    " DP-004, DP-005, DP-006, DP-006.1, DP-006.2, DP-006.3, DP-006.4!, DP-006.5,"
    " DP-007!, DP-008, DP-008.1, DP-008.2!, DP-008.3!, DP-009, DP-010, INF-001,"
    " INF-002, SP-001!, SP-002!, SP-003, SP-004, KPI-001!, KPI-002!",
}  # "!" = catalogue-only; most g7ai elements have no element id


@pytest.mark.parametrize("spec_id", spec_ids())
def test_shipped_catalogue_is_pinned(spec_id: str) -> None:
    spec = get_spec(spec_id)
    got = [
        f"{spec.rule_id(r).split('-', 2)[2]} {r.element_id}".strip()
        + ("!" if r.status == "catalogue-only" else "")
        for r in spec.rules
    ]
    assert got == [x.strip() for x in _CATALOGUE[spec_id].split(",")]


@pytest.mark.parametrize("spec_id", spec_ids())
def test_rules_match_the_ontology_snapshot(spec_id: str) -> None:
    # The level comes from the provision. A `ConditionalRequirement` of the
    # vocabulary (level `warning`) is a `recommendation` in the rule files.
    spec = get_spec(spec_id)
    parents = [(r, spec.parent_rule(r)) for r in spec.rules]
    rules = {
        spec.rule_id(r): {
            "id": spec.rule_id(r),
            "slug": r.slug,
            "level": spec.severity(r),
            "parent": spec.rule_id(parent) if parent else None,
            "aggregation": r.aggregation or None,
        }
        for r, parent in parents
        if r.status != "tbd"
    }
    known = json.loads(_ONTOLOGY.read_text(encoding="utf-8"))[spec_id]
    assert rules == {rule["id"]: rule for rule in known}


@pytest.mark.parametrize(
    ("extra", "expected", "covers_spdx2"),
    [
        ("", (), True),
        ("\n  sbom_specs: []", (), True),
        ("\n  sbom_specs: [spdx3]", ("spdx3",), False),
        ("\n  sbom_specs: [spdx3, spdx2]", ("spdx3", "spdx2"), True),
    ],
)
def test_loader_sbom_specs(
    tmp_path: Path, extra: str, expected: tuple[str, ...], covers_spdx2: bool
) -> None:
    s = load_spec(_write(tmp_path, _GOOD.replace("id: demo", f"id: demo{extra}")))
    assert s.sbom_specs == expected
    assert s.covers_sbom_spec("spdx2") is covers_spdx2
    assert s.covers_sbom_spec("spdx3")


def test_loader_advisory_and_required_kinds(tmp_path: Path) -> None:
    s = load_spec(_write(tmp_path, _GOOD))
    assert (s.advisory, s.required_kinds) == ("", ())
    text = _REQUIRES_DATASET.replace("id: demo", "id: demo\n  advisory: Not mandatory.")
    s = load_spec(_write(tmp_path, (text + _DATASET_RULE).replace(*_FOR_SPDX3)))
    assert (s.advisory, s.required_kinds) == ("Not mandatory.", ("dataset",))


def test_loader_rule_prefix(tmp_path: Path) -> None:
    text = _GOOD.replace("id: demo", "id: demo\n  rule_prefix: BOM-DEMO2026")
    s = load_spec(_write(tmp_path, text))
    assert s.rule_id(s.rules[0]) == "BOM-DEMO2026-C-001"


@pytest.mark.parametrize(
    "path", sorted(_RULES_DIR.glob("*.yaml")), ids=lambda p: p.stem
)
def test_shipped_rule_ids_are_not_custom(path: Path) -> None:
    """Only the example leaves out the prefix of the BOM vocabulary."""
    prefix = load_spec(path).rule_prefix
    assert prefix.startswith("BOM-") is (path.stem != "_example")


def test_probe_of_a_rule_that_is_not_active() -> None:
    """Only an active rule runs its probe, so only then must it fit every SBOM."""
    params = {"properties": ["name"]}
    probe = ProbeRef(name="require_document_property", params=params)
    spec = _demo_spec()
    for rule in spec.rules:
        problem = probe_problem(spec, dataclasses.replace(rule, probe=probe))
        assert bool(problem) is (rule.status == "active")


def test_example_of_rules_for_spdx3(tmp_path: Path) -> None:
    """The commented rule of the example loads if the file is changed as its
    comment says, with either of its probes."""
    text = (_RULES_DIR / "_example.yaml").read_text(encoding="utf-8")
    lines = text.replace("# sbom_specs: [spdx3]", "sbom_specs: [spdx3]").splitlines()
    first = lines.index("  # - number: 4")
    rule = [f"  {line[4:]}" for line in lines[first:]]
    end = next(i for i, line in enumerate(rule) if "One value of a" in line)
    any_probe = rule[: rule.index("    probe:")] + rule[end + 1 :]
    with pytest.raises(SpecLoadError, match="the override for 'spdx3' needs a spec"):
        load_spec(_write(tmp_path, "\n".join(lines[:first] + rule[:end])))
    override = lines.index("      spdx3:")
    del lines[override : override + 3]
    for name, keys in (("require_property", rule[:end]), ("require_any", any_probe)):
        spec = load_spec(_write(tmp_path, "\n".join(lines[: first - 3] + keys)))
        probe = spec.rules[-1].probe
        assert probe and probe.name == name
