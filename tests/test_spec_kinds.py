# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Tests for the ``kinds`` key of a spec: the kind ``system``, and kinds of its own."""

from __future__ import annotations

import json
from dataclasses import replace
from typing import TYPE_CHECKING

import pytest

from ntia_conformance_checker import RuleBasedChecker
from ntia_conformance_checker.spec import SpecKind
from ntia_conformance_checker.spec_loader import SpecLoadError, load_spec

from .test_spdx3_probes import (
    AI,
    BASE,
    CORE,
    RULE_ID,
    SPDX2,
    _add,
    _failing,
    _link,
    _root,
    _set,
)

if TYPE_CHECKING:
    from pathlib import Path

    from ntia_conformance_checker.spec import Spec

    from .test_spdx3_probes import Edit

PACKAGE = "root: true, types: [software_Package]"
NOT_DATASET = f"{PACKAGE}, not_types: [dataset_DatasetPackage]"
NO_SYSTEM = "The SBOM states no system: a system is a root element of type "
NOT_MET = " So the rules about the system could not be met."
NOT_CHECKED = f" So the rules about the system were not checked: {RULE_ID}."


PROBE = "name: require_property, params: { kind: system, properties: [comment] }"


def _spec(
    tmp_path: Path, kinds: str, sbom_specs: str = "[spdx3]", probe: str = PROBE
) -> Spec:
    """Load a spec with one rule; ``kinds`` is YAML, or empty."""
    path = tmp_path / "demo.yaml"
    path.write_text(
        f"""
spec:
  id: demo
  title: Demo
  sbom_specs: {sbom_specs}
  {kinds and f"kinds: {kinds}"}
categories: [{{ id: c, code: C, title: C }}]
rules:
  - number: 1
    slug: demo-a
    spec_category: c
    probe: {{ {probe} }}
""",
        encoding="utf-8",
    )
    return load_spec(path)


def _check(tmp_path: Path, kinds: str, *roots: str) -> RuleBasedChecker:
    """Check the AI fixture, with these roots, against a spec with ``kinds``."""
    sbom = json.loads(AI.read_text(encoding="utf-8"))
    _root(*roots)(sbom["@graph"])
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(sbom), encoding="utf-8")
    spec = _spec(tmp_path, kinds and f"{{ system: {{ {kinds} }} }}")
    return RuleBasedChecker(str(path), compliance=spec, sbom_spec="spdx3")


@pytest.mark.parametrize(
    ("kinds", "expected"),
    [
        ("", ()),
        ("{}", ()),
        (
            f"{{ system: {{ {PACKAGE} }} }}",
            (SpecKind(name="system", root=True, types=("software_Package",)),),
        ),
        (
            f"{{ system: {{ {NOT_DATASET} }} }}",
            (
                SpecKind(
                    name="system",
                    root=True,
                    types=("software_Package",),
                    not_types=("dataset_DatasetPackage",),
                ),
            ),
        ),
    ],
)
def test_loader_kinds(
    tmp_path: Path, kinds: str, expected: tuple[SpecKind, ...]
) -> None:
    """A spec defines no kind unless it says so."""
    assert _spec(tmp_path, kinds).kinds == expected


# The app, the model and the dataset are the roots; none has a comment.
@pytest.mark.parametrize(
    ("kinds", "systems"),
    [
        ("", ["app", "dataset", "model"]),
        (PACKAGE, ["app", "dataset", "model"]),  # Subclasses included
        ("root: true, types: [ai_AIPackage]", ["model"]),
        (
            "root: true, types: [ai_AIPackage, dataset_DatasetPackage]",
            ["dataset", "model"],
        ),
        (NOT_DATASET, ["app", "model"]),
        (f"{PACKAGE}, not_types: [ai_AIPackage, dataset_DatasetPackage]", ["app"]),
    ],
)
def test_system_is_a_root_of_the_types(
    tmp_path: Path, kinds: str, systems: list[str]
) -> None:
    """The rules about the system are evaluated on the roots of ``types``, or
    of a subclass, that are not of ``not_types``."""
    checker = _check(tmp_path, kinds, "app", "model", "dataset")
    assert sorted(_failing(checker)) == systems
    advised = {m.context.spdx_id for m in checker.conformance_messages}
    assert advised == {BASE + s for s in systems if s != "app"}


@pytest.mark.parametrize(
    ("kinds", "root", "note"),
    [
        (
            "root: true, types: [ai_AIPackage, dataset_DatasetPackage]",
            "app",
            f"{NO_SYSTEM}ai_AIPackage or dataset_DatasetPackage, or of a subclass.",
        ),
    ],
)
def test_no_root_of_the_types(tmp_path: Path, kinds: str, root: str, note: str) -> None:
    """Without a root of the types, the SBOM has no system; the finding and
    one advisory say what a system is, and the root is not named as one."""
    checker = _check(tmp_path, kinds, root)
    result = checker.rule_results()[RULE_ID]
    assert (result.outcome, [f.note for f in result.findings]) == ("missing", [note])
    assert not checker.compliant
    messages = [m.validation_message for m in checker.conformance_messages]
    assert messages == [f"Advisory: {note}{NOT_MET}"]


@pytest.mark.parametrize(
    ("left_out", "roots"),
    [
        ("dataset_DatasetPackage", "dataset"),
        ("dataset_DatasetPackage", "dataset test-dataset"),
        ("ai_AIPackage", "model"),
        ("ai_AIPackage, dataset_DatasetPackage", "model dataset"),
    ],
)
def test_only_roots_that_are_left_out(
    tmp_path: Path, left_out: str, roots: str
) -> None:
    """If every root package is one that the spec leaves out, there is no system
    to ask the rules of. An SBOM on which nothing is checked does not conform."""
    kinds = f"{PACKAGE}, not_types: [{left_out}]"
    checker = _check(tmp_path, kinds, *roots.split())
    result = checker.rule_results()[RULE_ID]
    assert (result.outcome, result.findings) == ("not-checked", ())
    assert not checker.compliant
    assert not checker.table_elements
    assert not checker.all_components_without_info
    nothing, advisory = [m.validation_message for m in checker.conformance_messages]
    assert nothing.startswith("No requirement of 'demo' applies to this SBOM")
    types = left_out.replace(", ", " or ")
    assert f"but not of type {types}.{NOT_CHECKED}" in advisory


def test_only_excluded_roots(tmp_path: Path) -> None:
    """Every root package must be left out, not only one of them."""
    for roots, expected in ((("app", "dataset"), False), (("dataset",), True)):
        adapter = _check(tmp_path, NOT_DATASET, *roots).adapter
        assert adapter.has_only_excluded_roots("system") is expected


SYSTEM = SpecKind(name="system", root=True, types=("software_Package",))


@pytest.mark.parametrize(
    ("kinds", "sbom_specs", "message"),
    [
        ((replace(SYSTEM, types=("Nope",)),), ("spdx3",), "types has unknown SPDX 3"),
        ((replace(SYSTEM, types=()),), ("spdx3",), "system: types is empty"),
        ((replace(SYSTEM, root=False),), ("spdx3",), "system: root must be"),
        (
            (replace(SYSTEM, not_types=("software_File",)),),
            ("spdx3",),
            "system: not_types must be subclasses",
        ),
        ((replace(SYSTEM, name="dataset"),), ("spdx3",), "can only define"),
        ((SYSTEM, SYSTEM), ("spdx3",), r"once, .* got \['system', 'system'\]"),
        (
            (replace(SYSTEM, any_of=({"has": ["name"]},)),),
            ("spdx3",),
            "system: any_of and others_advisory are for other kinds",
        ),
        (
            (replace(SYSTEM, name="own", any_of=({"has": ["x"]},)),),
            ("spdx3",),
            "own: any_of, item 1: has has unknown",
        ),
        ((SYSTEM,), (), r"sbom_specs must be \['spdx3'\]; got \[\]"),
    ],
)
def test_checker_rejects_kinds_of_a_spec_made_in_code(
    tmp_path: Path,
    kinds: tuple[SpecKind, ...],
    sbom_specs: tuple[str, ...],
    message: str,
) -> None:
    """A spec that is not loaded from a file is checked as one that is."""
    spec = replace(_spec(tmp_path, ""), kinds=kinds, sbom_specs=sbom_specs)
    with pytest.raises(ValueError, match=f"Spec 'demo': spec kinds.*{message}"):
        RuleBasedChecker(str(AI), compliance=spec, sbom_spec="spdx3")


def _own(definition: str) -> str:
    """Define a kind of the spec's own."""
    return f"{{ own: {{ {definition} }} }}"


def _check_own(
    tmp_path: Path, definition: str, probe: str, *edits: Edit
) -> RuleBasedChecker:
    """Check the AI fixture, with edits, against a spec with a kind of its own."""
    sbom = json.loads(AI.read_text(encoding="utf-8"))
    for edit in edits:
        edit(sbom["@graph"])
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(sbom), encoding="utf-8")
    spec = _spec(tmp_path, _own(definition), probe=probe)
    return RuleBasedChecker(str(path), compliance=spec, sbom_spec="spdx3")


TYPES = "types: [software_Package]"
NO_COMMENT = "name: require_property, params: { kind: own, properties: [comment] }"
FILE = "linked: [hasDistributionArtifact]"
HAS_FILE = (
    "relationship: { relationships: [hasDistributionArtifact], "
    "target: { types: [software_File] } }"
)
IMPORTED = "https://example.org/imported"
IMPORTS = {"import": [{"type": "ExternalMap", "externalSpdxId": IMPORTED}]}


# The app, the model, dataset and test-dataset are reachable; none has a comment.
@pytest.mark.parametrize(
    ("definition", "edits", "expected"),
    [
        ("types: [ai_AIPackage]", [], ["model"]),
        (f"root: true, {TYPES}", [], ["app"]),
        (f"{TYPES}, not_types: [dataset_DatasetPackage]", [], ["app", "model"]),
        *[
            (
                f"{TYPES}, any_of: [{{ {condition} }}]",
                [
                    _add("software_File", "file", name="f"),
                    _link("app", "hasDistributionArtifact", BASE + "file"),
                    _link("model", "hasDistributionArtifact", BASE + "undefined"),
                    _link("dataset", "hasDistributionArtifact", CORE + "NoneElement"),
                ],
                expected,
            )
            for condition, expected in (
                (FILE, ["app", "model"]),
                (HAS_FILE, ["app"]),
                # All the keys of a condition hold for the same component
                (f"{FILE}, has: [ai_typeOfModel]", list[str]()),
                (f"{HAS_FILE}, has: [name]", ["app"]),
                # One of the conditions is enough
                (f"{HAS_FILE} }}, {{ linked: [trainedOn]", ["app", "model"]),
            )
        ],
        (
            f"{TYPES}, any_of: [{{ has: [software_primaryPurpose/archive] }}]",
            [_set("dataset", software_primaryPurpose="archive")],
            ["dataset"],
        ),
        # What an unreachable component states is ignored
        (
            f"{TYPES}, any_of: [{{ relationship: "
            f"{{ relationships: [dependsOn], direction: to }} }}]",
            [_add("software_Package", "p"), _link("p", "dependsOn", BASE + "app")],
            [],
        ),
    ],
)
def test_kind_of_the_spec(
    tmp_path: Path, definition: str, edits: list[Edit], expected: list[str]
) -> None:
    """A rule about a kind of the spec's own is asked of these components only."""
    checker = _check_own(tmp_path, definition, NO_COMMENT, *edits)
    outcome = checker.rule_results()[RULE_ID].outcome
    assert outcome == ("missing" if expected else "not-applicable")
    assert sorted(_failing(checker) if expected else []) == expected


@pytest.mark.parametrize(
    ("condition", "advised"),
    [(FILE, "App, TestData, TrainingData"), ("has: [name]", "")],
)
def test_others_advisory(tmp_path: Path, condition: str, advised: str) -> None:
    """One advisory names the reachable components that are not of the kind."""
    checker = _check_own(
        tmp_path,
        f"{TYPES}, any_of: [{{ {condition} }}], others_advisory: have no file",
        NO_COMMENT,
        _add("software_Package", "unreachable", name="Unreachable"),
        _link("model", "hasDistributionArtifact", BASE + "undefined"),
    )
    texts = [m.validation_message for m in checker.conformance_messages]
    assert texts == ([f"Advisory: have no file: {advised}"] if advised else [])


def test_no_component_of_the_kind(tmp_path: Path) -> None:
    """A kind of the spec's own is not one that an SBOM must have, also if only an
    unreachable component is of it."""
    checker = _check_own(
        tmp_path,
        f"{TYPES}, any_of: [{{ {FILE} }}]",
        NO_COMMENT,
        _add("software_Package", "p"),
        _link("p", "hasDistributionArtifact", BASE + "undefined"),
    )
    assert checker.rule_results()[RULE_ID].outcome == "not-applicable"


def test_imported_element_in_a_condition(tmp_path: Path) -> None:
    """An imported element tells the kind of a component, whatever the rule accepts."""
    checker = _check_own(
        tmp_path,
        f"{TYPES}, any_of: [{{ relationship: {{ relationships: [dependsOn] }} }}]",
        "name: require_relationship, accept_with_advisory: [imported], "
        "params: { kind: own, relationships: [dependsOn] }",
        _set("SpdxDocument", **IMPORTS),
        _link("app", "dependsOn", IMPORTED),
    )
    assert checker.rule_results()[RULE_ID].outcome == "present"
    texts = [m.validation_message for m in checker.conformance_messages]
    assert len(texts) == 1 and "for these components: App" in texts[0]


@pytest.mark.parametrize(
    ("definition", "probe", "message"),
    [
        *[
            (f"{TYPES}, {more}", NO_COMMENT, f"spec kinds.own.*{message}")
            for more, message in (
                ("any_of: []", "any_of must be a non-empty list"),
                (f"any_of: {{ {FILE} }}", "any_of must be a non-empty list"),
                ("any_of: [x]", "any_of, item 1: must be a mapping"),
                ("any_of: [{}]", "item 1: must have at least one of"),
                (f"any_of: [{{ {FILE} }}, {{ types: [x] }}]", "item 2: unknown keys"),
                ("any_of: [{ linked: [x] }]", "linked has unknown"),
                ("any_of: [{ linked: [] }]", "linked must be a non-empty list"),
                ("any_of: [{ has: [contentType] }]", "has has unknown"),
                ("any_of: [{ relationship: { relationships: [x] } }]", "relationship:"),
                ("others_advisory: ' '", "others_advisory is blank"),
                ("others_advisory: 1", "others_advisory must be a text"),
            )
        ],
        (
            TYPES,
            PROBE.replace("system", "owm"),
            r"\['ai.* 'own', 'system'\]; got 'owm'",
        ),
        (
            TYPES,
            "name: require_any, params: { probes: "
            f"[{{ {NO_COMMENT} }}, {{ {PROBE.replace('system', 'owm')} }}] }}",
            "kind must be one of .* got 'owm'",
        ),
        (
            TYPES,
            "name: require_component_attribute, "
            "params: { kind: own, attribute: version }",
            "kind must be one of",
        ),
    ],
)
def test_loader_rejects_a_kind_of_the_spec(
    tmp_path: Path, definition: str, probe: str, message: str
) -> None:
    """A condition or a kind that is not valid is an error when the file is loaded."""
    with pytest.raises(SpecLoadError, match=message):
        _spec(tmp_path, _own(definition), probe=probe)


def test_kinds_do_not_apply_to_spdx2(tmp_path: Path) -> None:
    """A spec with kinds is for SPDX 3 only: no rule applies to an SPDX 2 SBOM."""
    spec = _spec(tmp_path, f"{{ system: {{ {NOT_DATASET} }} }}")
    checker = RuleBasedChecker(str(SPDX2), compliance=spec, sbom_spec="spdx2")
    assert checker.rule_results()[RULE_ID].outcome == "not-applicable"


TYPE_LIST = "must be a list of distinct SPDX 3 type names"
SUBCLASSES = "not_types must be subclasses of one of the types"
ROOT = ": root must be true, as the system is a root element of the SBOM"


@pytest.mark.parametrize(
    ("kinds", "sbom_specs", "message"),
    [
        ("[system]", "[spdx3]", "spec kinds must be a mapping"),
        ("null", "[spdx3]", "spec kinds must be a mapping"),
        *[
            (f"{{ system: {{ {PACKAGE} }} }}", specs, r"sbom_specs must be \['spdx3'\]")
            for specs in ("[]", "[spdx2]", "[spdx3, spdx2]")
        ],
        *[
            (f"{{ {kind}: {{ {PACKAGE} }} }}", "[spdx3]", message)
            for kind, message in (
                ("dataset", r"can only define \['system'\].*got \['dataset'\]"),
                ("ai_model", r"can only define \['system'\].*got \['ai_model'\]"),
                ("component", r"can only define \['system'\]"),
                ("document", r"can only define \['system'\]"),
                ("Own", r"can only define \['system'\]"),
                ("1", r"can only define \['system'\]"),
            )
        ],
        *[
            (f"{{ system: {definition} }}", "[spdx3]", f"kinds.system{message}")
            for definition, message in (
                ("[software_Package]", " must be a mapping"),
                (f"{{ name: system, {PACKAGE} }}", r": \['name'\] "),
                (f"{{ {TYPES} }}", f"{ROOT}; got False"),
                (f"{{ root: false, {TYPES} }}", f"{ROOT}; got False"),
                (f"{{ root: 'true', {TYPES} }}", ".root must be a boolean; got 'true'"),
                (f"{{ root: 1, {TYPES} }}", ".root must be a boolean; got 1"),
                (f"{{ root: null, {TYPES} }}", ".root must be a boolean; got None"),
                ("{ root: true }", f".types {TYPE_LIST}, not empty"),
                ("{ root: true, types: [] }", f".types {TYPE_LIST}, not empty"),
                ("{ root: true, types: software_Package }", f".types {TYPE_LIST}"),
                ("{ root: true, types: [1] }", f".types {TYPE_LIST}"),
                (f"{{ {PACKAGE[:-1]}, software_Package] }}", f".types {TYPE_LIST}"),
                (
                    "{ root: true, types: [Package] }",
                    r": types has unknown .*\['Package'\]",
                ),
                (
                    "{ root: true, types: [ai_AIPackage, software_File, Agent] }",
                    r": types must be software_Package or subclasses of it, as a "
                    r"component is a package; got \['software_File', 'Agent'\]",
                ),
                (
                    f"{{ {PACKAGE}, not_types: ai_AIPackage }}",
                    f".not_types {TYPE_LIST}",
                ),
                (f"{{ {PACKAGE}, not_types: [Nope] }}", r": not_types has unknown"),
                (f"{{ {PACKAGE}, not_types: [software_File] }}", f": {SUBCLASSES}"),
                (f"{{ {PACKAGE}, not_types: [software_Package] }}", f": {SUBCLASSES}"),
                (
                    "{ root: true, types: [ai_AIPackage], "
                    "not_types: [software_Package] }",
                    rf": {SUBCLASSES} \['ai_AIPackage'\]; got \['software_Package'\]",
                ),
            )
        ],
    ],
)
def test_loader_rejects_kinds(
    tmp_path: Path, kinds: str, sbom_specs: str, message: str
) -> None:
    """A kind that cannot be defined, or a definition that is not valid, is an
    error when the file is loaded."""
    with pytest.raises(SpecLoadError, match=f"demo.yaml: .*{message}"):
        _spec(tmp_path, kinds, sbom_specs)
