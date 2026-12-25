# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Tests of what the G7 SBOM for AI rules read as the system and as an agent."""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING, Any

import pytest

from ntia_conformance_checker import SbomChecker, main

from .test_g7ai import (
    _ADVISORY,
    _POLICY,
    BASE,
    CONFORMANT,
    PREFIX,
    _add,
    _check,
    _edited,
    _relate,
    _rules,
    _set,
    _software,
)

if TYPE_CHECKING:
    from pathlib import Path

    from .test_g7ai import Edit


_NO_SYSTEM = (
    "The SBOM states no system: a system is a root element of type "
    "software_Package, or of a subclass, but not of type dataset_DatasetPackage. "
    "So the rules about the system were not checked: "
)


def _root(*names: str) -> Edit:
    """Make elements the roots of the SBOM."""
    return _set("SBOM1", rootElement=[BASE + name for name in names])


# MD-010, SLP-001 to SLP-005, SLP-009, INF-001, INF-002, SP-003 and SP-004
_SYSTEM_ELEMENTS = (
    "SBOM dependency relationship, system name, system components, system "
    "producer, system version, system timestamp, intended application area, "
    "infrastructure software, infrastructure hardware, cybersecurity policy "
    "information, vulnerability referencing"
)
_ONLY_SYSTEM_ELEMENTS = _SYSTEM_ELEMENTS.removesuffix(
    ", cybersecurity policy information, vulnerability referencing"
)

# Roots: edits, the roots named in an advisory, the entries of
# systemJudgedByModel, and where "System components" (SLP-002) is missing. A
# dataset is not a system (`kinds` of the rule file).
_ROOTS: dict[str, tuple[tuple[Edit, ...], str, list[str], str]] = {
    "plain package": ((_software,), "", [], ""),
    "AI application": ((), "", [], ""),
    "AI package without purpose": (
        (_set("System1", software_primaryPurpose=None),),
        "System1",
        ["Test AI System"],
        "",
    ),
    "model": ((_root("Model1"),), "Model1", ["Test AI Model"], "Model1"),
    "model without name": (
        (_root("Model1"), _set("Model1", name=None)),
        "Model1",
        [BASE + "Model1"],
        "Model1",
    ),
    "dataset": ((_root("Dataset1"),), "", [], "not-checked"),
    "system and dataset": ((_root("System1", "Dataset1"),), "", [], ""),
    "system and model": (
        (_root("System1", "Model1"),),
        "Model1",
        ["Test AI Model"],
        "Model1",
    ),
    "model, dataset and organization": (
        (_root("Model1", "Dataset1", "Org1"),),
        "Model1",
        ["Test AI Model"],
        "Model1",
    ),
}


@pytest.mark.parametrize(
    ("edits", "roots", "models", "missing"), _ROOTS.values(), ids=_ROOTS.keys()
)
def test_root_that_is_a_model_or_a_dataset(
    tmp_path: Path, edits: tuple[Edit, ...], roots: str, models: list[str], missing: str
) -> None:
    """Every report names a model that the system rules were also evaluated on;
    they are not evaluated on a dataset."""
    checker = _edited(tmp_path, *edits)
    _, *advisories = checker.conformance_messages
    if missing == "not-checked":  # No system: one advisory, about no element
        assert advisories.pop().validation_message == (
            f"Advisory: {_NO_SYSTEM}{_ONLY_SYSTEM_ELEMENTS}."
        )
    assert [a.context.spdx_id for a in advisories] == [
        BASE + root for root in roots.split()
    ]
    for advisory in advisories:
        assert "a root of the SBOM, is read as an AI model." in (
            advisory.validation_message
        )
        assert advisory.validation_message.startswith("Advisory: ")
        assert (
            f"on it too: {_SYSTEM_ELEMENTS}. This is the reading of this tool"
            in advisory.validation_message
        )
    result = checker.rule_results()[PREFIX + "SLP-002"]
    failing = " ".join(f.component_id.removeprefix(BASE) for f in result.findings)
    assert (failing or result.outcome) == (missing or "present")
    assert checker.output_json().get("systemJudgedByModel", []) == models
    properties = checker.output_sarif()["runs"][0]["properties"]
    assert properties.get("systemJudgedByModel", []) == models
    assert ("systemJudgedByModel" in properties) is bool(models)
    html = checker.output_html()
    assert html.count("a root of the SBOM, is read as") == len(advisories)
    assert "The following advisories apply to this result:" in html


_SYSTEM_RULES = set(
    "MD-010 SLP-001 SLP-002 SLP-003 SLP-004 SLP-005 SLP-009 INF-001 INF-002".split()
)


@pytest.mark.parametrize("with_model", [False, True])
def test_dataset_as_the_only_root(tmp_path: Path, with_model: bool) -> None:
    """The rules about the system are not checked; those about a model are, also
    those that the system or a model can meet."""
    edits = [_root("Dataset1")]
    if with_model:
        edits += [
            _relate("Dataset1", "contains", "Model1"),
            _set("Model1", externalRef=[_POLICY, _ADVISORY]),
        ]
    checker = _edited(tmp_path, *edits)
    conformant = _check(CONFORMANT)
    unchecked = _rules(conformant, "not-checked") | _SYSTEM_RULES
    assert _rules(checker, "not-checked") == unchecked
    about_model = {
        rule
        for rule in _rules(conformant, "present")
        if rule.startswith(("MDL", "SP-"))
    }
    assert _rules(checker, "missing") == (set() if with_model else about_model)
    assert checker.compliant is with_model
    findings = [f for r in checker.rule_results().values() for f in r.findings]
    assert all(f.note.endswith("from the SBOM root.") for f in findings)
    first = checker.conformance_messages[0].validation_message
    assert f"Not checked ({len(unchecked)} of 83 rules): SBOM version, " in first


@pytest.mark.parametrize("output", ["print", "json", "html", "sarif"])
def test_dataset_root_reports_no_system(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    output: str,
) -> None:
    """Every report, also the short text one, says once why the rules about
    the system are not checked."""
    path = _edited(tmp_path, _root("Dataset1")).file
    monkeypatch.setattr(sys, "argv", ["sbomcheck", path, "-c", "g7ai", "-r", output])
    with pytest.raises(SystemExit) as exc:
        main.main()
    assert exc.value.code == 1
    out = capsys.readouterr().out
    assert out.count("Advisory: The SBOM states no system: a system is a root") == 1
    assert out.count("So the rules about the system were not checked: ") == 1


def test_no_reachable_component(tmp_path: Path) -> None:
    """The reports say that no component was evaluated; no advisory about the
    system repeats it."""
    checker = _edited(tmp_path, _root("Org1"))
    assert "SLP-001" in _rules(checker, "missing")
    (advisory,) = [m.validation_message for m in checker.conformance_messages]
    assert "states no system" not in advisory
    assert "No components are reachable from the SBOM root" in checker.output_html()


def test_model_root_without_system_rules(tmp_path: Path) -> None:
    """A standard without rules about the system does not name the root."""
    path = _edited(tmp_path, _root("Model1")).file
    checker = SbomChecker(path, compliance="ntia", sbom_spec="spdx3")
    assert not checker.system_judged_by_model
    assert "systemJudgedByModel" not in checker.output_json()
    assert not checker.conformance_messages


_INDIVIDUAL = "https://spdx.org/rdf/3.0.1/terms/Core/"
_IMPORTED_AGENT = "https://example.com/agent"
_IMPORT = {"type": "ExternalMap", "externalSpdxId": _IMPORTED_AGENT}
_AGENT_RULES = {
    "MD-001": "SBOM author",
    "SLP-003": "system producer",
    "MDL-005": "model producer",
    "DP-006.5": "dataset creator",
}


def _agents(iri: str, imported: bool = False) -> list[Edit]:
    """Make an agent the author and every producer."""

    def set_author(graph: list[dict[str, Any]]) -> None:
        for element in graph:
            if element["type"] == "CreationInfo":
                element["createdBy"] = [iri]
            elif element["type"] == "SpdxDocument" and imported:
                element["import"] = [*element.get("import", []), _IMPORT]

    names = ("System1", "Model1", "Dataset1")
    return [set_author, *(_set(name, originatedBy=[iri]) for name in names)]


@pytest.mark.parametrize(
    ("edits", "missing", "advised"),
    [
        (_agents(BASE + "Org1"), False, False),
        (_agents(_IMPORTED_AGENT, imported=True), False, True),
        (_agents(_IMPORTED_AGENT), True, False),
        (_agents(_INDIVIDUAL + "SpdxOrganization"), False, False),
        ([*_agents(BASE + "Org1"), _set("Org1", name=None)], True, False),
        ([*_agents(BASE + "Org1"), _set("Org1", name="NOASSERTION")], True, False),
        (_agents(_INDIVIDUAL + "NoneElement"), True, False),
        (_agents(_INDIVIDUAL + "NoAssertionElement"), True, False),
    ],
)
def test_author_and_producers(
    tmp_path: Path, edits: list[Edit], missing: bool, advised: bool
) -> None:
    """An agent needs a name, or to be imported, which an advisory then says."""
    checker = _edited(tmp_path, *edits)
    assert _rules(checker, "missing") & set(_AGENT_RULES) == (
        set(_AGENT_RULES) if missing else set()
    )
    assert checker.compliant is not missing
    messages = [m.validation_message for m in checker.conformance_messages]
    for rule_id, element in _AGENT_RULES.items():
        start = f"Advisory: {element} given only by an element that the SBOM imports"
        found = [m for m in messages if m.startswith(start)]
        assert len(found) == advised
        assert all(PREFIX + rule_id in message for message in found)


def test_software_agent(tmp_path: Path) -> None:
    """A software agent is no SBOM author, but it can be a producer."""
    agent = _add("SoftwareAgent", "Bot", name="Bot")
    for authors, missing in (("Bot",), {"MD-001"}), (("Bot", "Person1"), set()):

        def set_authors(
            graph: list[dict[str, Any]], names: tuple[str, ...] = authors
        ) -> None:
            for element in graph:
                if element["type"] == "CreationInfo":
                    element["createdBy"] = [BASE + name for name in names]

        checker = _edited(tmp_path, agent, *_agents(BASE + "Bot"), set_authors)
        assert _rules(checker, "missing") & set(_AGENT_RULES) == missing
        assert checker.compliant is (not missing)
