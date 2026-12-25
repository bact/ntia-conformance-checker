# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Tests for what the standards count on SPDX 3, and for rule files."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import replace
from html import unescape
from pathlib import Path
from typing import Any, cast

import pytest

from ntia_conformance_checker import RuleBasedChecker, SbomChecker
from ntia_conformance_checker.registry import get_spec

DATA = Path(__file__).parent / "data"
SPDX3 = DATA / "spdx3/no_elements_missing.json"
DATASET = "CO2 Emissions dataset"
TERMS = "https://spdx.org/rdf/3.0.1/terms/"
UNDEFINED = "https://example.com/undefined"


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


Edit = Callable[[list[dict[str, Any]]], None]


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
NONE_ELEMENT = TERMS + "Core/NoneElement"
NO_ASSERTION = TERMS + "Core/NoAssertionElement"
FILE = "https://spdx.org/spdxdocs/File1-d029fccb-7ee9-42be-a445-5e2066db0de8"
DEPENDENCY = {"ntia": "DF-005", "fsct3": "COMP-006"}
NOT_KNOWN = 'stated as not known ("no assertion")'
no_parts = _drop("contains")


# The fixture: the Organization is supplier and originator, the author is the
# Person, and the dataset, which is the root, has a declared and a concluded
# license. case: (rules, edits, whether they pass, end of the advisory)
CASES: list[tuple[dict[str, str], list[Edit], bool, str]] = [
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
_FLAGS = {
    "DF-005": "dependencyRelationshipsProvided",
    "COMP-006": "dependencyRelationshipsProvided",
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
    assert report[_FLAGS[rule]] is passes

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
