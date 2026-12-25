# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Tests for rules about the SBOM in an SPDX 3 file: its document or every root Bom."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from ntia_conformance_checker import BSIChecker, SbomChecker
from ntia_conformance_checker.rule_based_checker import RuleBasedChecker

TWO_SBOMS = Path(__file__).parent / "data/spdx3/two_sboms.json"
AUTHOR, FORMAT, TIME, TOOL = "META-001", "META-004", "META-006", "META-007"
GOOD: dict[str, Any] = {"createdBy": ["urn:person"], "createdUsing": ["urn:tool"]}
BOT: dict[str, Any] = {"createdBy": ["urn:bot"], "createdUsing": ["urn:tool"]}
NO_TOOL: dict[str, Any] = {"createdBy": ["urn:person"]}


def _agent(type_: str, name: str) -> dict[str, Any]:
    agent = {"type": type_, "spdxId": f"urn:{name}", "name": name}
    return {**agent, "creationInfo": "_:creationinfo"}


def _file(tmp_path: Path, document: Any, *sboms: Any, bom_type: str = "") -> str:
    """Write a file whose document and SBOMs have a creation information each."""
    data = json.loads(TWO_SBOMS.read_text(encoding="utf-8"))
    graph = data["@graph"]
    owner = next(e for e in graph if e["type"] == "SpdxDocument")
    roots = [e for e in graph if e["type"] == "software_Sbom"][: len(sboms)]
    package = "https://spdx.org/spdxdocs/Package2"
    owner["rootElement"] = [e["spdxId"] for e in roots] or [package]
    common = {"type": "CreationInfo", "specVersion": "3.0.1"}
    common["created"] = "2026-01-01T00:00:00Z"
    for number, info in enumerate((document, *sboms)):
        [owner, *roots][number]["creationInfo"] = f"_:info{number}"
        values = {**common, "@id": f"_:info{number}", **info}
        graph.append({k: v for k, v in values.items() if v is not None})
    if bom_type:
        for sbom in roots:
            sbom["type"] = bom_type
            sbom.pop("software_sbomType", None)
    graph += [_agent("Person", "person"), _agent("SoftwareAgent", "bot")]
    graph.append(_agent("Tool", "tool"))
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


@pytest.mark.parametrize(
    ("document", "sboms", "missing"),
    [
        (GOOD, [GOOD, GOOD], set()),
        (GOOD, [BOT, NO_TOOL], set()),  # the document says it for them
        (BOT, [GOOD, GOOD], set()),  # each says it itself
        (BOT, [GOOD, BOT], {AUTHOR}),  # one does not
        (NO_TOOL, [GOOD, NO_TOOL], {TOOL}),
        (BOT, [NO_TOOL], set()),  # the tool from one, the author from the other
        (BOT, [], {AUTHOR}),  # no SBOM among the roots
        (GOOD, [], set()),
    ],
)
def test_document_or_every_sbom(
    tmp_path: Path, document: Any, sboms: list[Any], missing: set[str]
) -> None:
    """The document, or every root SBOM, has the author and the tool."""
    path = _file(tmp_path, document, *sboms)
    checker = SbomChecker(path, compliance="cisa2026", sbom_spec="spdx3")
    assert isinstance(checker, RuleBasedChecker)
    results = checker.rule_results()
    rules = (AUTHOR, FORMAT, TIME, TOOL)
    outcomes = {r: results[f"BOM-CISA2026-{r}"].outcome for r in rules}
    assert {r for r, outcome in outcomes.items() if outcome == "missing"} == missing
    assert set(outcomes.values()) <= {"present", "missing"}


@pytest.mark.parametrize("name", ["created", "specVersion"])
def test_time_and_version_of_every_sbom(tmp_path: Path, name: str) -> None:
    """A value that the document lacks is there if every root SBOM has it."""
    checks = {"created": "doc_timestamp", "specVersion": "doc_version"}
    for sboms, expected in (([GOOD, GOOD], True), ([GOOD, {name: None}], False)):
        path = _file(tmp_path, {name: None}, *sboms)
        checker = SbomChecker(
            path, validate=False, compliance="cisa2026", sbom_spec="spdx3"
        )
        assert getattr(checker, checks[name]) is expected


@pytest.mark.parametrize(
    ("standard", "rule"),
    [("fsct3", "BOM-FSCT2024-META-001"), ("cisa2026", "BOM-CISA2026-META-001")],
)
def test_a_bom_counts_too(tmp_path: Path, standard: str, rule: str) -> None:
    """A root Bom that is no Sbom is read in the same way."""
    path = _file(tmp_path, BOT, GOOD, GOOD, bom_type="Bom")
    checker = SbomChecker(path, compliance=standard, sbom_spec="spdx3")
    assert isinstance(checker, RuleBasedChecker)
    assert checker.rule_results()[rule].outcome == "present"
    assert getattr(checker, "doc_author") is True


IMPORTED: dict[str, Any] = {"createdBy": ["urn:imported"]}
UNDEFINED: dict[str, Any] = {"createdBy": ["urn:undefined"]}


@pytest.mark.parametrize(
    ("document", "sbom", "outcome", "advisory"),
    [
        (UNDEFINED, IMPORTED, "present", True),
        (IMPORTED, GOOD, "present", False),  # The SBOM has a verified name
        (UNDEFINED, GOOD, "present", False),
        (GOOD, UNDEFINED, "present", False),
        (UNDEFINED, UNDEFINED, "missing", False),
    ],
)
def test_imported_and_undefined_authors(
    tmp_path: Path, document: Any, sbom: Any, outcome: str, advisory: bool
) -> None:
    """An advisory is given only if no level has an author that is defined."""
    path = Path(_file(tmp_path, document, sbom))
    data = json.loads(path.read_text(encoding="utf-8"))
    owner = next(e for e in data["@graph"] if e["type"] == "SpdxDocument")
    # An imported root is not read
    owner["rootElement"].append("urn:other-sbom")
    owner["import"] = [
        {"type": "ExternalMap", "externalSpdxId": f"urn:{name}"}
        for name in ("imported", "other-sbom")
    ]
    path.write_text(json.dumps(data), encoding="utf-8")
    checker = SbomChecker(str(path), compliance="ntia", sbom_spec="spdx3")
    assert isinstance(checker, RuleBasedChecker)
    assert checker.rule_results()["BOM-NTIA2021-DF-006"].outcome == outcome
    messages = [m.validation_message for m in checker.conformance_messages]
    assert any("DF-006" in message for message in messages) is advisory


def test_bsi_reads_the_document_only(tmp_path: Path) -> None:
    """What only the SBOM in the document states does not count for ``bsi``."""
    source = TWO_SBOMS.parent.parent / "bsi/compliant_bsi_spdx3.json"
    data = json.loads(source.read_text(encoding="utf-8"))
    owner = next(e for e in data["@graph"] if e["type"] == "SpdxDocument")
    owner["creationInfo"] = "_:empty"
    data["@graph"].append({"type": "CreationInfo", "@id": "_:empty"})
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    checker = BSIChecker(str(path), compliance="bsi", sbom_spec="spdx3")
    assert not checker.compliant
    states = (checker.doc_timestamp, checker.doc_author, checker.doc_version)
    assert states == (False, False, False)
    checker = BSIChecker(str(source), compliance="bsi", sbom_spec="spdx3")
    assert checker.compliant and checker.doc_timestamp and checker.doc_author
