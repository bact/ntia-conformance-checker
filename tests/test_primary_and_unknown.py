# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Tests for the author and for dependencies stated as not known."""

from __future__ import annotations

import json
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
    SPDX3,
    _add,
)

if TYPE_CHECKING:
    from pathlib import Path


def _spdx2(
    root: str, license_: str, to: str = "", dependent: str = "app"
) -> dict[str, Any]:
    """An SPDX 2 document that describes ``root``: a package ``app`` with a file
    in it and a package ``lib``."""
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
            {"SPDXID": "SPDXRef-lib", "name": "lib", **package, **stated},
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


AUTHOR = {"ntia": "DF-006", "fsct3": "META-001"}

# rules, creators or None, fields of the primary component, whether they pass,
# and what the advisory is about.
SPDX2_CASES: list[tuple[dict[str, str], list[str], dict[str, str | None], bool, str]]
SPDX2_CASES = [
    (AUTHOR, ["Tool: T"], {}, False, ""),
    (AUTHOR, ["Tool: T", "Organization: O"], {}, True, ""),
    (AUTHOR, ["Person: anonymous"], {}, True, ""),
    (AUTHOR, ["Person: NOASSERTION"], {}, False, ""),
    (AUTHOR, ["Tool: T", "Organization: noassertion ()"], {}, False, ""),
]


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
    assert checker.doc_author is report["authorNameProvided"] is passes
    messages = [m.validation_message for m in checker.conformance_messages]
    expected = f"Advisory: {advisory} {NOT_KNOWN} ({rule_id}), for these "
    assert messages == [f"{expected}components: app."][: bool(advisory)]


def test_author_with_a_blank_name(tmp_path: Path) -> None:
    """A person without a name, as a document made in code can have, is no author."""
    path = tmp_path / "sbom.spdx.json"
    path.write_text(json.dumps(_spdx2("app", "MIT")), encoding="utf-8")
    doc = parse_anything.parse_file(str(path))
    for name, named in (("P", True), (" ", False)):
        doc.creation_info.creators = [Actor(ActorType.PERSON, name)]
        assert Spdx2Adapter(doc).has_author_of_type(["Person"]) is named
        assert not Spdx2Adapter(doc).has_author_of_type(["Organization"])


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
