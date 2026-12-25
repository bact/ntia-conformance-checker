# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Tests for dependencies stated as not known."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from ntia_conformance_checker import SbomChecker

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
