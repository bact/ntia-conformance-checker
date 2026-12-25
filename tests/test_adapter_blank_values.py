# SPDX-FileCopyrightText: 2026 SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Tests for blank-value handling in adapters' get_components_without_* methods."""

import json
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from spdx_python_model.bindings import v3_0_1 as spdx3
from spdx_tools.spdx.model.document import Document
from spdx_tools.spdx.model.package import Package
from spdx_tools.spdx.parser.parse_anything import parse_file

from ntia_conformance_checker.adapters import SbomAdapter, Spdx2Adapter, Spdx3Adapter
from ntia_conformance_checker.model import RelationshipPattern

PKG_ID = "https://example.com/pkg1"
OTHER_ID = "https://example.com/pkg2"
MIT = "https://spdx.org/licenses/MIT"
ALIASES = "https://spdx.org/rdf/3.0.1/terms/Licensing"
EXPR_ID = "https://example.com/expr1"
NONE_ELEMENT = spdx3.IndividualElement.NAMED_INDIVIDUALS["NoneElement"]
_LICENSES = spdx3.expandedlicensing_IndividualLicensingInfo.NAMED_INDIVIDUALS
NONE_LICENSE = _LICENSES["NoneLicense"]
NO_ASSERTION_LICENSE = _LICENSES["NoAssertionLicense"]


def _agent(name: str | None) -> MagicMock:
    agent = MagicMock()
    agent.name = name
    return agent


def _spdx2(attr: str, value: object) -> SbomAdapter:
    pkg = MagicMock(spec=Package, spdx_id=PKG_ID)
    setattr(pkg, attr, value)
    return Spdx2Adapter(MagicMock(spec=Document, packages=[pkg]))


def _spdx3(attr: str, value: object) -> Spdx3Adapter:
    pkg = MagicMock(spec=spdx3.software_Package, spdxId=PKG_ID)
    setattr(pkg, attr, value)
    object_set = spdx3.SHACLObjectSet()
    object_set.add(pkg)
    return Spdx3Adapter(object_set, None)


COMMON = [(None, True), (" \t\n", True), ("valid", False), ("none", False)]

# Only these fields take NOASSERTION; others are literal. NONE is never blank.
NOASSERTION_FIELDS = {"suppliers", "concluded_licenses", "copyright_texts"}

# method suffix -> SPDX 2 Package attribute
SPDX2_FIELDS = {
    "names": "name",
    "versions": "version",
    "suppliers": "supplier",
    "identifiers": "spdx_id",
    "concluded_licenses": "license_concluded",
    "copyright_texts": "copyright_text",
}

# method suffix -> SPDX 3 software_Package attribute
SPDX3_FIELDS = {
    "names": "name",
    "versions": "software_packageVersion",
    "suppliers": "suppliedBy",
    "identifiers": "spdxId",
    "copyright_texts": "software_copyrightText",
}

SPDX3_SUPPLIERS = [
    (_agent(None), True),
    (_agent("Acme"), False),
    (NONE_ELEMENT, False),
    ("NoAssertionElement", True),  # compact form kept by the deserializer
]

CASES = [
    *[
        pytest.param(_spdx2, method, attr, value, blank, id=f"spdx2-{method}-{value!r}")
        for method, attr in SPDX2_FIELDS.items()
        for value, blank in [*COMMON, ("noassertion", method in NOASSERTION_FIELDS)]
    ],
    *[
        pytest.param(_spdx3, method, attr, value, blank, id=f"spdx3-{method}-{value!r}")
        for method, attr in SPDX3_FIELDS.items()
        for value, blank in [
            *COMMON,
            ("noassertion", method in NOASSERTION_FIELDS),
            *(SPDX3_SUPPLIERS if method == "suppliers" else []),
        ]
    ],
]


@pytest.mark.parametrize(("build", "method", "attr", "value", "blank"), CASES)
def test_blank_values(
    build: Callable[[str, object], SbomAdapter],
    method: str,
    attr: str,
    value: object,
    blank: bool,
) -> None:
    """Blank values are reported, only for reachable packages."""
    get_missing = getattr(build(attr, value), f"get_components_without_{method}")

    assert bool(get_missing({PKG_ID})) is blank
    if method != "identifiers":  # identifiers ignore reachability
        assert get_missing(set()) == []


@pytest.mark.parametrize(
    ("licenses", "blank"),
    [
        pytest.param([], True, id="no-relationship"),
        pytest.param([NONE_LICENSE], False, id="NoneLicense"),
        pytest.param(["expandedlicensing_NoAssertionLicense"], True, id="compact"),
        pytest.param([NONE_ELEMENT], False, id="NoneElement"),
        pytest.param([NO_ASSERTION_LICENSE], True, id="NoAssertionLicense"),
        pytest.param([f"{ALIASES}/None"], False, id="NoneLicense-alias"),
        pytest.param([f"{ALIASES}/NoAssertion"], True, id="NoAssertionLicense-alias"),
        pytest.param([MIT], False, id="MIT"),
        pytest.param([NO_ASSERTION_LICENSE, MIT], False, id="mixed"),
        pytest.param([EXPR_ID], True, id="expression-NOASSERTION"),
        pytest.param([EXPR_ID, MIT], False, id="expression-mixed"),
    ],
)
def test_spdx3_concluded_license_individuals(licenses: list[str], blank: bool) -> None:
    """NoAssertion individuals and expressions are not a license; None is."""
    adapter = _spdx3("name", "pkg")
    adapter.object_set.add(
        spdx3.simplelicensing_LicenseExpression(
            spdxId=EXPR_ID, simplelicensing_licenseExpression="NOASSERTION"
        )
    )
    if licenses:
        rel = MagicMock(
            spec=spdx3.Relationship,
            relationshipType="hasConcludedLicense",
            from_=PKG_ID,
            to=licenses,
        )
        adapter.object_set.add(rel)

    missing = adapter.get_components_without_concluded_licenses({PKG_ID})

    assert bool(missing) is blank


@pytest.mark.parametrize(
    ("key", "value", "method", "missing"),
    [
        ("versionInfo", "NOASSERTION", "versions", False),  # literal str
        ("supplier", "NOASSERTION", "suppliers", True),  # SpdxNoAssertion
        ("copyrightText", "NONE", "copyright_texts", False),  # SpdxNone
        ("copyrightText", "noassertion", "copyright_texts", True),  # str
    ],
)
def test_spdx2_parsed_keywords(
    tmp_path: Path, key: str, value: str, method: str, missing: bool
) -> None:
    """NOASSERTION is missing in keyword fields, whether object or str."""
    src = Path(__file__).parent / "data/no_elements_missing"
    sbom_json = json.loads((src / "SPDXJSONExample-v2.3.spdx.json").read_text())
    package = sbom_json["packages"][0]
    package[key] = value
    test_file = tmp_path / "sbom.spdx.json"
    test_file.write_text(json.dumps(sbom_json))

    adapter = Spdx2Adapter(parse_file(str(test_file)))
    result = getattr(adapter, f"get_components_without_{method}")({package["SPDXID"]})

    assert bool(result) is missing


@pytest.mark.parametrize(
    ("value", "states"),
    [(datetime(2026, 1, 1, tzinfo=timezone.utc), False), ("NOASSERTION", True)],
)
def test_no_assertion_in_any_property(value: object, states: bool) -> None:
    """A date is no "no assertion", and no error."""
    adapter = _spdx3("builtTime", value)
    assert adapter.get_ids_with_no_assertion(["builtTime"], []) == (
        {PKG_ID} if states else set()
    )


@pytest.mark.parametrize(("text", "missing"), [("MIT", False), ("NOASSERTION", True)])
def test_license_inside_a_relationship(text: str, missing: bool) -> None:
    """An element that is written inside another object is defined."""
    license_ = spdx3.simplelicensing_LicenseExpression(spdxId=EXPR_ID)
    license_.simplelicensing_licenseExpression = text
    rel = spdx3.Relationship(spdxId="https://example.com/rel1", to=[license_])
    rel.from_ = PKG_ID
    rel.relationshipType = spdx3.RelationshipType.hasDeclaredLicense
    object_set = spdx3.SHACLObjectSet()
    for element in (spdx3.software_Package(spdxId=PKG_ID), rel):
        object_set.add(element)
    object_set.create_index()  # as after parsing, with the elements inside
    pattern = RelationshipPattern(relationships=("hasDeclaredLicense",))
    found = Spdx3Adapter(object_set, None).get_components_without_relationships(
        "component", pattern, {PKG_ID}
    )
    assert bool(found) is missing


@pytest.mark.parametrize("inside", [False, True])
def test_unreachable_package_is_no_evidence(inside: bool) -> None:
    """What a package that the root does not reach states does not count."""
    other = spdx3.software_Package(spdxId=OTHER_ID)
    rel = spdx3.Relationship(spdxId="https://example.com/rel1", to=[PKG_ID])
    rel.from_ = other if inside else other.spdxId
    rel.relationshipType = spdx3.RelationshipType.descendantOf
    object_set = spdx3.SHACLObjectSet()
    for element in (spdx3.software_Package(spdxId=PKG_ID), rel):
        object_set.add(element)
    if not inside:
        object_set.add(other)
    object_set.create_index()
    pattern = RelationshipPattern(relationships=("descendantOf",), direction="to")
    get_missing = Spdx3Adapter(object_set, None).get_components_without_relationships
    for reachable_ids, missing in (({PKG_ID}, True), ({PKG_ID, OTHER_ID}, False)):
        found = {id_ for _, id_ in get_missing("component", pattern, reachable_ids)}
        assert (PKG_ID in found) is missing
