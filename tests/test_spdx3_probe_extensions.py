# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Tests for paths, patterns and alternatives in the probes of SPDX 3."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

import pytest
from spdx_python_model.bindings import v3_0_1 as spdx3

from ntia_conformance_checker import RuleBasedChecker
from ntia_conformance_checker.spdx3_utils import (
    get_spdx3_attribute_name,
    get_spdx3_concrete_classes,
    get_spdx3_property_names,
)
from ntia_conformance_checker.spec_loader import SpecLoadError, load_spec

from .test_spdx3_probes import (
    AI,
    APPLICATION,
    BASE,
    CORE,
    DATA,
    DATA_LICENSE,
    IMPORTED,
    LISTED,
    NO_PACKAGE,
    RULE_ID,
    SPDX2,
    _add,
    _check,
    _drop,
    _energy,
    _entry,
    _expression,
    _failing,
    _identifier,
    _link,
    _reference,
    _set,
    _spec,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from .test_spdx3_probes import Edit


def _hash(algorithm: str, value: str = "ab") -> dict[str, str]:
    return {"type": "Hash", "algorithm": algorithm, "hashValue": value}


def _code(algorithm: str, value: str = "ab") -> dict[str, str]:
    """A PackageVerificationCode, which has the same properties as a Hash."""
    return {**_hash(algorithm, value), "type": "PackageVerificationCode"}


HASH = "verifiedUsing@Hash"
HASH_VALUE = f"{HASH}.hashValue"
BY_ORG = "originatedBy@Organization"
EMAIL = "originatedBy.externalIdentifier/email"
SHA512 = "verifiedUsing.algorithm/sha512"
IDENTIFIER = "externalIdentifier.identifier"
CVE = "externalIdentifier.externalIdentifierType/cve"
ENERGY = "ai_energyConsumption.ai_trainingEnergyConsumption"
AGENT = [_add("Person", "agent", name="A", externalIdentifier=_identifier("email"))]
KWH = {"ai_energyUnit": "kilowattHour"}


@pytest.mark.parametrize(
    ("path", "value", "passes"),
    [
        (EMAIL, [BASE + "agent"], True),
        (EMAIL, [BASE + "org", BASE + "agent"], True),
        (EMAIL, [BASE + "org"], False),
        (EMAIL, [BASE + "imported"], False),
        (EMAIL, [BASE + "undefined"], False),
        ("suppliedBy.name", BASE + "agent", True),
        ("suppliedBy.name", BASE + "nameless", False),
        ("suppliedBy.name", BASE + "unknown", False),
        ("suppliedBy.name", CORE + "SpdxOrganization", False),
        ("suppliedBy.name", None, False),
        (SHA512, [_hash("sha256"), _hash("sha512")], True),
        (SHA512, [_hash("sha256")], False),
        (SHA512, [_hash("sha512", " ")], False),
        (ENERGY, _energy(ai_energyQuantity="0", **KWH), True),
        (f"{ENERGY}.ai_energyQuantity", _energy(ai_energyQuantity="0", **KWH), True),
        (f"{ENERGY}.ai_energyQuantity", _energy(**KWH), False),
        # The types that do not identify a component count only if asked for
        (IDENTIFIER, _identifier("packageUrl"), True),
        (IDENTIFIER, _identifier("cve"), False),
        (IDENTIFIER, [*_identifier("cve"), *_identifier("cpe23")], True),
        (CVE, _identifier("cve"), True),
        (CVE, _identifier("cpe23"), False),
        ("externalIdentifier.externalIdentifierType", _identifier("cve"), False),
        ("externalIdentifier.externalIdentifierType", _identifier("cpe23"), True),
        # NOASSERTION is no supplier, however long the path is
        *[
            (f"suppliedBy.{path}", BASE + supplier, passes)
            for path in (
                IDENTIFIER,
                "externalIdentifier",
                "externalIdentifier/gitoid",
                "externalIdentifier.externalIdentifierType/gitoid",
            )
            for supplier, passes in (("known", True), ("unidentified", False))
        ],
        # An object that is not an element must be defined too
        ("externalIdentifier", ["_:undefined"], False),
        ("verifiedUsing", ["_:undefined"], False),
        # Only the values of the type, or of a subclass
        *[
            (path, value, passes)
            for path in (HASH, HASH_VALUE, f"{HASH}.algorithm/sha512")
            for value, passes in (
                ([_hash("sha512")], True),
                ([_code("sha512")], False),
                ([_code("sha512"), _hash("sha512")], True),
                ([_code("sha512"), _hash("sha512", " ")], False),
                (["_:hash"], True),
                (["_:code"], False),
                (["_:undefined"], False),
            )
        ],
        (f"{HASH}.algorithm/sha512", [_code("sha512"), _hash("sha256")], False),
        ("verifiedUsing.hashValue", [_code("sha512")], True),
        ("verifiedUsing.hashValue", [_code("adler32")], False),
        ("verifiedUsing.hashValue", [_code("sha512", "NOASSERTION")], False),
        ("verifiedUsing@IntegrityMethod", [_code("sha512")], True),  # Abstract
        *[
            (f"originatedBy@{type_}{rest}", [BASE + name for name in names], passes)
            for rest in ("", ".name")
            for type_, names, passes in (
                ("Agent", ["org"], True),
                ("Agent", ["agent"], True),
                ("Organization", ["org"], True),
                ("Organization", ["agent"], False),
                ("Organization", ["agent", "org"], True),
                ("Organization", ["agent", "nameless"], False),
                # Nothing says what type it is
                ("Organization", ["imported"], False),
                ("Organization", ["undefined"], False),
            )
        ],
        ("suppliedBy@Organization", BASE + "org", True),
        ("suppliedBy@Organization", BASE + "agent", False),
        ("suppliedBy@Organization", BASE + "unknown", False),
        *[
            ("suppliedBy@!Organization", supplier, passes)
            for supplier, passes in (
                (BASE + "org", False),
                (BASE + "agent", True),
                (BASE + "nameless", False),
                (BASE + "imported", True),
                (BASE + "undefined", False),
                (CORE + "NoneElement", False),
            )
        ],
        ("originatedBy@!Organization", [BASE + "org", BASE + "agent"], True),
        ("originatedBy@!Organization.name", [BASE + "org"], False),
        ("originatedBy@!Organization.name", [BASE + "agent"], True),
        ("suppliedBy@Organization.externalIdentifier", BASE + "known", True),
        ("suppliedBy@Organization.externalIdentifier", BASE + "unidentified", False),
        *[
            (f"externalIdentifier@ExternalIdentifier{rest}", _identifier(type_), passes)
            for rest in ("", ".identifier")
            for type_, passes in (("packageUrl", True), ("cve", False))
        ],
    ],
)
def test_path(tmp_path: Path, path: str, value: object, passes: bool) -> None:
    """The last property of a path must say something, on a defined object."""
    checker = _check(
        tmp_path,
        "property",
        f"kind: ai_model, properties: [{path}]",
        _set("model", **{re.split("[.@]", path)[0]: value}),
        lambda graph: graph.extend(
            [{"@id": "_:hash", **_hash("sha512")}, {"@id": "_:code", **_code("sha512")}]
        ),
        _add("Organization", "nameless"),
        _add("Organization", "unknown", name="NOASSERTION"),
        _add("Organization", "known", externalIdentifier=_identifier("gitoid")),
        _add(
            "Organization",
            "unidentified",
            externalIdentifier=_identifier("gitoid", "NOASSERTION"),
        ),
        *AGENT,
        *IMPORTED,
    )
    assert _failing(checker) == ([] if passes else ["model"])


@pytest.mark.parametrize(
    ("path", "entry", "passes"),
    [
        ("dataset_sensor.key", _entry("cam"), True),
        ("dataset_sensor.key", _entry(" "), False),
        ("dataset_sensor.value", _entry("cam"), False),
    ],
)
def test_path_of_an_entry(
    tmp_path: Path, path: str, entry: object, passes: bool
) -> None:
    """The key of a sensor is enough on a path too."""
    edits = [_drop("rel-tested"), _set("dataset", dataset_sensor=entry)]
    params = f"kind: dataset, properties: [{path}]"
    checker = _check(tmp_path, "property", params, *edits)
    assert _failing(checker) == ([] if passes else ["dataset"])


@pytest.mark.parametrize(
    ("text", "passes"),
    [("MIT", True), ("NONE", True), ("NOASSERTION", False), (" ", False)],
)
def test_path_to_a_license_expression(tmp_path: Path, text: str, passes: bool) -> None:
    """The text of a license expression counts as the expression does."""
    for path in ("dataLicense", "dataLicense.simplelicensing_licenseExpression"):
        params = f"properties: [{path}]"
        edits = [*DATA_LICENSE, _expression(text)]
        checker = _check(tmp_path, "document_property", params, *edits)
        assert _failing(checker) == ([] if passes else ["document"])


@pytest.mark.parametrize(
    ("path", "entry", "passes"),
    [
        ("import", {}, True),
        ("import", {"externalSpdxId": " "}, False),
        ("import.locationHint", {}, False),
        ("import.locationHint", {"locationHint": "https://example.org/x"}, True),
    ],
)
def test_path_through_import(
    tmp_path: Path, path: str, entry: dict[str, str], passes: bool
) -> None:
    """A property that is a Python keyword is named as in SPDX 3 JSON."""
    imports = [{"type": "ExternalMap", "externalSpdxId": BASE + "x", **entry}]
    edit = _set("doc", **{"import": imports})
    checker = _check(tmp_path, "document_property", f"properties: [{path}]", edit)
    assert _failing(checker) == ([] if passes else ["document"])


@pytest.mark.parametrize(
    ("path", "passes"),
    [
        (HASH_VALUE, False),
        ("verifiedUsing@PackageVerificationCode.hashValue", True),
        ("createdBy@Organization.name", True),
        ("createdBy@Person", False),
    ],
)
def test_type_in_a_path_of_the_document(
    tmp_path: Path, path: str, passes: bool
) -> None:
    """The document and its creation information can be asked for a type too."""
    edit = _set("doc", verifiedUsing=[_code("sha512")])
    checker = _check(tmp_path, "document_property", f"properties: [{path}]", edit)
    assert _failing(checker) == ([] if passes else ["document"])


@pytest.mark.parametrize(("value", "passes"), [(_hash, True), (_code, False)])
def test_type_in_a_path_via_a_relationship(
    tmp_path: Path, value: Callable[[str], dict[str, str]], passes: bool
) -> None:
    """The type of a value counts on a related element as on the component."""
    params = (
        f"kind: dataset, properties: [{HASH_VALUE}], via: [hasDistributionArtifact]"
    )
    edits = [
        _drop("rel-tested"),
        _add("software_File", "file", verifiedUsing=[value("sha512")]),
        _link("dataset", "hasDistributionArtifact", "file"),
    ]
    checker = _check(tmp_path, "property", params, *edits)
    assert _failing(checker) == ([] if passes else ["dataset"])


def test_every_property_name_has_an_attribute() -> None:
    """The names in SPDX 3 JSON can all be read from the model bindings."""
    for cls in get_spdx3_concrete_classes(spdx3.SHACLObject):
        obj = cls()
        for name in get_spdx3_property_names(cls):
            assert hasattr(obj, get_spdx3_attribute_name(name)), (cls, name)


CONTAINS = "kind: dataset, relationships: [contains]"
CONTAINS_FILE = f"{CONTAINS}, target: {{types: [software_File]}}"
FORMAT = f"{CONTAINS}, target: {{types: [software_File], has: [contentType]}}"
GENERATED = "kind: dataset, relationships: [generates], direction: to"
BY_MODEL = f"{GENERATED}, target: {{types: [ai_AIPackage]}}"
PREPARED = f"{GENERATED}, target: {{has: [ai_modelDataPreprocessing]}}"
NOT_MODEL = "types: [software_Package], not_types: [ai_AIPackage]"
CSV = [_add("software_File", "file", contentType="text/csv")]
CONTAINS_CSV = [_link("dataset", "contains", "file")]
GENERATES = [_link("model", "generates", "dataset")]
HASHES = {"verifiedUsing": [_hash("sha512")]}
CODES = {"verifiedUsing": [_code("sha512")]}
HASHED = f"{CONTAINS}, target: {{has_all: [contentType, {HASH_VALUE}]}}"
COMPLETE = f"{CONTAINS}, relationship_has: [completeness]"
RUNTIME = f"{CONTAINS}, relationship_has: [scope/runtime]"


SUBCLASSES = "not_types must be subclasses of one of the types"


def _nested(depth: int) -> str:
    """Params of a pattern that follows ``dependsOn`` this many times."""
    pattern = "relationships: [dependsOn]"
    for _ in range(depth - 1):
        pattern = f"relationships: [dependsOn], target: {{relationship: {{{pattern}}}}}"
    return f"kind: dataset, {pattern}"


def _scoped(scope: str) -> Edit:
    """Add a relationship of the dataset to the file in a lifecycle scope."""
    ends = {"from": BASE + "dataset", "to": [BASE + "file"]}
    return _add(
        "LifecycleScopedRelationship",
        "scoped",
        relationshipType="contains",
        scope=scope,
        **ends,
    )


@pytest.mark.parametrize(
    ("params", "edits", "passes"),
    [
        (CONTAINS_FILE, [*CSV, *CONTAINS_CSV], True),
        (CONTAINS_FILE, [_link("dataset", "contains", "model")], False),
        (
            f"{CONTAINS}, target: {{types: [software_File, software_Package]}}",
            [_link("dataset", "contains", "model")],  # A subclass of Package
            True,
        ),
        (
            f"{CONTAINS}, target: {{types: [software_SoftwareArtifact]}}",  # Abstract
            [*CSV, *CONTAINS_CSV],
            True,
        ),
        *[
            (f"{CONTAINS}, target: {{{target}}}", [*CSV, _link("dataset", *to)], ok)
            for target, to, ok in (
                (NOT_MODEL, ("contains", "app"), True),
                (NOT_MODEL, ("contains", "model"), False),
                (NOT_MODEL, ("contains", "file"), False),
                ("not_types: [software_Package]", ("contains", "file"), True),
                ("not_types: [software_Package]", ("contains", "model"), False),
            )
        ],
        # Not an element that the document defines
        (CONTAINS_FILE, [*CONTAINS_CSV], False),
        (CONTAINS, [*IMPORTED, _link("dataset", "contains", "imported")], True),
        *[
            (
                f"{CONTAINS}, target: {{{target}}}",
                [*IMPORTED, _link("dataset", "contains", to)],
                ok,
            )
            for target in ("types: [Element]", "has: [name]", "has_all: [name]")
            for to, ok in (
                ("imported", False),
                (CORE + "NoneElement", False),
                ("model", True),
            )
        ],
        (FORMAT, [*CSV, *CONTAINS_CSV], True),
        (FORMAT, [_add("software_File", "file"), *CONTAINS_CSV], False),
        # The same element must satisfy both
        (
            f"{CONTAINS}, target: {{types: [software_File], has: [name]}}",
            [
                *CSV,
                *CONTAINS_CSV,
                _set("rel-contains-dataset", to=[BASE + "file", BASE + "model"]),
            ],
            False,
        ),
        *[
            (
                f"{CONTAINS}, target: {{has: [software_primaryPurpose/{purpose}]}}",
                [_link("dataset", "contains", "model")],
                purpose == "model",
            )
            for purpose in ("model", "container")
        ],
        (
            f"{CONTAINS}, target: {{has: [software_copyrightText]}}",
            [
                _add("software_File", "file", software_copyrightText="NOASSERTION"),
                *CONTAINS_CSV,
            ],
            False,
        ),
        (
            f"{CONTAINS}, target: {{has: [suppliedBy.name]}}",
            [_link("dataset", "contains", "model")],
            True,
        ),
        *[
            (COMPLETE, [*CSV, *CONTAINS_CSV, _set("rel-contains-dataset", **props)], ok)
            for props, ok in (
                ({"completeness": "incomplete"}, True),
                ({"completeness": "noAssertion"}, False),
                ({"comment": "x"}, False),
            )
        ],
        (RUNTIME, [*CSV, _scoped("runtime")], True),
        (RUNTIME, [*CSV, _scoped("build")], False),
        (RUNTIME, [*CSV, *CONTAINS_CSV], False),
        # The same relationship must satisfy all conditions
        (
            f"{RUNTIME}, target: {{types: [software_Package]}}",
            [*CSV, _scoped("runtime"), _link("dataset", "contains", "model")],
            False,
        ),
        (BY_MODEL, [*GENERATES], True),
        (f"{BY_MODEL}, relationship_has: [completeness]", [*GENERATES], False),
        (BY_MODEL, [_link("app", "generates", "dataset")], False),
        # The from end of the relationship, whatever the direction
        *[
            (f"{GENERATED}, relationship_has: [{path}]", [*GENERATES], passes)
            for path, passes in (
                ("from.name", True),
                ("from.software_primaryPurpose/model", True),
                ("from.software_primaryPurpose/data", False),
            )
        ],
        (PREPARED, [*GENERATES], False),
        (
            PREPARED,
            [_set("model", ai_modelDataPreprocessing=["scaled"]), *GENERATES],
            True,
        ),
        *[
            (params, [*CONTAINS_CSV, _add("software_File", "file", **props)], passes)
            for params, props, passes in (
                (HASHED, {"contentType": "text/csv", **HASHES}, True),
                (HASHED, {"contentType": "text/csv", **CODES}, False),
                (HASHED, HASHES, False),
            )
        ],
        *[
            (f"{GENERATED}, relationship_has: [{path}]", [*GENERATES], passes)
            for path, passes in (
                ("from@ai_AIPackage.name", True),
                ("from@software_Package.name", True),  # A superclass
                ("from@software_File.name", False),
            )
        ],
        # What a component that the root does not reach states is ignored
        (
            BY_MODEL.replace("generates", "descendantOf"),
            [_add("ai_AIPackage", "lost"), _link("lost", "descendantOf", "dataset")],
            False,
        ),
    ],
)
def test_far_end(tmp_path: Path, params: str, edits: list[Edit], passes: bool) -> None:
    """A relationship counts if its other end is what the rule asks for."""
    edits = [_drop("rel-tested"), *edits]  # dataset is then the only dataset
    checker = _check(tmp_path, "relationship", params, *edits)
    assert _failing(checker) == ([] if passes else ["dataset"])


ORG = BASE + "org"
MIT = LISTED + "MIT"
UNDEFINED = BASE + "undefined"
OR_LATER = "expandedlicensing_OrLaterOperator"
WITH_ADDITION = "expandedlicensing_WithAdditionOperator"
LICENSE_SET = "expandedlicensing_ConjunctiveLicenseSet"
VEX = "security_VexFixedVulnAssessmentRelationship"


@pytest.mark.parametrize(
    ("type_", "prop", "value", "passes"),
    [
        *[
            (type_, prop, value, passes)
            for type_, prop, defined in (
                ("software_Snippet", "software_snippetFromFile", BASE + "file"),
                ("Annotation", "subject", BASE + "model"),
                ("software_File", "originatedBy", [ORG]),
                (LICENSE_SET, "expandedlicensing_member", [MIT, UNDEFINED]),
                (OR_LATER, "expandedlicensing_subjectLicense", MIT),
                (WITH_ADDITION, "expandedlicensing_subjectExtendableLicense", MIT),
            )
            for value, passes in (
                (defined, True),
                ([UNDEFINED] if isinstance(defined, list) else UNDEFINED, False),
                (
                    (
                        [BASE + "imported"]
                        if isinstance(defined, list)
                        else BASE + "imported"
                    ),
                    True,
                ),
            )
        ],
        # An addition is not a license, and the subject of an annotation is not one
        (WITH_ADDITION, "expandedlicensing_subjectAddition", MIT, False),
        ("Annotation", "subject", MIT, False),
        ("Annotation", "subject", CORE + "NoneElement", True),
        ("Annotation", "subject", CORE + "NoAssertionElement", False),
    ],
)
def test_reference_to_an_element(
    tmp_path: Path, type_: str, prop: str, value: object, passes: bool
) -> None:
    """The element must be defined or imported, whichever property refers to it."""
    params = f"{CONTAINS}, target: {{types: [{type_}], has: [{prop}]}}"
    edits = [
        _drop("rel-tested"),
        *IMPORTED,
        *CSV,
        _add(type_, "far", **{prop: value}),
        _link("dataset", "contains", "far"),
    ]
    checker = _check(tmp_path, "relationship", params, *edits)
    assert _failing(checker) == ([] if passes else ["dataset"])


@pytest.mark.parametrize(
    ("assessed", "passes"), [("model", True), ("imported", True), ("undefined", False)]
)
def test_reference_of_a_relationship(
    tmp_path: Path, assessed: str, passes: bool
) -> None:
    """The properties of a relationship refer to an element too."""
    ends = {"from": BASE + "dataset", "to": [BASE + "model"]}
    vex = _add(
        VEX,
        "vex",
        relationshipType="fixedIn",
        security_assessedElement=BASE + assessed,
        **ends,
    )
    params = (
        "kind: dataset, relationships: [fixedIn], "
        "relationship_has: [security_assessedElement]"
    )
    edits = [_drop("rel-tested"), *IMPORTED, vex]
    checker = _check(tmp_path, "relationship", params, *edits)
    assert _failing(checker) == ([] if passes else ["dataset"])


SOURCE = (
    "kind: dataset, relationships: [generates], direction: to, target: "
    "{has_all: [software_primaryPurpose/source], "
    "has: [externalRef/vcs, externalRef/sourceArtifact]}"
)
TRAINED_ON_FILES = (
    "kind: ai_model, relationships: [trainedOn], target: {relationship: "
    "{relationships: [contains], "
    "target: {types: [software_File], has: [contentType]}}}"
)
# A Build that has an input has the dataset as output
BUILT = (
    "kind: dataset, relationships: [hasOutput], direction: to, target: "
    "{types: [build_Build], relationship: {relationships: [hasInput]}}"
)
BUILD = [
    _add("build_Build", "build", build_buildType="https://example.com/type"),
    _link("build", "hasOutput", "dataset"),
]
DERIVED = (
    "kind: dataset, relationships: [descendantOf], "
    "target: {types: [dataset_DatasetPackage]}"
)


HAS_BOTH = (
    f"{CONTAINS}, target: {{types: [software_File], has_all: [contentType, name]}}"
)
RETRAINED = (
    "kind: ai_model, relationships: [trainedOn], target: "
    "{relationship: {relationships: [trainedOn], direction: to}}"
)
OTHER = [_add("ai_AIPackage", "other", name="Other")]


def _file(purpose: str, reference: str) -> Edit:
    """Add a file with a purpose and an external reference."""
    props = {"externalRef": _reference(reference, "x")}
    return _add("software_File", "file", software_primaryPurpose=purpose, **props)


@pytest.mark.parametrize(
    ("params", "edits", "passes"),
    [
        *[
            (SOURCE, [_file(*file), _link("file", "generates", "dataset")], passes)
            for file, passes in (
                (("source", "vcs"), True),
                (("source", "sourceArtifact"), True),
                (("source", "license"), False),
                (("archive", "vcs"), False),
            )
        ],
        # One element has the purpose, another the reference
        (
            SOURCE,
            [
                _file("source", "license"),
                _set("model", externalRef=_reference("vcs", "x")),
                _link("file", "generates", "dataset"),
                _link("model", "generates", "dataset"),
            ],
            False,
        ),
        # Every property of has_all
        (HAS_BOTH, [*CSV, *CONTAINS_CSV], False),
        (HAS_BOTH, [*CSV, *CONTAINS_CSV, _set("file", name="f")], True),
        # The model is not evidence for itself
        (RETRAINED, [], False),
        (
            RETRAINED,
            [
                *OTHER,
                _link("app", "dependsOn", "other"),
                _link("other", "trainedOn", "dataset"),
            ],
            True,
        ),
        # The other model is not reachable, so what it states is ignored
        (RETRAINED, [*OTHER, _link("other", "trainedOn", "dataset")], False),
        (TRAINED_ON_FILES, [*CSV, *CONTAINS_CSV], True),
        (TRAINED_ON_FILES, [*CSV, _link("app", "contains", "file")], False),
        (TRAINED_ON_FILES, [_add("software_File", "file"), *CONTAINS_CSV], False),
        (BUILT, [*BUILD, _link("build", "hasInput", "model")], True),
        (BUILT, BUILD, False),
        (BUILT, [*BUILD, _link("app", "hasInput", "model")], False),
        (_nested(4), [], False),
        (
            _nested(2),
            [
                _link("dataset", "dependsOn", "model"),
                _link("model", "dependsOn", "app"),
            ],
            True,
        ),
        (_nested(2), [_link("dataset", "dependsOn", "model")], False),
        (DERIVED, [_link("dataset", "descendantOf", "model")], False),
        (
            DERIVED,
            [
                _add("dataset_DatasetPackage", "origin", name="O"),
                _link("dataset", "descendantOf", "origin"),
                _link("origin", "descendantOf", "dataset"),
            ],
            True,
        ),
    ],
)
def test_pattern(tmp_path: Path, params: str, edits: list[Edit], passes: bool) -> None:
    """Conditions hold for one element, which can be in a further relationship."""
    edits = [_drop("rel-tested"), *edits]
    checker = _check(tmp_path, "relationship", params, *edits)
    found = "model" if "kind: ai_model" in params else "dataset"
    assert _failing(checker) == ([] if passes else [found])


def _walk(directions: str) -> str:
    """Params of a pattern that follows ``dependsOn`` in these directions."""
    pattern = ""
    for direction in reversed(directions.split()):
        target = f", target: {{relationship: {{{pattern}}}}}" if pattern else ""
        pattern = f"relationships: [dependsOn], direction: {direction}{target}"
    return f"kind: dataset, {pattern}"


@pytest.mark.parametrize(
    ("directions", "links", "passes"),
    [
        # Back to the dataset only, also by a second relationship
        ("from to", "dataset>a", False),
        ("from to", "dataset>a dataset>a", False),
        ("from to", "dataset>a,b", False),
        ("from to", "dataset>a b>a", True),
        ("to from", "a>dataset", False),
        ("to from", "a>dataset a>dataset", False),
        # One relationship says the same as two
        ("to from", "a>dataset,b", True),
        ("to from", "a>dataset a>b", True),
        ("from from", "dataset>a a>dataset", False),
        ("from from", "dataset>a a>dataset,b", True),
        ("from from", "dataset>a a>dataset a>b", True),
        ("to to", "a>dataset dataset>a", False),
        ("to to", "a>dataset b>a", True),
        # An element that is related to itself
        ("from from", "dataset>dataset dataset>a", False),
        ("from from", "dataset>a a>a", False),
        ("from from", "dataset>a a>a,b", True),
        # Cycles
        ("from from from", "dataset>a a>dataset", False),
        ("from from from", "dataset>a a>b b>a", False),
        ("from from from", "dataset>a a>b b>dataset", False),
        ("from from from", "dataset>a a>b b>dataset,c", True),
        ("from from from", "dataset>a a>b b>dataset b>c", True),
        ("from from from from", "dataset>a a>b b>c c>dataset,a", False),
        ("from from from from", "dataset>a a>b b>c c>dataset,d", True),
        # One of several ways is enough
        ("from from from", "dataset>a,c a>b b>dataset c>b", False),
        ("from from from", "dataset>a a>b,c b>dataset c>d", True),
        ("to from to", "a>dataset,b", False),
        ("to from to", "a>dataset,b a>b", False),
        ("to from to", "a>dataset,b c>b", True),
        ("to from to", "a>dataset,b dataset>b", False),
    ],
)
def test_walk(tmp_path: Path, directions: str, links: str, passes: bool) -> None:
    """A nested pattern must lead to an element that it has not come through."""
    edits = [_drop("rel-tested"), *(_add("software_File", name) for name in "abcd")]
    for number, link in enumerate(links.split()):
        from_, _, to = link.partition(">")
        ends = {"from": BASE + from_, "to": [BASE + name for name in to.split(",")]}
        rel = {"relationshipType": "dependsOn", **ends}
        edits.append(_add("Relationship", f"rel-{number}", **rel))
    checker = _check(tmp_path, "relationship", _walk(directions), *edits)
    assert _failing(checker) == ([] if passes else ["dataset"])


def _any(*probes: str) -> str:
    """Params of ``require_any``, from the name and params of each probe."""
    refs = (probe.partition(" ") for probe in probes)
    items = ", ".join(f"{{name: require_{n}, params: {{{p}}}}}" for n, _, p in refs)
    return f"probes: [{items}]"


INTENDED = "property kind: dataset, properties: [dataset_intendedUse]"
TRAINED = "relationship kind: dataset, relationships: [trainedOn], direction: to"
MODEL_COMMENT = "property kind: ai_model, properties: [comment]"
MODEL_NAME = "property kind: ai_model, properties: [name]"
ANY_OF_THREE = _any(INTENDED, TRAINED, "property kind: dataset, properties: [comment]")
ANY_DATASET = _any(INTENDED, TRAINED)
ANY_MODEL = _any(MODEL_COMMENT, MODEL_NAME)
ANY_DOCUMENT = _any(
    "document_property properties: [createdUsing]",
    "document_property properties: [profileConformance/ai]",
)
ANY_COMPONENT = _any(
    "component_attribute attribute: version",
    "property kind: component, properties: [comment]",
)
NOT_FOUND = ("missing", ["document"])


@pytest.mark.parametrize(
    ("params", "edits", "outcome", "failing"),
    [
        (ANY_DATASET, [], "missing", ["test-dataset"]),
        (ANY_DATASET, [_set("test-dataset", dataset_intendedUse="x")], "present", []),
        (
            _any(INTENDED, "property kind: dataset, properties: [comment]"),
            [],
            "missing",
            ["test-dataset", "dataset"],
        ),
        # Only the dataset that no probe passes; the first finds both, the second one
        (ANY_OF_THREE, [], "missing", ["test-dataset"]),
        (ANY_OF_THREE, [_set("test-dataset", comment="x")], "present", []),
        (ANY_MODEL, APPLICATION, "not-applicable", []),
        (ANY_MODEL, [_drop("rel-contains")], *NOT_FOUND),
        (
            _any(*[probe.replace("ai_model", "system") for probe in (MODEL_NAME,) * 2]),
            NO_PACKAGE,
            *NOT_FOUND,
        ),
        (
            ANY_DOCUMENT,
            [_set("doc", profileConformance=["core"])],
            *NOT_FOUND,
        ),
        (ANY_DOCUMENT, [_set("doc", profileConformance=["core", "ai"])], "present", []),
        (ANY_COMPONENT, [], "missing", ["dataset"]),
        (ANY_COMPONENT, [_set("dataset", comment="x")], "present", []),
        # No component is evaluated
        (_any(*["component_attribute attribute: name"] * 2), NO_PACKAGE, *NOT_FOUND),
    ],
)
def test_require_any(
    tmp_path: Path, params: str, edits: list[Edit], outcome: str, failing: list[str]
) -> None:
    """A component, or the document, must pass one of the probes."""
    checker = _check(tmp_path, "any", params, *edits)
    assert checker.rule_results()[RULE_ID].outcome == outcome
    assert _failing(checker) == failing


def test_require_any_of_attributes_on_spdx2(tmp_path: Path) -> None:
    """Probes that do not need SPDX 3 can be combined for any SBOM; one without
    a reachable component does not pass."""
    unreachable = DATA / "missing_component_name/SPDXJsonExample.json"
    refs = [f"component_attribute attribute: {a}" for a in ("name", "version")]
    spec = _spec(tmp_path, "any", _any(*refs), sbom_specs="[]")
    for sbom, outcome in ((SPDX2, "present"), (unreachable, "missing")):
        checker = RuleBasedChecker(str(sbom), compliance=spec)
        assert checker.rule_results()[RULE_ID].outcome == outcome


@pytest.mark.parametrize(
    ("probe", "params", "message"),
    [
        (
            "property",
            "kind: dataset, properties: [software_primaryPurpose/box]",
            "'software_primaryPurpose/box'; the value must be one of",
        ),
        ("property", "kind: dataset, properties: [externalRef/vsc]", "must be one"),
        ("property", "kind: dataset, properties: [externalRef/]", "must be one"),
        ("property", "kind: dataset, properties: [name/x]", "does not take a value"),
        ("property", "kind: dataset, properties: [ai_domain/x]", "'ai_domain'"),
        (
            "property",
            "kind: dataset, properties: [dataset_datasetType/noAssertion]",
            "a no-assertion value does not count",
        ),
        *[
            ("relationship", f"{CONTAINS}, target: {target}", f"target: {message}")
            for target, message in (
                ("{types: [File]}", r"types .* names: \['File'\]"),
                ("{types: [Hash]}", r"types .* names: \['Hash'\]"),
                ("{types: []}", "types must be a non-empty"),
                ("{has: [nope]}", r"has has unknown .*'nope'"),
                ("{types: [software_File], has: [ai_domain]}", "has .*'ai_domain'"),
                ("{has_all: [externalRef/x]}", "has_all has 'externalRef/x'"),
                (
                    "{types: [software_File, ai_AIPackage], "
                    "has_all: [contentType, ai_domain]}",
                    "has_all has names that no type has together",
                ),
                ("{not_types: [Nope]}", r"not_types .* names: \['Nope'\]"),
                ("{not_types: []}", "not_types must be a non-empty"),
                *[
                    (f"{{types: [{types}], not_types: [{left_out}]}}", message)
                    for types, left_out, message in (
                        ("software_File", "ai_AIPackage", SUBCLASSES),
                        ("ai_AIPackage", "ai_AIPackage", SUBCLASSES),
                        ("ai_AIPackage", "software_Package", SUBCLASSES),
                        (
                            "software_SoftwareArtifact",
                            "software_Package, software_File, software_Snippet",
                            "types and not_types leave no type",
                        ),
                    )
                ],
                (
                    "{types: [software_Package], not_types: [ai_AIPackage], "
                    "has: [ai_domain]}",
                    "has .*'ai_domain'",
                ),
                ("{}", "must have at least one of"),
                ("{has: null}", "must have at least one of"),
                ("[software_File]", "must be a mapping"),
                ("{type: software_File}", r"unknown keys \['type'\]"),
                ("{relationship: {relationships: [x]}}", "relationship: .*'x'"),
                ("{relationship: {direction: to}}", "relationship: relationships must"),
                ("{relationship: {kind: dataset}}", r"relationship: unknown keys"),
            )
        ],
        ("relationship", _nested(5), "a pattern can have at most 4 relationships"),
        ("property", "kind: dataset, properties: [name.x]", "'name' have no prop"),
        ("property", "kind: dataset, properties: [suppliedBy.x]", r"names: \['x'\]"),
        ("property", "kind: dataset, properties: [suppliedBy.]", r"names: \[''\]"),
        ("property", "kind: dataset, properties: [x.name]", r"names: \['x'\]"),
        (
            "property",
            "kind: dataset, properties: [suppliedBy.spdxId]",
            r"every element has, .*'suppliedBy.spdxId'",
        ),
        (
            "property",
            "kind: dataset, properties: [verifiedUsing.algorithm/x]",
            "one of",
        ),
        *[
            ("property", f"kind: dataset, properties: [{path}]", message)
            for path, message in (
                ("verifiedUsing@Hsh", "'verifiedUsing@Hsh', but 'Hsh' is not an SPDX"),
                ("verifiedUsing@.hashValue", "'' is not an SPDX 3 type"),
                ("verifiedUsing@", "'' is not an SPDX 3 type"),
                ("verifiedUsing@Hash@Hash", "'Hash@Hash' is not an SPDX 3 type"),
                (
                    "verifiedUsing@Organization",
                    "'verifiedUsing' cannot be of type 'Org",
                ),
                ("verifiedUsing@Organization.name", "cannot be of type 'Organization'"),
                ("originatedBy@Element.name", "cannot be of type 'Element'"),
                ("originatedBy@!Element", "cannot be of type 'Element'"),
                ("originatedBy@!Nope", "'Nope' is not an SPDX 3 type"),
                ("originatedBy@!Agent", "every value of 'originatedBy' is of that"),
                ("name@Hash", "the values of 'name' have no type"),
                ("software_primaryPurpose@SoftwarePurpose", "have no type"),
                ("externalRef@ExternalRef/vcs", "cannot take a value too"),
                ("nope@Hash", r"names: \['nope'\]"),
                ("'@Hash'", r"names: \[''\]"),
                # Only a PackageVerificationCode has this property
                (
                    "verifiedUsing@Hash.packageVerificationCodeExcludedFile",
                    r"names: \['packageVerificationCodeExcludedFile'\]",
                ),
                ("suppliedBy@Organization.spdxId", "every element has"),
            )
        ],
        ("document_property", "properties: [createdBy.ai_domain]", "'ai_domain'"),
        *[
            ("document_property", f"properties: [{prop}]", "creation information")
            for prop in ("creationInfo.created", "creationInfo.specVersion", "created")
        ],
        ("relationship", f"{CONTAINS}, relationship_has: [name/x]", "not take a value"),
        ("relationship", f"{CONTAINS}, relationship_has: [ai_domain]", "'ai_domain'"),
        *[
            (
                "relationship",
                f"{CONTAINS}, relationship_has: [{prop}]",
                "every relationship",
            )
            for prop in ("from", "to", "relationshipType", "from@software_File")
        ],
        *[
            ("relationship", f"{CONTAINS}, relationship_has: [{path}]", "use target")
            for path in ("to.name", "to@software_File.name")
        ],
        (
            "relationship",
            f"{CONTAINS}, relationship_has: [completeness/noAssertion]",
            "a no-assertion value does not count",
        ),
        ("any", _any(INTENDED), "at least two probes"),
        (
            "any",
            _any(INTENDED, "document_attribute attribute: author"),
            r"got \['dataset', 'document'\]",
        ),
        ("any", _any(INTENDED, f"any {ANY_DATASET}"), "item 2: .* cannot be nested"),
        ("any", _any(INTENDED, "nope x: 1"), "item 2: Probe 'require_nope' not"),
        ("any", _any("property kind: dataset", INTENDED), "item 1: params do not fit"),
        ("any", _any(INTENDED, "property kind: x, properties: [name]"), "kind must be"),
        ("any", _any("component_attribute attribute: x", INTENDED), "must be one of"),
        ("any", "probes: [require_property, x]", "item 1: must be a mapping"),
        ("any", "probes: [{name: x, param: {}}, x]", "item 1: must be a mapping"),
        ("any", "probes: [{name: x, params: []}, x]", "a mapping of params"),
    ],
)
def test_loader_rejects_params(
    tmp_path: Path, probe: str, params: str, message: str
) -> None:
    """A name, value or probe that cannot be checked is an error when loaded."""
    with pytest.raises(SpecLoadError, match=message) as caught:
        _spec(tmp_path, probe, params)
    assert "demo.yaml: rule 'demo-a': probe 'require_" in str(caught.value)


def test_loader_reads_a_type_in_a_path(tmp_path: Path) -> None:
    """A path with ``@`` is one string in both styles of a YAML list."""
    spec = _spec(tmp_path, "property", f"kind: dataset, properties: [{HASH_VALUE}]")
    path = tmp_path / "demo.yaml"
    flow = f"params: {{ kind: dataset, properties: [{HASH_VALUE}] }} }}"
    text = path.read_text(encoding="utf-8")
    assert f"probe: {{ name: require_property, {flow}" in text
    block = f"""probe:
      name: require_property
      params:
        kind: dataset
        properties:
          - {HASH_VALUE}"""
    text = text.replace(f"probe: {{ name: require_property, {flow}", block)
    path.write_text(text, encoding="utf-8")
    for loaded in (spec, load_spec(path)):
        assert loaded.rules[0].probe
        assert loaded.rules[0].probe.params["properties"] == [HASH_VALUE]


def test_nested_probes_of_a_spec_not_loaded_from_a_file(tmp_path: Path) -> None:
    """A spec built in code has the params of its nested probes checked."""
    spec = _spec(tmp_path, "any", ANY_DATASET)
    assert spec.rules[0].probe
    for probes in (["x"], ["x", "y"], [{"name": "x", "params": 1}] * 2):
        spec.rules[0].probe.params["probes"] = probes
        with pytest.raises(ValueError, match="probes"):
            RuleBasedChecker(str(AI), compliance=spec, sbom_spec="spdx3")
