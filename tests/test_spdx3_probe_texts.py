# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Tests for the texts, forms and statements that the probes of SPDX 3 ask for."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest

from ntia_conformance_checker import RuleBasedChecker
from ntia_conformance_checker.spec_loader import SpecLoadError

from .test_spdx3_probes import (
    BASE,
    CORE,
    _add,
    _check,
    _drop,
    _failing,
    _identifier,
    _link,
    _reference,
    _set,
    _spec,
)

if TYPE_CHECKING:
    from pathlib import Path

    from .test_spdx3_probes import Edit

EMAIL = "originatedBy.externalIdentifier/email"
PAGE = "externalRef/altWebPage"
MAIL = "a@example.com"
URL = "https://example.com/a"


def _model(properties: str, more: str = "") -> str:
    return f"kind: ai_model, properties: [{properties}]{more}"


@pytest.mark.parametrize(
    ("properties", "forms", "value", "passes"),
    [
        (EMAIL, "{email: email}", _identifier("email", MAIL), True),
        (EMAIL, "{email: email}", _identifier("email", "a"), False),
        (EMAIL, "{email: url}", _identifier("email", MAIL), False),
        # One value of the type with the form is enough
        (
            EMAIL,
            "{email: email}",
            _identifier("email", "a") + _identifier("email", MAIL),
            True,
        ),
        # A form is about its type only
        (
            f"{EMAIL}, originatedBy.externalIdentifier/other",
            "{email: email}",
            _identifier("other", "a"),
            True,
        ),
        (
            f"{EMAIL}, originatedBy.externalIdentifier/other",
            "{email: email, other: url}",
            _identifier("email", URL) + _identifier("other", MAIL),
            False,
        ),
    ],
)
def test_value_forms_of_an_identifier(
    tmp_path: Path, properties: str, forms: str, value: object, passes: bool
) -> None:
    """The text of an identifier must have the form of its type."""
    edits = [
        _add("Person", "agent", externalIdentifier=value),
        _set("model", originatedBy=[BASE + "agent"]),
        _set("CreationInfo", createdBy=[BASE + "agent"]),
    ]
    more = f", value_forms: {forms}"
    checker = _check(tmp_path, "property", _model(properties, more), *edits)
    assert _failing(checker) == ([] if passes else ["model"])
    params = f"properties: [{properties.replace('originated', 'created')}]{more}"
    checker = _check(tmp_path, "document_property", params, *edits)
    assert _failing(checker) == ([] if passes else ["document"])


@pytest.mark.parametrize(
    ("locator", "passes"),
    [(URL, True), ("http://x", True), ("ftp://x", False), (f"x {URL}", False)],
)
def test_value_forms_of_a_reference(tmp_path: Path, locator: str, passes: bool) -> None:
    """The form is asked of a locator, also on a related element."""
    params = _model(PAGE, ", via: [contains], value_forms: {altWebPage: url}")
    for name in ("model", "file"):
        edits = [
            _add("software_File", "file"),
            _link("model", "contains", "file"),
            _set(name, externalRef=_reference("altWebPage", locator)),
        ]
        checker = _check(tmp_path, "property", params, *edits)
        assert _failing(checker) == ([] if passes else ["model"])


@pytest.mark.parametrize(
    ("entry", "changes", "passes"),
    [
        ("comment=a.b/c@d=e", {"comment": "a.b/c@d=e"}, True),
        ("comment=reviewed", {"comment": "reviewed twice"}, False),
        ("comment=reviewed", {}, False),
        (
            "software_attributionText=b",
            {"software_attributionText": ["a", "b"]},
            True,
        ),
        ("originatedBy.name=A. B", {"originatedBy": [BASE + "agent"]}, True),
        ("originatedBy.name=A", {"originatedBy": [BASE + "agent"]}, False),
        (
            "externalRef.contentType=text/html",
            {
                "externalRef": [
                    {**_reference("vcs", URL)[0], "contentType": "text/html"}
                ]
            },
            True,
        ),
    ],
)
def test_text(
    tmp_path: Path, entry: str, changes: dict[str, Any], passes: bool
) -> None:
    """``name=text`` asks for exactly the text."""
    edits = [_add("Person", "agent", name="A. B"), _set("model", **changes)]
    checker = _check(tmp_path, "property", _model(f'"{entry}"'), *edits)
    assert _failing(checker) == ([] if passes else ["model"])


def test_no_assertion_instead_of_a_text(tmp_path: Path) -> None:
    """A component that states "no assertion" in the property can be accepted."""
    edit = _set("model", comment="NOASSERTION")
    assert _failing(_check(tmp_path, "property", _model("comment=x"), edit))
    keys = "accept_with_advisory: [no_assertion]"
    spec = _spec(tmp_path, "property", _model("comment=x"), keys=keys)
    path = str(tmp_path / "sbom.json")
    assert RuleBasedChecker(path, compliance=spec, sbom_spec="spdx3").compliant


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("builtTime", "2026-01-01T00:00:00Z"),
        ("ai_autonomyType", "yes"),
        ("ai_energyConsumption", {"type": "ai_EnergyConsumption"}),
        ("software_attributionText", ["a", "b"]),
    ],
)
def test_no_assertion_beside_any_value(
    tmp_path: Path, name: str, value: object
) -> None:
    """A value that is not a string is no "no assertion", and no error."""
    params = _model(f"comment, {name}")
    _check(tmp_path, "property", params, _set("model", **{name: value}))
    spec = _spec(
        tmp_path, "property", params, keys="accept_with_advisory: [no_assertion]"
    )
    path = str(tmp_path / "sbom.json")
    assert RuleBasedChecker(path, compliance=spec, sbom_spec="spdx3").rule_results()


STATEMENT = "kind: dataset, relationships: [contains, dependsOn]"
COMPLETE = f"{STATEMENT}, has: [completeness]"
REVIEWED = f"{STATEMENT}, relationship_has: [comment=reviewed]"


def _states(name: str, type_: str = "contains", **props: object) -> Edit:
    """Add a relationship of the dataset to itself."""
    ends = {"from": BASE + "dataset", "to": [BASE + "dataset"]}
    return _add("Relationship", name, relationshipType=type_, **{**ends, **props})


@pytest.mark.parametrize(
    ("params", "edits", "passes"),
    [
        (STATEMENT, [], False),
        (STATEMENT, [_states("a", "dependsOn")], True),
        (STATEMENT, [_states("a", "generates")], False),
        (STATEMENT, [_link("app", "dependsOn", "dataset")], False),
        # Whatever the other end is
        *[
            (COMPLETE, [_states("a", completeness="complete", to=to)], True)
            for to in ([BASE + "undefined"], [CORE + "NoAssertionElement"], list[str]())
        ],
        (COMPLETE, [_states("a", completeness="noAssertion")], True),
        (COMPLETE, [_states("a", comment="complete")], False),
        # Every relationship of the types needs the property
        *[
            (
                COMPLETE,
                [_states("a", completeness="complete"), _states("b", type_)],
                passes,
            )
            for type_, passes in (("dependsOn", False), ("generates", True))
        ],
        (f"{STATEMENT}, has: [completeness, startTime]", [_states("a")], False),
        (
            f"{STATEMENT}, has: [completeness, startTime]",
            [
                _states("a", completeness="complete"),
                _states("b", startTime="2026-01-01T00:00:00Z"),
            ],
            True,
        ),
        # Others do not count
        (REVIEWED, [_states("a", comment="reviewed"), _states("b")], True),
        (REVIEWED, [_states("b")], False),
        (
            f"{REVIEWED}, has: [completeness]",
            [_states("a", comment="reviewed"), _states("b", completeness="complete")],
            False,
        ),
    ],
)
def test_statement(
    tmp_path: Path, params: str, edits: list[Edit], passes: bool
) -> None:
    """The component must be the ``from`` end, and say all that is asked."""
    edits = [_drop("rel-tested"), *edits]  # dataset is then the only dataset
    checker = _check(tmp_path, "relationship_statement", params, *edits)
    assert _failing(checker) == ([] if passes else ["dataset"])


@pytest.mark.parametrize(
    ("probe", "params", "message"),
    [
        *[
            ("property", _model(EMAIL, f", value_forms: {forms}"), message)
            for forms, message in (
                ("{}", "must be a non-empty mapping"),
                ("[email]", "must be a non-empty mapping"),
                ("{email: mail}", r"'mail'; use one of \['email', 'url'\]"),
                ("{email: [url]}", r"has \['url'\]; use one of"),
                ("{urlScheme: url}", "'urlScheme', but properties asks for no"),
            )
        ],
        # A value of a vocabulary is no text
        (
            "document_property",
            "properties: [profileConformance/core], value_forms: {core: url}",
            "'core', but properties asks for no",
        ),
        ("property", _model("externalRef/vcs~url"), "the value must be one of"),
        *[
            ("property", _model(entry), message)
            for entry, message in (
                ("comment=", "a blank or no-assertion text does not count"),
                ("comment=noassertion", "a blank or no-assertion text"),
                ("nope=x", r"names: \['nope'\]"),
                ("spdxId=x", "every element has"),
                ("builtTime=x", "'builtTime' cannot have this text"),
                ("suppliedBy=x", "'suppliedBy' cannot have this text"),
                ("software_primaryPurpose=model", "cannot have this text"),
                ("software_primaryPurpose/model=x", "only a property name can take"),
                ("suppliedBy@Person=x", "only a property name can take a text"),
            )
        ],
        *[
            ("relationship_statement", f"{STATEMENT}, {more}", message)
            for more, message in (
                ("has: []", "has must be a non-empty list"),
                ("has: [scope/runtime]", "has has unknown SPDX 3 names"),
                ("has: [to]", "has has unknown SPDX 3 names"),
                ("has: [ai_domain]", "'ai_domain'"),
                ("relationship_has: [to.name]", "use target"),
                ("direction: to", r"no param\(s\) \['direction'\]"),
            )
        ],
        ("relationship_statement", "kind: dataset, relationships: [x]", "'x'"),
        ("relationship_statement", "kind: x, relationships: [contains]", "kind must"),
    ],
)
def test_loader_rejects_params(
    tmp_path: Path, probe: str, params: str, message: str
) -> None:
    """What cannot be asked for is an error when the file is loaded."""
    with pytest.raises(SpecLoadError, match=message):
        _spec(tmp_path, probe, params)
