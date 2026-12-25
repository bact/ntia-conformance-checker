# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Tests of the CISA 2026 Minimum Elements rules (rules/cisa2026.yaml)."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from ntia_conformance_checker import RuleBasedChecker, SbomChecker, main
from ntia_conformance_checker.spec_loader import SpecLoadError, load_spec

DATA = Path(__file__).parent / "data" / "cisa2026"
BASE = "https://example.org/spdxdocs/cisa2026-conformant/"
CORE = "https://spdx.org/rdf/3.0.1/terms/Core/"
NOT_CHECKED = {
    "spdx2": {"META-002", "META-005", "META-009"},
    "spdx3": {"META-002", "META-003", "META-008", "META-009"},
}
UNKNOWN = 'stated as not known ("no assertion")'
IMPORTED = "given only by an element that the SBOM imports"

Sbom = dict[str, Any]
Edit = Callable[[Sbom], None]


def _check(path: Path, sbom_spec: str) -> RuleBasedChecker:
    """Check an SBOM through the factory."""
    checker = SbomChecker(str(path), compliance="cisa2026", sbom_spec=sbom_spec)
    assert isinstance(checker, RuleBasedChecker)
    return checker


def _rules(checker: RuleBasedChecker, outcome: str) -> set[str]:
    """Get the rules with an outcome, without the prefix of their ids."""
    results = checker.rule_results().items()
    return {k.split("-", 2)[2] for k, v in results if v.outcome == outcome}


def _edited(tmp_path: Path, sbom_spec: str, *edits: Edit) -> RuleBasedChecker:
    """Check a copy of the conformant SBOM with some changes."""
    text = (DATA / f"conformant_{sbom_spec}.json").read_text(encoding="utf-8")
    sbom = json.loads(text)
    for edit in edits:
        edit(sbom)
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(sbom), encoding="utf-8")
    return _check(path, sbom_spec)


def _update(target: Sbom, changes: Sbom) -> None:
    """Set keys of an object; None removes one."""
    for key, value in changes.items():
        target.pop(key, None)
        if value is not None:
            target[key] = value


def _lib(**changes: Any) -> Edit:
    """Change the package ``lib`` of the SPDX 2 document."""
    return lambda sbom: _update(sbom["packages"][1], changes)


def _creators(*creators: str) -> Edit:
    """Set the creators of the SPDX 2 document."""
    return lambda sbom: _update(sbom["creationInfo"], {"creators": list(creators)})


def _depends(to: str | None) -> Edit:
    """Set the dependency of the SPDX 2 document; None removes ``lib`` too."""

    def edit(sbom: Sbom) -> None:
        del sbom["packages"][1], sbom["relationships"][1]
        if to:
            link = {"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON"}
            sbom["relationships"].append({**link, "relatedSpdxElement": to})

    return edit


def _set(ident: str, **changes: Any) -> Edit:
    """Change an element of the SPDX 3 document, or its ``CreationInfo``."""

    def edit(sbom: Sbom) -> None:
        ids = {e.get("spdxId", e["type"]): e for e in sbom["@graph"]}
        _update(ids[ident if ident == "CreationInfo" else BASE + ident], changes)

    return edit


def _add(type_: str, ident: str, **properties: Any) -> Edit:
    """Add an element to the SPDX 3 document."""
    element = {"type": type_, "spdxId": BASE + ident, **properties}
    element["creationInfo"] = "_:creationinfo"
    return lambda sbom: sbom["@graph"].append(element)


def _remove(*idents: str) -> Edit:
    """Remove elements from the SPDX 3 document."""

    def edit(sbom: Sbom) -> None:
        ids = {BASE + ident for ident in idents}
        sbom["@graph"] = [e for e in sbom["@graph"] if e.get("spdxId") not in ids]

    return edit


def _import(ident: str) -> Edit:
    """Say that the SPDX 3 document imports an element."""
    return _set("document", **{"import": [_external(ident)]})


def _external(ident: str) -> Sbom:
    return {"type": "ExternalMap", "externalSpdxId": BASE + ident}


def _reference(type_: str) -> Sbom:
    """An SPDX 3 external reference."""
    return {"type": "ExternalRef", "externalRefType": type_, "locator": ["x"]}


NOT_CHECKED_NOTE = {
    "spdx2": "Not checked (3 of 17 rules): SBOM author signature, SBOM generation "
    "context, SBOM version.",
    "spdx3": "Not checked (4 of 17 rules): SBOM author signature, SBOM data format "
    "name, SBOM tool version, SBOM version.",
}


def _messages(checker: RuleBasedChecker) -> list[str]:
    return [m.validation_message for m in checker.conformance_messages]


@pytest.mark.parametrize("sbom_spec", NOT_CHECKED)
def test_conformant(sbom_spec: str) -> None:
    """Every rule that can be checked passes, and the others are listed."""
    checker = _check(DATA / f"conformant_{sbom_spec}.json", sbom_spec)
    assert checker.compliant
    assert not checker.validation_messages
    (message,) = _messages(checker)
    assert message.endswith(NOT_CHECKED_NOTE[sbom_spec])
    assert NOT_CHECKED_NOTE[sbom_spec] in checker.output_html()
    results = checker.output_sarif()["runs"][0]["results"]
    (remark,) = [r for r in results if r["message"]["text"] == message]
    assert (remark["kind"], remark["level"]) == ("informational", "none")
    assert "fail" not in {r["kind"] for r in results}
    assert _rules(checker, "not-checked") == NOT_CHECKED[sbom_spec]
    assert len(_rules(checker, "present")) == 17 - len(NOT_CHECKED[sbom_spec])
    assert len(checker.table_elements) == len(_rules(checker, "present"))


TOOL, AUTHOR = "Tool: example-tool-1.0", "Organization: Example Author"
HASHES, NAMED = "COMP-003 COMP-004", "META-007 META-008"

# id: (edit, rules that are missing, advisory)
SPDX2_CASES: dict[str, tuple[Edit, str, str]] = {
    "author is a tool only": (_creators(TOOL), "META-001", ""),
    "author without a name": (_creators(TOOL, "Person: NOASSERTION"), "META-001", ""),
    "no tool": (_creators(AUTHOR), NAMED, ""),
    "tool unknown": (_creators(AUTHOR, "Tool: NOASSERTION"), NAMED, ""),
    "tool without a version": (_creators(AUTHOR, "Tool: a-tool"), "META-008", ""),
    "author is a person": (_creators(TOOL, "Person: P"), "", ""),
    "no producer, but a supplier": (_lib(originator=None), "COMP-001", ""),
    "producer unknown": (_lib(originator="NOASSERTION"), "", UNKNOWN),
    "producer named so": (_lib(originator="Person: NOASSERTION"), "", UNKNOWN),
    "producer is a tool": (_lib(originator="Tool: a-1.0"), "COMP-001", ""),
    "producer is no tool": (_lib(originator="Tool: NOASSERTION"), "COMP-001", ""),
    "no dependency": (_depends(None), "COMP-002", ""),
    "dependency none": (_depends("NONE"), "", ""),
    "dependency unknown": (_depends("NOASSERTION"), "", UNKNOWN),
    "no hash": (_lib(checksums=None), HASHES, ""),
    "verification code is no hash": (
        _lib(
            checksums=None,
            filesAnalyzed=True,
            packageVerificationCode={"packageVerificationCodeValue": "a" * 40},
        ),
        HASHES,
        "",
    ),
    "no identifier": (_lib(externalRefs=None), "COMP-005", ""),
    "a package out of reach": (
        lambda sbom: sbom["packages"].append(
            {"SPDXID": "SPDXRef-x", "name": "x", "downloadLocation": "NONE"}
        ),
        "",
        "",
    ),
    "no license": (
        _lib(licenseDeclared=None, licenseConcluded=None),
        "COMP-006",
        "",
    ),
    "license none": (_lib(licenseDeclared="NONE"), "", ""),
    "license concluded only": (
        _lib(licenseDeclared=None, licenseConcluded="MIT"),
        "",
        "",
    ),
    "license unknown": (_lib(licenseDeclared="NOASSERTION"), "", UNKNOWN),
    "no version": (_lib(versionInfo=None), "COMP-008", ""),
    "version text is not interpreted": (_lib(versionInfo="unknown"), "", ""),
}

LICENSING = "https://spdx.org/rdf/3.0.1/terms/ExpandedLicensing/"
HASH = {"type": "Hash", "algorithm": "sha256", "hashValue": "c" * 64}
CODE = {**HASH, "type": "PackageVerificationCode"}


def _all(*edits: Edit) -> Edit:
    """Combine changes into one."""

    def edit(sbom: Sbom) -> None:
        for change in edits:
            change(sbom)

    return edit


def _relate(source: str, type_: str, target: str) -> Edit:
    """Add a relationship to the SPDX 3 document."""
    ends = {"from": BASE + source, "to": [BASE + target]}
    return _add("Relationship", f"{type_}-added", relationshipType=type_, **ends)


SPDX3_CASES: dict[str, tuple[Edit, str, str]] = {
    "author is software": (
        _all(
            _add("SoftwareAgent", "bot", name="Bot"),
            _set("CreationInfo", createdBy=[BASE + "bot"]),
        ),
        "META-001",
        "",
    ),
    "author without a name": (_set("author", name=None), "META-001", ""),
    "author imported": (_all(_remove("author"), _import("author")), "", IMPORTED),
    "no generation context": (_set("sbom", software_sbomType=None), "META-005", ""),
    "no tool": (_set("CreationInfo", createdUsing=None), "META-007", ""),
    "tool without a name": (_set("tool", name=None), "META-007", ""),
    "tool unknown": (_set("tool", name="NOASSERTION"), "META-007", ""),
    "tool imported": (_all(_remove("tool"), _import("tool")), "", IMPORTED),
    "no producer, but a supplier": (
        _set("lib", originatedBy=None, suppliedBy=BASE + "lib-project"),
        "COMP-001",
        "",
    ),
    "producer without a name": (_set("lib-project", name=None), "COMP-001", ""),
    "producer imported": (
        _all(_remove("lib-project"), _import("lib-project")),
        "",
        IMPORTED,
    ),
    "no dependency": (
        _all(_remove("lib", "lib-license"), _remove("app-depends-on")),
        "COMP-002",
        "",
    ),
    "dependency unknown": (
        _all(
            _remove("lib", "lib-license"),
            _set("app-depends-on", to=[CORE + "NoAssertionElement"]),
        ),
        "",
        UNKNOWN,
    ),
    "no hash": (_set("lib", verifiedUsing=None), HASHES, ""),
    "verification code is no hash": (_set("lib", verifiedUsing=[CODE]), HASHES, ""),
    "hash of the distribution artifact": (
        _all(
            _set("lib", verifiedUsing=None),
            _add("software_File", "lib.zip", name="lib.zip", verifiedUsing=[HASH]),
            _relate("lib", "hasDistributionArtifact", "lib.zip"),
        ),
        "",
        "",
    ),
    "no identifier": (_set("lib", software_packageUrl=None), "COMP-005", ""),
    "download location only": (
        _set("lib", software_packageUrl=None, software_downloadLocation="https://x.y"),
        "COMP-005",
        "",
    ),
    "no license": (_remove("lib-license"), "COMP-006", ""),
    "license reference": (
        _all(_remove("lib-license"), _set("lib", externalRef=[_reference("license")])),
        "",
        "",
    ),
    "license concluded only": (
        _set("lib-license", relationshipType="hasConcludedLicense"),
        "",
        "",
    ),
    "license unknown": (
        _set("lib-license", to=[LICENSING + "NoAssertionLicense"]),
        "",
        UNKNOWN,
    ),
    "license expression unknown": (
        _set("mit", simplelicensing_licenseExpression="NOASSERTION"),
        "",
        UNKNOWN,
    ),
    "no name": (_set("lib", name=None), "COMP-007", ""),
    "no version": (_set("lib", software_packageVersion=None), "COMP-008", ""),
}


@pytest.mark.parametrize(
    ("sbom_spec", "case"),
    [("spdx2", c) for c in SPDX2_CASES] + [("spdx3", c) for c in SPDX3_CASES],
)
def test_what_counts(tmp_path: Path, sbom_spec: str, case: str) -> None:
    """Present, missing and unknown elements, one change at a time."""
    cases = SPDX2_CASES if sbom_spec == "spdx2" else SPDX3_CASES
    edit, missing, advisory = cases[case]
    checker = _edited(tmp_path, sbom_spec, edit)
    assert not checker.parsing_errors
    assert _rules(checker, "missing") == set(missing.split())
    messages = _messages(checker)[:-1]  # The last names what is not checked
    assert len(messages) == bool(advisory)
    assert all(advisory in message for message in messages)
    if not checker.validation_messages:
        assert checker.compliant is not bool(missing)


@pytest.mark.parametrize(
    ("tools", "version"),
    [
        ("t-1.0 t-v0.42.0-rc t-V1.2 a-b-lib-3.1.5 t-10 sbom-tool-2.2.3", True),
        ("vcpkg-9268e366206712e38102b28dbd1617697a99ff2e tern-ba67656", True),
        ("trivy-1. tool-defaced tern-ba676", False),
        ("a-tool cyclonedx-to-spdx3 python-spdx2 go-spdx3-gen", False),
        ("x86-64-scanner fossa-cli_(sha256) FOSSology_4.0 cdxgen@10.1 -1.0", False),
    ],
)
def test_tool_version(tmp_path: Path, tools: str, version: bool) -> None:
    """A version follows a hyphen; other digits in a name are not one."""
    for tool in tools.replace("_", "~").split():
        edit = _creators(AUTHOR, f"Tool: {tool.replace('~', ' ')}")
        missing = _rules(_edited(tmp_path, "spdx2", edit), "missing")
        assert missing == (set() if version else {"META-008"}), tool


URI = "http://spdx.org/rdf/references/"
SPDX2_IDENTIFIERS = [
    (prefix + type_, locator, True)
    for prefix in ("", URI)
    for type_, locator in (
        ("cpe22Type", "cpe:/a:example:lib:1.0"),
        ("cpe23Type", "cpe:2.3:a:example:lib:1.0:*:*:*:*:*:*:*"),
        ("swid", "swid:2df9de35-0aff-4a86-ace6-f7dddd1ade4c"),
        ("purl", "pkg:generic/lib@1.0"),
        ("maven-central", "org.example:lib:1.0"),
        ("npm", "lib@1.0"),
        ("nuget", "lib/1.0"),
        ("bower", "lib#1.0"),
        ("swh", "swh:1:cnt:" + "a" * 40),
        ("gitoid", "gitoid:blob:sha1:" + "a" * 40),
    )
] + [
    ("advisory", "https://example.org/x", False),
    ("website", "https://example.org/x", False),
    ("https://example.org/not/swid", "swid:x", False),
    ("swidx", "swid:x", False),
    ("purl", "unknown", False),
    (URI + "purl", "unknown", False),
    ("npm", " ", False),
    ("swid", "NOASSERTION", False),
    ("cpe23Type", "NONE", False),
]


def _external_identifier(type_: str, text: str = "x") -> Sbom:
    entry = {"externalIdentifierType": type_, "identifier": text}
    return {"externalIdentifier": [{"type": "ExternalIdentifier", **entry}]}


def _content(text: str) -> Sbom:
    prefix = "software_contentIdentifier"
    entry = {f"{prefix}Type": "gitoid", f"{prefix}Value": text}
    return {prefix: [{"type": "software_ContentIdentifier", **entry}]}


SPDX3_IDENTIFIERS: list[tuple[Sbom, bool]] = [
    *[
        ({"software_packageUrl": text}, False)
        for text in ("NOASSERTION", "unknown", "pkg:", "pkg:x", "pkg:NOASSERTION")
        + ("pkg:npm/", "pkg:npm/@1.0", "pkg:npm/?a=b", "xpkg:npm/lib")
    ],
    *[
        ({"software_packageUrl": text}, True)
        for text in ("pkg:npm/lib", "pkg://npm/lib@1.0", "pkg:npm/%40scope/lib@1.0")
        + ("pkg:npm/@scope/lib", "pkg:maven/org.example/lib@1.0?type=jar#a/b")
        + ("pkg:golang/example.org/a/b@v1.0", "pkg:docker/debian@sha256:ab")
    ],
    (_content("gitoid:blob:sha1:" + "a" * 40), True),
    (_content("NOASSERTION"), False),
    *[(_external_identifier(t), t != "urlScheme") for t in ("other", "urlScheme")],
    (_external_identifier("packageUrl", "pkg:npm/lib"), True),
    (_external_identifier("packageUrl", "lib"), False),
    (_external_identifier("cpe23", "NOASSERTION"), False),
    (_external_identifier("other", "none"), False),
    *[
        ({"externalRef": [_reference(type_)]}, type_ != "documentation")
        for type_ in ("bower", "mavenCentral", "npm", "nuget", "documentation")
    ],
    ({"externalRef": [{**_reference("npm"), "locator": ["NOASSERTION"]}]}, False),
]


@pytest.mark.parametrize(("type_", "locator", "passes"), SPDX2_IDENTIFIERS)
def test_spdx2_identifiers(
    tmp_path: Path, type_: str, locator: str, passes: bool
) -> None:
    """Some types of external reference identify a package, with a locator."""
    ref = {"referenceType": type_, "referenceLocator": locator}
    edit = _lib(externalRefs=[{"referenceCategory": "OTHER", **ref}])
    missing = _rules(_edited(tmp_path, "spdx2", edit), "missing")
    assert missing == (set() if passes else {"COMP-005"})


@pytest.mark.parametrize(("changes", "passes"), SPDX3_IDENTIFIERS)
def test_spdx3_identifiers(tmp_path: Path, changes: Sbom, passes: bool) -> None:
    """A placeholder or a property that identifies something else does not count."""
    edit = _set("lib", **{"software_packageUrl": None, **changes})
    missing = _rules(_edited(tmp_path, "spdx3", edit), "missing")
    assert missing == (set() if passes else {"COMP-005"})


B64 = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
HASH_CASES: list[tuple[list[tuple[str, str]], bool]] = [
    ([("md5", "a" * 32)], True),
    ([("sha1", "A" * 40)], True),
    ([("adler32", "a" * 8)], False),
    ([("adler32", "a" * 8), ("sha256", "a" * 64)], True),
    ([("sha256", "NOASSERTION")], False),
    *[([("sha256", value)], False) for value in (" ", "NONE", "unknown", "ab zz")],
    *[
        ([("sha256", value)], False)
        for value in ("sha256:", "sha256:unknown", "blake2b-256-NOASSERTION")
        + ("not-available-at-this-time", "NOASSERTION_NOASSERTION", B64[:21])
    ],
    *[
        ([("sha256", prefix + value)], True)
        for prefix in ("", "sha256:", "sha256-", "SHA3-256:")
        for value in ("ab", B64, B64[:-1].replace("+", "-"))
    ],
]
SPDX3_HASH_CASES = [
    ([(algorithm, "ab")], algorithm == "other")
    for algorithm in ("other", "crystalsDilithium", "crystalsKyber", "falcon")
]


@pytest.mark.parametrize(
    ("sbom_spec", "hashes", "passes"),
    [(spec, *case) for spec in NOT_CHECKED for case in HASH_CASES]
    + [("spdx3", *case) for case in SPDX3_HASH_CASES],
)
def test_hashes(
    tmp_path: Path, sbom_spec: str, hashes: list[tuple[str, str]], passes: bool
) -> None:
    """A hash is a hexadecimal value of a cryptographic hash algorithm; the rules
    about the value and the algorithm judge the same one."""
    if sbom_spec == "spdx3":
        values = [{**HASH, "algorithm": a, "hashValue": v} for a, v in hashes]
        edit = _set("lib", verifiedUsing=values)
    else:
        sums = [{"algorithm": a.upper(), "checksumValue": v} for a, v in hashes]
        edit = _lib(checksums=sums)
    missing = _rules(_edited(tmp_path, sbom_spec, edit), "missing")
    assert missing == (set() if passes else set(HASHES.split()))


@pytest.mark.parametrize("sbom_spec", NOT_CHECKED)
def test_json_keys_agree_with_the_rules(tmp_path: Path, sbom_spec: str) -> None:
    """The JSON report has no key about what no rule asks for, and the others say
    what the rules found."""
    author = {"spdx2": _creators(TOOL), "spdx3": _set("author", name=None)}[sbom_spec]
    lib = {
        "spdx2": _lib(licenseDeclared=None, licenseConcluded=None, versionInfo=None),
        "spdx3": _all(_remove("lib-license"), _set("lib", software_packageVersion="")),
    }[sbom_spec]
    path = DATA / f"conformant_{sbom_spec}.json"
    checkers = (_check(path, sbom_spec), _edited(tmp_path, sbom_spec, author, lib))
    for checker, passes in zip(checkers, (True, False)):
        report = checker.output_json()
        assert not {
            "isNtiaConformant",
            "componentIdentifiers",
            "componentSuppliers",
            "componentCopyrightTexts",
        } & set(report)
        keys = [rule.json_key for rule in checker.spec.rules if rule.json_key]
        assert {"componentConcludedLicenses", "componentVersions"} <= set(keys)
        for rule in checker.spec.rules:
            stated = report.get(rule.json_key or "")
            if stated is not None:
                if isinstance(stated, dict):
                    stated = stated["allProvided"]
                outcome = checker.rule_results()[checker.spec.rule_id(rule)].outcome
                assert stated is (outcome == "present"), rule.json_key
        assert report["authorNameProvided"] is passes
        assert report["componentVersions"]["allProvided"] is passes
        assert report["componentConcludedLicenses"]["allProvided"] is passes


def test_none_is_not_a_tool(tmp_path: Path) -> None:
    """``createdUsing`` takes a ``Tool``, which ``NoneElement`` is not."""
    edit = _set("CreationInfo", createdUsing=[CORE + "NoneElement"])
    assert "META-007" in _rules(_edited(tmp_path, "spdx3", edit), "missing")


@pytest.mark.parametrize(
    ("sbom_spec", "edit"),
    [("spdx2", _lib(originator=None)), ("spdx3", _set("lib", originatedBy=None))],
)
def test_reports_name_the_component(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], sbom_spec: str, edit: Edit
) -> None:
    """Every report says which component misses what, on both specifications."""
    checker = _edited(tmp_path, sbom_spec, edit)
    label = "All component producers provided?"
    assert [
        (info, [name for name, _ in components])
        for info, components in checker.all_components_without_info
    ] == [(label, ["lib"])]
    checker.print_table_output()
    assert label in capsys.readouterr().out and label in checker.output_html()
    results = checker.output_sarif()["runs"][0]["results"]
    assert "Component 'lib' is missing component producer." in {
        r["message"]["text"] for r in results if r["kind"] == "fail"
    }


@pytest.mark.parametrize("sbom_spec", NOT_CHECKED)
def test_unparsed(tmp_path: Path, sbom_spec: str) -> None:
    """Every rule that would be checked is missing."""
    path = tmp_path / "sbom.json"
    path.write_text("{}", encoding="utf-8")
    checker = _check(path, sbom_spec)
    assert not checker.compliant and not checker.conformance_messages
    assert _rules(checker, "not-checked") == NOT_CHECKED[sbom_spec]
    assert len(_rules(checker, "missing")) == 17 - len(NOT_CHECKED[sbom_spec])


def test_missing_format_version(tmp_path: Path) -> None:
    """The format name, not checked on SPDX 3, does not stand in for the version."""
    path = tmp_path / "sbom.json"
    sbom = json.loads((DATA / "conformant_spdx3.json").read_text(encoding="utf-8"))
    for element in sbom["@graph"]:
        element.pop("specVersion", None)
    path.write_text(json.dumps(sbom), encoding="utf-8")
    checker = _check(path, "spdx3")
    assert "META-004" in _rules(checker, "missing")
    assert checker.output_json()["specVersionProvided"] is False


def test_cli(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The standard is a choice of ``--comply``."""
    path = str(DATA / "conformant_spdx3.json")
    args = ["sbomcheck", path, "-s", "spdx3", "-c", "cisa2026", "-r", "json"]
    monkeypatch.setattr(sys, "argv", args)
    with pytest.raises(SystemExit) as exit_info:
        main.main()
    assert exit_info.value.code == 0
    report = json.loads(capsys.readouterr().out)
    assert (report["complianceStandard"], report["isConformant"]) == ("cisa2026", True)


RULES = """
spec: {id: demo, title: Demo}
categories: [{id: c, code: C, title: C}]
rules:
  - number: 1
    slug: demo-a
    spec_category: c
    not_checked_on: LIST
    probe:
      name: require_document_property
      params: {properties: [createdUsing]}
      OVERRIDE
"""


@pytest.mark.parametrize(
    ("listed", "override", "problem"),
    [
        ("[spdx2]", "", ""),
        ("[]", "", "reads SPDX 3 only"),
        ("[spdx2, spdx3]", "", "leaves nothing to check"),
        ("[spdx9]", "", "not_checked_on must be a list drawn from"),
        ("spdx2", "", "not_checked_on must be a list drawn from"),
        ("[spdx2, spdx2]", "", "not_checked_on has duplicates"),
        (
            "[spdx2]",
            "spdx2: {name: require_document_attribute, params: {attribute: author}}",
            "is not checked on 'spdx2'",
        ),
    ],
)
def test_not_checked_on(
    tmp_path: Path, listed: str, override: str, problem: str
) -> None:
    """The key takes SBOM specifications, and leaves one to check; if no
    requirement is checked, the SBOM does not conform."""
    text = RULES.replace("LIST", listed)
    path = tmp_path / "demo.yaml"
    path.write_text(text.replace("OVERRIDE", override), encoding="utf-8")
    if problem:
        with pytest.raises(SpecLoadError, match=problem):
            load_spec(path)
        return
    sbom = str(DATA / "conformant_spdx2.json")
    checker = RuleBasedChecker(sbom, compliance=load_spec(path), sbom_spec="spdx2")
    assert _rules(checker, "not-checked") == {"C-001"}
    assert not checker.compliant and not checker.table_elements
    assert [m.validation_message for m in checker.conformance_messages] == [
        "No requirement of 'demo' can be checked on spdx2 SBOMs."
    ]


def test_not_checked_and_not_applicable(tmp_path: Path) -> None:
    """An SBOM does not conform if every requirement is one or the other."""
    text = RULES.replace("LIST", "[spdx3]").replace("OVERRIDE", "")
    text = text.replace("_property\n", "_attribute\n")
    text = text.replace("properties: [createdUsing]", "attribute: tool_name")
    text += """  - number: 2
    slug: demo-b
    spec_category: c
    not_checked_on: [spdx2]
    probe:
      name: require_property
      params: {kind: ai_model, properties: [name]}
"""
    path = tmp_path / "demo.yaml"
    path.write_text(text, encoding="utf-8")
    sbom = str(DATA / "conformant_spdx3.json")
    checker = RuleBasedChecker(sbom, compliance=load_spec(path), sbom_spec="spdx3")
    outcomes = [result.outcome for result in checker.rule_results().values()]
    assert outcomes == ["not-checked", "not-applicable"]
    assert not checker.compliant
    (message,) = [m.validation_message for m in checker.conformance_messages]
    assert message.endswith("the kinds that they are about: ai_model.")


SUPPLIER = "name: require_component_attribute, params: {attribute: supplier"
ANY_OF = """
spec: {id: demo, title: Demo}
categories: [{id: c, code: C, title: C}]
rules:
  - {number: 1, slug: demo-a, spec_category: c, aggregation: any-of}
"""


def _no_supplier(tmp_path: Path, rules: str) -> RuleBasedChecker:
    """Check an SPDX 2 document without a supplier against a rule file."""
    path = tmp_path / "demo.yaml"
    path.write_text(rules, encoding="utf-8")
    sbom = json.loads((DATA / "conformant_spdx2.json").read_text(encoding="utf-8"))
    for package in sbom["packages"]:
        package.pop("supplier", None)
    target = tmp_path / "sbom.spdx.json"
    target.write_text(json.dumps(sbom), encoding="utf-8")
    return RuleBasedChecker(str(target), compliance=load_spec(path), sbom_spec="spdx2")


def test_roll_up_without_a_checked_sub_rule(tmp_path: Path) -> None:
    """A roll-up is not checked if no sub-rule is, and the message says why."""
    sub = "  - {number: 1, sub: %d, slug: demo-a-%d, spec_category: c, parent: demo-a,"
    sub += " not_checked_on: %s, probe: {%s}}}\n"
    off = "".join(sub % (n, n, "[spdx2]", SUPPLIER) for n in (1, 2))
    checker = _no_supplier(tmp_path, ANY_OF + off)
    assert {r.outcome for r in checker.rule_results().values()} == {"not-checked"}
    assert [m.validation_message for m in checker.conformance_messages] == [
        "No requirement of 'demo' can be checked on spdx2 SBOMs."
    ]
    one = sub % (1, 1, "[spdx2]", SUPPLIER) + sub % (2, 2, "[spdx3]", SUPPLIER)
    outcomes = _no_supplier(tmp_path, ANY_OF + one).rule_results().values()
    assert [r.outcome for r in outcomes] == ["missing", "not-checked", "missing"]


def test_unchecked_element_is_not_listed(tmp_path: Path) -> None:
    """What no rule checks on the specification is not missing information."""
    rule = "  - {number: %d, slug: demo-%s, spec_category: c, %s probe: {%s}}}\n"
    rules = ANY_OF[: ANY_OF.index("  - {")]
    rules += rule % (1, "a", "not_checked_on: [spdx2],", SUPPLIER)
    rules += rule % (2, "b", "", SUPPLIER.replace("supplier", "name"))
    checker = _no_supplier(tmp_path, rules)
    assert checker.compliant and checker.components_without_suppliers
    assert not checker.all_components_without_info
    report = checker.output_json()
    assert "componentSuppliers" not in report and "componentNames" in report


def test_unchecked_rule_does_not_blame_the_system(tmp_path: Path) -> None:
    """The advisory about a missing system leaves out what is never checked."""
    path = tmp_path / "demo.yaml"
    probe = SUPPLIER + ", kind: system}"
    path.write_text(
        ANY_OF[: ANY_OF.index("  - {")]
        + "  - {number: 1, slug: demo-a, spec_category: c, not_checked_on: [spdx2],"
        + f" probe: {{{probe}}}}}\n",
        encoding="utf-8",
    )
    sbom = json.loads((DATA / "conformant_spdx2.json").read_text(encoding="utf-8"))
    # The document describes a file only, which contains the package
    sha1 = {"algorithm": "SHA1", "checksumValue": "a" * 40}
    file = {"SPDXID": "SPDXRef-file", "fileName": "./a", "checksums": [sha1]}
    sbom["files"] = [file]
    sbom["relationships"][0]["relatedSpdxElement"] = "SPDXRef-file"
    contains = {"relationshipType": "CONTAINS", "spdxElementId": "SPDXRef-file"}
    sbom["relationships"].append({**contains, "relatedSpdxElement": "SPDXRef-app"})
    target = tmp_path / "sbom.spdx.json"
    target.write_text(json.dumps(sbom), encoding="utf-8")
    checker = RuleBasedChecker(
        str(target), compliance=load_spec(path), sbom_spec="spdx2"
    )
    assert checker.components_evaluated and not checker.has_components("system")
    texts = [m.validation_message for m in checker.conformance_messages]
    assert not any("the system" in text for text in texts)


@pytest.mark.parametrize(
    ("provision", "listed"), [("recommendation", 1), ("permission", 0)]
)
def test_unchecked_requirement_does_not_raise_another_rule(
    tmp_path: Path, provision: str, listed: int
) -> None:
    """What only a weaker rule checks is not required information."""
    rule = "  - {number: %d, slug: demo-%s, spec_category: c, %s, probe: {%s}}}\n"
    rules = ANY_OF[: ANY_OF.index("  - {")]
    rules += rule % (1, "a", "not_checked_on: [spdx2]", SUPPLIER)
    rules += rule % (2, "b", f"provision: {provision}", SUPPLIER)
    checker = _no_supplier(tmp_path, rules)
    assert not checker.all_components_without_info
    assert len(checker.components_without_advisory_info) == listed
