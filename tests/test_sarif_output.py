# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Tests for the SARIF report.

Clause numbers are those of SARIF 2.1.0 incorporating Errata 01.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from spdx_tools.spdx.validation.validation_message import (
    ValidationContext,
    ValidationMessage,
)

from ntia_conformance_checker import (
    BaseChecker,
    RuleBasedChecker,
    SbomChecker,
    main,
    report_sarif,
)
from ntia_conformance_checker.cli_utils import print_output
from ntia_conformance_checker.registry import get_spec

DATA = Path(__file__).parent / "data"
SPDX2 = "no_elements_missing/SPDXJSONExample-v2.3.spdx.json"
SPDX3 = "spdx3/no_elements_missing.json"
NO_SUPPLIER2 = "missing_supplier_name/SPDXJSONExample-v2.3.spdx.json"
NO_SUPPLIER3 = "spdx3/missing_supplier_name.json"
NO_SHA512 = "bsi/missing_sha512_hash.json"
UNORDERED = "graph_connectivity/unordered_output/unordered_output_spdx3.json"
SUPPLIER_RULE = "BOM-NTIA2021-DF-001"

UNCHECKED = ("out-of-scope", "not-checked")


def _check(path: str, compliance: str) -> BaseChecker:
    """Check a file under ``tests/data``."""
    sbom_spec = "spdx3" if path.startswith("bsi") or "spdx3" in path else "spdx2"
    checker: BaseChecker = SbomChecker(
        str(DATA / path), compliance=compliance, sbom_spec=sbom_spec
    )
    return checker


def _check_rules(path: str, compliance: str) -> RuleBasedChecker:
    """Check a file under ``tests/data`` with a rule-based checker."""
    checker = _check(path, compliance)
    assert isinstance(checker, RuleBasedChecker)
    return checker


def _run(checker: BaseChecker, embed_sbom: bool = False) -> dict[str, Any]:
    """Get the only run of a log, after checks that hold for every log."""
    log = checker.output_sarif(embed_sbom=embed_sbom)
    assert list(log) == ["version", "$schema", "runs"]
    assert log["version"] == "2.1.0"
    run: dict[str, Any] = json.loads(json.dumps(log))["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    for result in run["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        # §3.27.9: a level other than "none" needs the kind "fail", and
        # §3.27.10: any other kind has the level "none".
        assert (result["kind"] == "fail") == (result["level"] != "none")
    assert run["properties"]["conformant"] is checker.compliant
    return run


@pytest.mark.parametrize("standard", ["ntia", "fsct3"])
@pytest.mark.parametrize("path", [SPDX2, SPDX3, NO_SUPPLIER2, NO_SUPPLIER3])
def test_rules_and_results(standard: str, path: str) -> None:
    """Rules are those of the spec; results agree with ``rule_results()``."""
    checker = _check_rules(path, standard)
    run = _run(checker)
    outcomes = checker.rule_results()
    spec = checker.spec
    rules = {rule["id"]: rule for rule in run["tool"]["driver"]["rules"]}

    assert run["properties"]["complianceStandard"] == standard
    assert run["properties"]["ruleOutcomes"] == {
        rule_id: result.outcome for rule_id, result in outcomes.items()
    }
    (taxonomy,) = run["taxonomies"]
    taxa = {taxon["id"]: taxon["guid"] for taxon in taxonomy["taxa"]}
    assert len(set(taxa.values())) == len(taxa)
    for rule in spec.emitted_rules():
        rule_id = spec.rule_id(rule)
        assert rules[rule_id]["defaultConfiguration"] == {
            "enabled": outcomes[rule_id].outcome not in UNCHECKED,
            "level": spec.severity(rule),
        }
        assert rules[rule_id]["helpUri"] == spec.rule_uri(rule)
        (relationship,) = rules[rule_id]["relationships"]
        assert relationship["kinds"] == ["superset"]
        # §3.52.2: a reference needs a GUID or an index.
        assert relationship["target"] == {
            "id": rule.spec_category,
            "guid": taxa[rule.spec_category],
            "toolComponent": {"name": taxonomy["name"], "guid": taxonomy["guid"]},
        }
        unchecked = "did not check it" in rules[rule_id]["fullDescription"]["text"]
        assert unchecked == (outcomes[rule_id].outcome in UNCHECKED)

        kinds = [r["kind"] for r in run["results"] if r["ruleId"] == rule_id]
        expected: dict[str, list[str]] = {
            "present": ["pass"],
            "missing": ["fail"] * len(outcomes[rule_id].findings),
            "out-of-scope": [],
            "not-checked": [],
        }
        assert kinds == expected[outcomes[rule_id].outcome]


@pytest.mark.parametrize(
    ("path", "rule_id", "element"),
    [
        (NO_SUPPLIER2, SUPPLIER_RULE, True),
        (SPDX2, "BOM-FSCT2024-META-003", False),
    ],
)
def test_fail_result(path: str, rule_id: str, element: bool) -> None:
    """A finding is located in the file, and at its component if it has one."""
    checker = _check_rules(path, "ntia" if "NTIA" in rule_id else "fsct3")
    finding = checker.rule_results()[rule_id].findings[0]
    result = next(r for r in _run(checker)["results"] if r["ruleId"] == rule_id)
    assert result["level"] == "error"
    (location,) = result["locations"]
    assert location["physicalLocation"]["artifactLocation"] == {
        "uri": Path(path).name,
        "uriBaseId": "SBOMDIR",
        "index": 0,
    }
    if element:
        (logical,) = location["logicalLocations"]
        assert logical["name"] == finding.component_id
        assert finding.component_name in result["message"]["text"]
    else:
        assert "logicalLocations" not in location


@pytest.mark.parametrize(
    ("changes", "kind", "level"),
    [
        ({"provision": "recommendation"}, "fail", "warning"),
        ({"provision": "permission"}, "informational", "none"),
        ({"sbom_specs": ("spdx3",)}, "notApplicable", "none"),
    ],
)
def test_other_outcomes(changes: dict[str, Any], kind: str, level: str) -> None:
    """Kind and level follow the provision and the outcome."""
    spec = get_spec("ntia")
    rule = spec.rules[0]
    if "provision" in changes:
        rule = replace(rule, **changes)
        changes = {}
    spec = replace(spec, rules=(rule,), **changes)
    run = _run(RuleBasedChecker(str(DATA / NO_SUPPLIER2), compliance=spec))
    results = [r for r in run["results"] if r["ruleId"] == SUPPLIER_RULE]
    assert {(r["kind"], r["level"]) for r in results} == {(kind, level)}


def test_document_problems() -> None:
    """Links to missing elements and floating components are results."""
    checker = _check(UNORDERED, "ntia")
    results = _run(checker)["results"]
    for rule_id, count in {
        "spdx.unknown-pointer": sum(map(len, checker.unknown_pointer_edges.values())),
        "spdx.floating-component": len(checker.floating_component_ids),
        "spdx.validation-message": len(checker.validation_messages),
    }.items():
        texts = [r["message"]["text"] for r in results if r["ruleId"] == rule_id]
        assert len(texts) == count
        assert texts == sorted(texts)


@pytest.mark.parametrize("path", [NO_SHA512, SPDX2])
def test_checker_without_rules(path: str) -> None:
    """BSI reports the verdict and document problems, but no requirement."""
    run = _run(_check(path, "bsi"))
    assert run["properties"]["complianceStandard"] == "bsi"
    assert "ruleOutcomes" not in run["properties"]
    assert "taxonomies" not in run
    ids = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    assert all(rule_id.startswith("spdx.") for rule_id in ids)


@pytest.mark.parametrize("standard", ["ntia", "fsct3", "bsi"])
@pytest.mark.parametrize("sbom_spec", ["spdx2", "spdx3"])
def test_unparsable_file(tmp_path: Path, standard: str, sbom_spec: str) -> None:
    """The run failed: there is an error notification, and no results."""
    sbom = tmp_path / "my sbom#1.json"
    sbom.write_text("{", encoding="utf-8")
    run = _run(SbomChecker(str(sbom), compliance=standard, sbom_spec=sbom_spec))
    (invocation,) = run["invocations"]
    assert invocation["executionSuccessful"] is False
    levels = {n["level"] for n in invocation["toolExecutionNotifications"]}
    assert levels == {"error"}
    assert not run["results"]
    outcomes = run["properties"].get("ruleOutcomes", {})
    assert ("missing" in outcomes.values()) == (standard != "bsi")
    assert run["artifacts"][0]["location"]["uri"] == "my%20sbom%231.json"


def test_taxon_guids_are_stable() -> None:
    """The GUID of a taxon is the same in every run and version."""
    (taxonomy,) = _run(_check(SPDX2, "ntia"))["taxonomies"]
    assert taxonomy["taxa"][0]["guid"] == "ee45ac73-770a-5ef5-b988-f93e56b59a18"


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("[{0}](x:y)", r"\[{{0}}\](x:y)"),
        (r"[click\](http://evil.example)", r"\[click\\\](http://evil.example)"),
        (r"[click\\](x:y)", r"\[click\\\\\](x:y)"),
        ("[[a]](1)", r"\[\[a\]\](1)"),
        (r"C:\a [b] {c}", r"C:\a [b] {{c}}"),
    ],
)
def test_message_is_literal(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, name: str, expected: str
) -> None:
    """
    Text from the SBOM makes no placeholder (§3.11.5) or link (§3.11.6).

    Escaping link syntax is logged as one warning.
    """
    text = (DATA / NO_SUPPLIER2).read_text(encoding="utf-8")
    sbom = tmp_path / "sbom.json"
    sbom.write_text(text.replace('"glibc"', json.dumps(name)), encoding="utf-8")
    results = _run(SbomChecker(str(sbom), compliance="ntia"))["results"]
    texts = [r["message"]["text"] for r in results]
    assert any(f"'{expected}'" in text for text in texts)
    # The syntax of §3.11.6, up to the link destination.
    link = re.compile(r"\[([^\\\[\]]|\\[\\\[\]])*\]\(")
    assert not any(link.search(text) for text in texts)
    assert caplog.text.count("have link syntax") == ("](" in name)


@pytest.mark.parametrize("folder_name", ["plain", "sbóm x", "a#b", "a\\b"])
def test_other_paths_are_relative(tmp_path: Path, folder_name: str) -> None:
    """A path that a parser resolved against the SBOM path has no directory."""
    folder = tmp_path / "top" / folder_name
    folder.mkdir(parents=True)
    sbom = folder / "sbom.json"
    shutil.copy(DATA / SPDX2, sbom)
    checker = SbomChecker(str(sbom), compliance="ntia")
    here, above = sbom.resolve().parent, sbom.resolve().parent.parent
    resolved = {
        f"{here}/other.json#SPDXRef-A": "other.json#SPDXRef-A",
        f"{above}/o/x#SPDXRef-B": "../o/x#SPDXRef-B",
        f"{above.parent}/x#SPDXRef-C": "../../x#SPDXRef-C",
    }
    if "#" in folder_name:  # A parser takes the rest of the path for a fragment.
        resolved[f"{str(here).split('#', 1)[0]}#SPDXRef-D"] = "#SPDXRef-D"
        resolved[f"{str(here).split('#', 1)[0]}b/x#SPDXRef-E"] = "../ab/x#SPDXRef-E"
    resolved[f"{here}/"] = "."
    checker.floating_component_ids = set(resolved)
    text = f"No {str(here / 'other.json')!r} or {here / 'more.json'} in {str(sbom)!r}."
    checker.conformance_messages.append(ValidationMessage(text, ValidationContext()))
    run = _run(checker)
    names = {
        logical["name"]
        for result in run["results"]
        for location in result["locations"]
        for logical in location.get("logicalLocations", [])
    }
    assert set(resolved.values()) <= names
    texts = {result["message"]["text"] for result in run["results"]}
    assert "No 'other.json' or more.json in 'sbom.json'." in texts
    log = json.dumps(run, ensure_ascii=False)
    assert str(tmp_path) not in log and repr(str(tmp_path))[1:-1] not in log


@pytest.mark.parametrize(
    ("file", "text", "expected"),
    [
        ("/usr/a.json", "See /usr/bin/x.", "See bin/x."),
        (
            "/usr/local/a.json",
            "See /usr/bin/x and /usr/local/b.",
            "See /usr/bin/x and b.",
        ),
        ("/a/b/c/d.json", "See /a/b/c/x, /a/b/e, /a/f.", "See x, ../e, /a/f."),
        ("/a/b/c.json", "See https://x.org/a/b/d and x/a/b/d.", None),
        ("c.json", "See /a/b/d.", None),
        ("a/b/c.json", "See a/b/d and a/b/c.json.", "See a/b/d and c.json."),
    ],
)
def test_hidden_folders(file: str, text: str, expected: str | None) -> None:
    """Only the directory of the SBOM and those above it, but not one under
    the root alone, are hidden, and only at the start of a path."""
    hide = report_sarif._path_hider(file)  # pylint: disable=protected-access
    assert hide(text) == (expected or text)


def test_path_in_longer_text_is_kept() -> None:
    """A path is hidden only where it stands alone, not inside an address."""
    hide = report_sarif._path_hider("/sbom.json")  # pylint: disable=protected-access
    address = "http://example.com/sbom.json#SPDXRef-A"
    assert hide(f"'{address}' and '/sbom.json'") == f"'{address}' and 'sbom.json'"


@pytest.mark.parametrize("given", ["absolute", "relative", "symlink"])
def test_path_is_hidden(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, given: str
) -> None:
    """A parser error names the file without its directory, once."""
    folder = tmp_path / "secret"
    folder.mkdir()
    sbom = folder / "sbom.txt"
    sbom.write_text("{}", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    path = str(sbom)
    if given == "relative":
        path = "secret/sbom.txt"
    elif given == "symlink":
        path = str(tmp_path / "secret-link.txt")
        Path(path).symlink_to(sbom)
    checker = SbomChecker(path, compliance="ntia")
    checker.parsing_errors.append(f"Cannot read {sbom.resolve()}: '{path}'")
    checker.parsing_errors.append(checker.parsing_errors[0])
    run = _run(checker)
    name = Path(path).name
    assert [
        n["message"]["text"]
        for n in run["invocations"][0]["toolExecutionNotifications"]
    ] == [f"Unsupported SPDX file type: {name}", f"Cannot read {name}: '{name}'"]
    assert run["originalUriBaseIds"].keys() == {"SBOMDIR"}
    assert "uri" not in run["originalUriBaseIds"]["SBOMDIR"]
    assert str(tmp_path) not in json.dumps(run)


def test_relative_path_in_longer_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """A path in the SBOM that only contains the given path is kept."""
    monkeypatch.chdir(DATA)
    checker = SbomChecker(SPDX2, compliance="ntia")
    text = f"See other/{SPDX2} and {SPDX2}/part."
    checker.conformance_messages.append(ValidationMessage(text, ValidationContext()))
    assert text in {r["message"]["text"] for r in _run(checker)["results"]}


def test_symlinked_folder(tmp_path: Path) -> None:
    """Through a link, a directory is shown as seen from the given path."""
    real = tmp_path / "n" / "deep" / "plain"
    real.mkdir(parents=True)
    link = tmp_path / "n" / "link"
    link.symlink_to(real)
    file = str(link / "x.rdf")
    hide = report_sarif._path_hider(file)  # pylint: disable=protected-access
    here, deep = tmp_path.resolve() / "n", real.resolve().parent
    assert (
        hide(f"{here}/other, {deep}/more, {real.resolve()}/y") == "../other, ../more, y"
    )


RELATIVE_RDF = """<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
 xmlns:spdx="http://spdx.org/rdf/terms#">
 <spdx:SpdxDocument rdf:about="#SPDXRef-DOCUMENT"/>
</rdf:RDF>
"""


@pytest.mark.parametrize("given", ["absolute", "relative", "parent"])
def test_rdf_is_parsed_by_absolute_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, given: str
) -> None:
    """The parser of RDF/XML, which resolves references against the path that
    it gets, gets the same path however the file is given."""
    folder = tmp_path / "top" / "secret"
    folder.mkdir(parents=True)
    sbom = folder / "x.rdf.xml"
    sbom.write_text(RELATIVE_RDF, encoding="utf-8")
    monkeypatch.chdir(folder if given == "parent" else tmp_path)
    path = {"absolute": str(sbom), "relative": "top/secret/x.rdf.xml"}.get(
        given, "../secret/x.rdf.xml"
    )
    seen: list[str] = []
    monkeypatch.setattr(
        "ntia_conformance_checker.base_checker.parse_anything.parse_file",
        seen.append,
    )
    SbomChecker(path, compliance="ntia")
    assert [os.path.realpath(file) for file in seen] == [os.path.realpath(sbom)]
    assert all(os.path.isabs(file) for file in seen)


@pytest.mark.parametrize(
    ("path", "standard", "text", "level"),
    [
        (SPDX2, "bsi", "", "error"),
        (NO_SUPPLIER2, "ntia", "Remark.", "error"),
        (NO_SUPPLIER2, "ntia", "Advisory: remark.", "note"),
        (SPDX2, "ntia", "Remark.", "warning"),
        (SPDX2, "ntia", "Advisory: remark.", "note"),
    ],
)
def test_conformance_message_level(
    path: str, standard: str, text: str, level: str
) -> None:
    """The level tells advisories from possible reasons to fail (§3.27.10)."""
    checker = _check(path, standard)
    if text:
        message = ValidationMessage(text, ValidationContext())
        checker.conformance_messages.append(message)
    (result,) = (
        r for r in _run(checker)["results"] if r["ruleId"] == "spdx.conformance-message"
    )
    assert result["level"] == level


@pytest.mark.parametrize("path", [SPDX2, SPDX3])
@pytest.mark.parametrize("standard", ["ntia", "fsct3", "bsi"])
def test_skipped_validation(path: str, standard: str) -> None:
    """The run disables the validation rule only if it is skipped (§3.20.5)."""
    sbom_spec = "spdx3" if path == SPDX3 else "spdx2"
    for validate in (True, False):
        checker = SbomChecker(
            str(DATA / path), validate, compliance=standard, sbom_spec=sbom_spec
        )
        run = _run(checker)
        overrides = run["invocations"][0].get("ruleConfigurationOverrides", [])
        assert len(overrides) == (0 if validate else 1)
        for override in overrides:
            assert override["configuration"] == {"enabled": False}
            rule = run["tool"]["driver"]["rules"][override["descriptor"]["index"]]
            assert rule["id"] == "spdx.validation-message"
            assert override["descriptor"]["id"] == rule["id"]


@pytest.mark.parametrize("data", [b'{"a": "\r\n"}', b"\xff\x00"])
def test_embedded_sbom(tmp_path: Path, data: bytes) -> None:
    """The file is embedded on request, as text or, if not UTF-8, as binary."""
    sbom = tmp_path / "sbom.json"
    sbom.write_bytes(data)
    checker = SbomChecker(str(sbom), compliance="ntia")
    assert "contents" not in _run(checker)["artifacts"][0]
    contents = _run(checker, embed_sbom=True)["artifacts"][0]["contents"]
    if data.startswith(b"{"):
        assert contents == {"text": data.decode()}
    else:
        assert contents == {"binary": "/wA="}


@pytest.mark.parametrize("path", [SPDX2, NO_SUPPLIER2])
@pytest.mark.parametrize("output", ["sarif", "sarif-sbom"])
def test_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], path: str, output: str
) -> None:
    """The log is the same on stdout, in a file, and in a second run."""
    out_file = tmp_path / "out.sarif"
    command = ["sbomcheck", str(DATA / path), "-r", output]
    for argv in (command, [*command, "-o", str(out_file)]):
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(sys, "argv", argv)
            with pytest.raises(SystemExit) as exc:
                main.main()
        assert exc.value.code == (0 if path == SPDX2 else 1)
    log = capsys.readouterr().out
    assert log == out_file.read_text(encoding="utf-8")
    run = json.loads(log)["runs"][0]
    assert ("contents" in run["artifacts"][0]) == (output == "sarif-sbom")


def test_write_failure(tmp_path: Path) -> None:
    """A report file that cannot be written gives False."""
    assert not print_output(
        _check(SPDX2, "ntia"),
        output_type="sarif",
        output_file=str(tmp_path),
        verbose=False,
    )
