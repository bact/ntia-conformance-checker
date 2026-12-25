# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Comparison of the BSI TR-03183-2 v2.1.0 rules (rules/_bsi.yaml) with BSIChecker."""

from __future__ import annotations

import json
import random
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

import ntia_conformance_checker
from ntia_conformance_checker import RuleBasedChecker
from ntia_conformance_checker.bsi_checker import BSIChecker
from ntia_conformance_checker.spec_loader import load_spec

DATA = Path(__file__).parent / "data"
SPEC = load_spec(Path(ntia_conformance_checker.__file__).parent / "rules/_bsi.yaml")
BASE = "https://example.com/spdx/"
# Each rule, without the prefix of its id, and the list of BSIChecker of the
# components that do not meet it
LISTS = {
    "FMT-001": "",
    "COMP-002": "components_without_names",
    "COMP-003": "components_without_versions",
    "COMP-006": "components_without_concluded_licenses",
    "COMP-011": "components_without_source_code_uris",
    "COMP-013": "components_without_unique_identifiers",
    "COMP-014": "components_without_original_licenses",
    "COMP-016": "components_without_source_code_hashes",
    "COMP-017": "components_without_security_txt",
    "COMP-018": "components_without_bom_references",
}
NOT_CHECKED = {"FMT-002", "COMP-008", "COMP-009"}
REQUIRED = {"FMT-001", "COMP-002", "COMP-003", "COMP-006"}

Graph = list[dict[str, Any]]
Edit = Callable[[Graph], None]


def _compare(path: Path, *excepted: str) -> set[str]:
    """
    Check that the rules give the results of BSIChecker for an SPDX 3 SBOM.

    Args:
        path: The SBOM.
        excepted: Rules that must fail although their rows of BSIChecker pass.

    Returns:
        set[str]: The rules that are missing.
    """
    old = BSIChecker(str(path), sbom_spec="spdx3")
    new = RuleBasedChecker(str(path), compliance=SPEC, sbom_spec="spdx3")
    results = {k.split("-", 2)[2]: v for k, v in new.rule_results().items()}
    labels = {
        SPEC.rule_id(r).split("-", 2)[2]: r.competency_question for r in SPEC.rules
    }
    assert {k for k, v in results.items() if v.outcome == "not-checked"} == NOT_CHECKED
    assert set(results) == NOT_CHECKED | set(LISTS)

    rows = dict(old.table_elements)
    missing = {rule for rule in LISTS if results[rule].outcome == "missing"}
    failing = {rule for rule in LISTS if not rows[labels[rule]]}
    assert missing - failing == set(excepted)
    assert failing <= missing
    for rule in filter(LISTS.get, LISTS.keys() - set(excepted)):
        found = {f.component_id for f in results[rule].findings} - {"document"}
        assert found == {spdx_id for _, spdx_id in getattr(old, LISTS[rule])}, rule

    for name in (
        "components_evaluated",
        "floating_component_ids",
        "reachable_component_ids",
        "unknown_pointer_edges",
    ):
        assert getattr(old, name) == getattr(new, name)
    # The verdict of BSIChecker on what these rules are about. A document with
    # validation messages is never conformant (exception X3).
    met = bool(old.doc) and not (failing & REQUIRED or old.has_unknown_pointers)
    assert new.compliant is (met and not old.validation_messages)
    return missing


def _write(tmp_path: Path, edit: Edit) -> Path:
    """Write the compliant SBOM with an edit."""
    sbom = json.loads((DATA / "bsi/compliant_bsi_spdx3.json").read_text("utf-8"))
    edit(sbom["@graph"])
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(sbom), encoding="utf-8")
    return path


def _get(graph: Graph, ident: str) -> dict[str, Any]:
    """Get an element by its ID, or the only object of a type."""
    return next(
        o for o in graph if ident in (o["type"], o.get("spdxId", "")[len(BASE) :])
    )


def _set(ident: str, **changes: Any) -> Edit:
    """Set properties of an element, or remove them with None."""

    def edit(graph: Graph) -> None:
        obj = _get(graph, ident)
        obj.update(changes)
        for key in [key for key, value in changes.items() if value is None]:
            del obj[key]

    return edit


def _all(*edits: Edit) -> Edit:
    """Make several edits."""

    def edit(graph: Graph) -> None:
        for each in edits:
            each(graph)

    return edit


def _version(text: str | None) -> Edit:
    """Set the version of the format."""
    return _set("CreationInfo", specVersion=text)


def _to(relationship: str, target: str) -> Edit:
    """Set the other end of a relationship."""
    return _set(relationship, to=[target if "://" in target else BASE + target])


def _expression(text: str) -> Edit:
    """Set the text of the concluded license."""
    return _set("license-01", simplelicensing_licenseExpression=text)


def _identifier(type_: str, text: str = "x") -> Edit:
    """Set the external identifier of the package."""
    value = {"type": "ExternalIdentifier", "externalIdentifierType": type_}
    return _set("package-01", externalIdentifier=[{**value, "identifier": text}])


def _ref(name: str, type_: str, *locators: str) -> Edit:
    """Set the external reference of an element."""
    value = {"type": "ExternalRef", "externalRefType": type_, "locator": locators}
    return _set(name, externalRef=[value])


def _hash(name: str, algorithm: str, value: str) -> Edit:
    """Set the hash of an element."""
    hash_ = {"type": "Hash", "algorithm": algorithm, "hashValue": value}
    return _set(name, verifiedUsing=[hash_])


def _drop(name: str) -> Edit:
    """Remove an element."""
    return lambda graph: graph.remove(_get(graph, name))


def _add(type_: str, ident: str, **properties: Any) -> Edit:
    """Add an element."""
    element = {"type": type_, "spdxId": BASE + ident, "creationInfo": "_:creationinfo"}
    return lambda graph: graph.append({**element, **properties})


def _add_second(graph: Graph) -> None:
    """Add a root component that states only its name."""
    _add("software_Package", "package-02", name="second")(graph)
    _set("sbom-01", rootElement=[BASE + "package-01", BASE + "package-02"])(graph)


LICENSE = "expandedlicensing_ListedLicense"
TEXT = "simplelicensing_SimpleLicensingText"
MIT = "https://spdx.org/licenses/MIT"
NO_LICENSE = "https://spdx.org/rdf/3.0.1/terms/ExpandedLicensing/NoneLicense"
HASH = {"type": "Hash", "algorithm": "sha512", "hashValue": "a" * 128}
SOURCE_REF, SECURITY_REF = (
    {"type": "ExternalRef", "externalRefType": type_, "locator": ["urn:x"]}
    for type_ in ("sourceArtifact", "securityOther")
)
FIELDS = LISTS.keys() - {"FMT-001"}

# Name: edit, rules that are missing
CASES: dict[str, tuple[Edit, set[str]]] = {
    "compliant": (lambda graph: None, set()),
    "version 3.0.0": (_version("3.0.0"), {"FMT-001"}),
    "version 2.10.10": (_version("2.10.10"), {"FMT-001"}),
    "no version": (_version(None), {"FMT-001"}),
    "version 3.0.10": (_version("3.0.10"), set()),
    "version 3.1.0-dev": (_version("3.1.0-dev"), set()),
    "no name": (_set("package-01", name=None), {"COMP-002"}),
    "blank name": (_set("package-01", name=" "), {"COMP-002"}),
    "blank version": (
        _set("package-01", software_packageVersion=" "),
        {"COMP-003"},
    ),
    "second component": (_add_second, FIELDS - {"COMP-002"}),
    "no component": (_drop("package-01"), set(FIELDS)),
    "floating component": (_add("software_Package", "package-02"), set()),
    "no concluded license": (_drop("rel-02"), {"COMP-006"}),
    "no assertion": (_expression("NOASSERTION"), {"COMP-006"}),
    "NONE as expression": (_expression("NONE"), set()),
    "invalid expression": (_expression("see LICENSE file"), set()),
    "undefined license": (_to("rel-02", "ghost"), {"COMP-006"}),
    "IRI of a listed license": (_to("rel-02", MIT), {"COMP-006"}),
    "none license": (_to("rel-02", NO_LICENSE), {"COMP-006"}),
    "listed license": (
        _all(_add(LICENSE, "mit", name="MIT"), _to("rel-02", "mit")),
        {"COMP-006"},
    ),
    "license text": (
        _all(_add(TEXT, "text"), _to("rel-03", "text")),
        {"COMP-014"},
    ),
    "no declared license": (_drop("rel-03"), {"COMP-014"}),
    "cpe22": (_identifier("cpe22"), set()),
    "cpe23": (_identifier("cpe23"), set()),
    "swid": (_identifier("swid"), set()),
    "gitoid": (_identifier("gitoid"), {"COMP-013"}),
    "purl property": (
        _set(
            "package-01", externalIdentifier=None, software_packageUrl="pkg:generic/x"
        ),
        {"COMP-013"},
    ),
    "vcs": (_ref("source-01", "vcs", "urn:x"), set()),
    "source reference of another type": (
        _ref("source-01", "binaryArtifact", "urn:x"),
        {"COMP-011"},
    ),
    "purpose is not source": (
        _set("source-01", software_primaryPurpose="archive"),
        {"COMP-011", "COMP-016"},
    ),
    "no source": (_drop("rel-04"), {"COMP-011", "COMP-016"}),
    "no hash of the source": (_set("source-01", verifiedUsing=None), {"COMP-016"}),
    "sha256 of the source": (
        _hash("source-01", "sha256", "a" * 64),
        {"COMP-016"},
    ),
    "securityPolicy": (_ref("package-01", "securityPolicy", "urn:x"), {"COMP-017"}),
    "no buildMeta": (_ref("sbom-01", "vcs", "urn:x"), {"COMP-018"}),
    "SBOM does not describe": (_drop("rel-06"), {"COMP-018"}),
    "Bom is not an Sbom": (_set("sbom-01", type="Bom"), {"COMP-018"}),
}

# Name: edit, the rules that fail although their rows of BSIChecker pass. Exception X1:
# the value of a hash must be hexadecimal or base64. Exception X2: a text that
# identifies or locates nothing does not count. Exception X5: a component is no
# evidence for itself.
EXCEPTIONS: dict[str, tuple[Edit, set[str]]] = {
    "X1": (_hash("source-01", "sha512", "not a hash!"), {"COMP-016"}),
    "X2 source, locator NONE": (
        _ref("source-01", "sourceArtifact", "NONE"),
        {"COMP-011"},
    ),
    "X5 source generates itself": (
        _all(
            _set(
                "package-01",
                software_primaryPurpose="source",
                verifiedUsing=[HASH],
                externalRef=[SOURCE_REF, SECURITY_REF],
            ),
            _set("rel-04", **{"from": BASE + "package-01"}),
        ),
        {"COMP-011", "COMP-016"},
    ),
    "X2 malformed purl": (_identifier("packageUrl"), {"COMP-013"}),
    "X2 identifier NOASSERTION": (_identifier("cpe23", "NOASSERTION"), {"COMP-013"}),
    "X2 identifier NONE": (_identifier("cpe23", "NONE"), {"COMP-013"}),
    "X2 blank identifier": (_identifier("cpe23", " "), {"COMP-013"}),
    "X2 securityOther, no locator": (_ref("package-01", "securityOther"), {"COMP-017"}),
    "X2 locator NONE": (_ref("package-01", "securityOther", "NONE"), {"COMP-017"}),
    "X2 buildMeta, no locator": (_ref("sbom-01", "buildMeta"), {"COMP-018"}),
}


@pytest.mark.parametrize("case", CASES)
def test_same_results(tmp_path: Path, case: str) -> None:
    """The rules find what BSIChecker finds."""
    edit, missing = CASES[case]
    assert _compare(_write(tmp_path, edit)) == missing


@pytest.mark.parametrize("case", EXCEPTIONS)
def test_exceptions(tmp_path: Path, case: str) -> None:
    """The exceptions fail rules that do not affect the verdict."""
    edit, rules = EXCEPTIONS[case]
    path = _write(tmp_path, edit)
    assert _compare(path, *rules) == rules
    assert RuleBasedChecker(str(path), compliance=SPEC, sbom_spec="spdx3").compliant


def test_exception_x3(tmp_path: Path) -> None:
    """A document that is not valid SPDX is not conformant (§4)."""
    path = _write(tmp_path, _set("doc-01", element=[BASE + "doc-01"]))
    assert _compare(path) == set()
    assert BSIChecker(str(path), sbom_spec="spdx3").compliant
    assert not RuleBasedChecker(str(path), compliance=SPEC, sbom_spec="spdx3").compliant


SPDX3_FILES = sorted(
    path for path in DATA.rglob("*.json") if '"@graph"' in path.read_text("utf-8")
)


@pytest.mark.parametrize("path", SPDX3_FILES, ids=lambda path: path.stem)
def test_spdx3_fixtures(path: Path) -> None:
    """The rules agree with BSIChecker on every SPDX 3 fixture."""
    _compare(path)


@pytest.mark.parametrize(
    "path",
    [
        "no_elements_missing/SPDXJSONExample-v2.3.spdx.json",
        "no_elements_missing/SPDXTagExample-v2.3.spdx",
        "cisa2026/conformant_spdx2.json",
    ],
)
def test_spdx2(path: str) -> None:
    """SPDX 2 is not conformant (§4), and no rule is evaluated."""
    old = BSIChecker(str(DATA / path), sbom_spec="spdx2")
    new = RuleBasedChecker(str(DATA / path), compliance=SPEC, sbom_spec="spdx2")
    assert old.doc and not old.compliant and not new.compliant
    outcomes = {result.outcome for result in new.rule_results().values()}
    assert outcomes == {"not-applicable", "not-checked"}


def _mutate(graph: Graph, rng: random.Random) -> None:
    """Remove an object or a property, or point a relationship elsewhere."""
    obj = rng.choice(graph)
    ids = [o["spdxId"] for o in graph if "spdxId" in o]
    action = rng.choice(["object", "property", "blank", "to", "from"])
    keys = sorted(obj.keys() - {"type", "@id", "spdxId", "creationInfo"})
    texts = [key for key in keys if isinstance(obj[key], str)]
    if action == "object" and obj["type"] not in ("CreationInfo", "SpdxDocument"):
        graph.remove(obj)
    elif action == "property" and keys:
        del obj[rng.choice(keys)]
    elif action == "blank" and "name" in texts:
        obj["name"] = " "
    elif action in obj:
        obj[action] = [rng.choice(ids)] if action == "to" else rng.choice(ids)


@pytest.mark.parametrize("seed", range(50))
def test_random_changes(tmp_path: Path, seed: int) -> None:
    """The rules agree with BSIChecker after 1 to 4 random changes."""
    rng = random.Random(seed)  # noqa: S311
    changes = rng.randint(1, 4)

    def edit(graph: Graph) -> None:
        if seed % 2:
            _add_second(graph)
        for _ in range(changes):
            _mutate(graph, rng)

    _compare(_write(tmp_path, edit))
