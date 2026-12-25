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
    "COMP-001": "components_without_creators",
    "COMP-002": "components_without_names",
    "COMP-003": "components_without_versions",
    "COMP-004": "components_without_filenames",
    "COMP-005": "components_without_dependency_completeness",
    "COMP-006": "components_without_concluded_licenses",
    "COMP-007": "components_without_sha512_hashes",
    "COMP-010": "components_without_structured_prop",
    "COMP-011": "components_without_source_code_uris",
    "COMP-012": "components_without_deployable_uris",
    "COMP-013": "components_without_unique_identifiers",
    "COMP-014": "components_without_original_licenses",
    "COMP-015": "components_without_effective_licenses",
    "COMP-016": "components_without_source_code_hashes",
    "COMP-017": "components_without_security_txt",
    "COMP-018": "components_without_bom_references",
}
NOT_CHECKED = {"FMT-002", "COMP-008", "COMP-009"}
REQUIRED = {
    "FMT-001",
    *(f"COMP-{number:03}" for number in (1, 2, 3, 4, 5, 6, 7, 10)),
}
# The rules about a component that has a file, and those about a file that the SBOM
# defines
OF_DEFINED_FILE = {"COMP-007", "COMP-010", "COMP-012"}
OF_FILE = {"COMP-004", *OF_DEFINED_FILE}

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
    assert _logical(old) == _logical(new)
    # The verdict of BSIChecker on what these rules are about, with the exceptions. A
    # document with validation messages is never conformant (exception X3).
    met = bool(old.doc) and not (missing & REQUIRED or old.has_unknown_pointers)
    assert new.compliant is (met and not old.validation_messages)
    return missing


def _logical(checker: BSIChecker | RuleBasedChecker) -> list[str]:
    """Get the advisory on the components that are read as logical."""
    texts = [m.validation_message for m in checker.conformance_messages]
    return [text for text in texts if "logical components" in text]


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


def _identifier(type_: str, text: str = "x", name: str = "package-01") -> Edit:
    """Set the external identifier of an element."""
    value = {"type": "ExternalIdentifier", "externalIdentifierType": type_}
    return _set(name, externalIdentifier=[{**value, "identifier": text}])


def _creator(type_: str, text: str, agent: str = "Organization") -> Edit:
    """Set the creator of the package to an agent with an external identifier."""
    return _all(
        _add(agent, "agent"),
        _identifier(type_, text, "agent"),
        _set("package-01", originatedBy=[BASE + "agent"]),
    )


def _depends(ident: str, **properties: Any) -> Edit:
    """Add a relationship of the package to a component that is not defined."""
    ends = {"from": BASE + "package-01", "to": [BASE + "ghost"]}
    return _add("Relationship", ident, **{**ends, **properties})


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


def _inside(relationship: str, end: str, name: str) -> Edit:
    """Move an element to an end of a relationship."""

    def edit(graph: Graph) -> None:
        element = _get(graph, name)
        graph.remove(element)
        _get(graph, relationship)[end] = [element] if end == "to" else element

    return edit


def _add_second(graph: Graph) -> None:
    """Add a root component that states only its name."""
    _add("software_Package", "package-02", name="second")(graph)
    _set("sbom-01", rootElement=[BASE + "package-01", BASE + "package-02"])(graph)


def _files(*names: str) -> Edit:
    """Link the package to files with these names, and with nothing else."""
    return _all(
        *(_add("software_File", f"f{i}", name=name) for i, name in enumerate(names)),
        _set("rel-01", to=[f"{BASE}f{i}" for i, _ in enumerate(names)]),
    )


DEPENDENCY = "rel-dependency-01"
NONE = "https://spdx.org/rdf/3.0.1/terms/Core/NoneElement"
NO_ASSERTION = "https://spdx.org/rdf/3.0.1/terms/Core/NoAssertionElement"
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
    "second component": (_add_second, FIELDS - {"COMP-002"} - OF_FILE),
    "no component": (_drop("package-01"), set(FIELDS)),
    "floating component": (_add("software_Package", "package-02"), set()),
    **{
        f"creator {case}": (_creator(*case), set() if passes else {"COMP-001"})
        for case, passes in {
            ("email", "a@example.com"): True,
            ("email", "@", "Person"): True,
            ("email", "https://example.com"): False,
            ("urlScheme", "http://example.com", "Person"): True,
            ("urlScheme", "HTTPS://example.com"): False,
            ("urlScheme", " https://example.com"): False,
            ("other", "https://example.com"): True,
            ("other", "example.com"): False,
            ("securityOther", "https://example.com"): True,
            ("gitoid", "https://example.com"): False,
            ("email", "a@example.com", "SoftwareAgent"): False,
            ("email", "a@example.com", "Agent"): False,
        }.items()
    },
    **{
        f"filename {name}": (_set("file-01", name=name), set())
        for name in ("NoAssertionElement", NO_ASSERTION, "NOASSERTION", "NONE")
    },
    # An element that is written inside a relationship
    "license inside": (_inside("rel-02", "to", "license-01"), set()),
    "file inside": (_inside("rel-01", "to", "file-01"), set()),
    "source inside": (_inside("rel-04", "from", "source-01"), set()),
    "SBOM inside": (
        _all(
            _add("software_Sbom", "sbom-02"),
            _ref("sbom-02", "buildMeta", "urn:x"),
            _inside("rel-06", "from", "sbom-02"),
        ),
        set(),
    ),
    "no creator": (_set("package-01", originatedBy=None), {"COMP-001"}),
    "undefined creator": (_drop("person-01"), {"COMP-001"}),
    "supplier is no creator": (
        _set("package-01", originatedBy=None, suppliedBy=BASE + "person-01"),
        {"COMP-001"},
    ),
    "one of two creators": (
        _all(
            _add("Person", "agent"),
            _set("package-01", originatedBy=[BASE + "agent", BASE + "person-01"]),
        ),
        set(),
    ),
    "no dependency": (_drop(DEPENDENCY), {"COMP-005"}),
    "no completeness": (_set(DEPENDENCY, completeness=None), {"COMP-005"}),
    "dependency of another type": (
        _set(DEPENDENCY, relationshipType="hasStaticLink"),
        {"COMP-005"},
    ),
    "completeness no assertion": (_set(DEPENDENCY, completeness="noAssertion"), set()),
    "contains": (
        _set(DEPENDENCY, relationshipType="contains", completeness="incomplete"),
        set(),
    ),
    "one of two without completeness": (
        _depends("rel-2", relationshipType="contains", to=[BASE + "file-01"]),
        {"COMP-005"},
    ),
    **{
        f"to {to}": (_all(_set(DEPENDENCY, to=to), _set("rel-05", to=to)), set())
        for to in (list[str](), [NO_ASSERTION], [BASE + "package-01"], [BASE + "ghost"])
    },
    "no effective license": (_drop("rel-05"), {"COMP-015"}),
    "no comment": (_set("rel-05", comment=None), {"COMP-015"}),
    "another comment": (_set("rel-05", comment="hasEffective"), {"COMP-015"}),
    "comment on another type": (
        _set("rel-05", relationshipType="hasConcludedLicense"),
        {"COMP-015"},
    ),
    "another relationship of type other": (
        _depends("rel-2", relationshipType="other", comment="x"),
        set(),
    ),
    "no filename": (_set("file-01", name=None), {"COMP-004"}),
    "blank filename": (_set("file-01", name=" "), {"COMP-004"}),
    "filename NOASSERTION": (_set("file-01", name="NOASSERTION"), set()),
    "path as filename": (_set("file-01", name="/usr/bin/x"), set()),
    "one of two files": (_files("", "x"), OF_DEFINED_FILE),
    "file of a floating component": (
        _all(_add("software_Package", "p"), _set("rel-01", **{"from": BASE + "p"})),
        set(),
    ),
    "link in the other direction": (
        _set("rel-01", **{"from": BASE + "file-01", "to": [BASE + "package-01"]}),
        set(),
    ),
    **{
        f"file {to}": (_set("rel-01", to=to), missing)
        for to, missing in (
            (list[str](), set[str]()),
            ([NONE], set()),
            ([NONE, BASE + "ghost"], {"COMP-004"}),
            ([NONE, BASE + "file-01"], set()),
            ([NO_ASSERTION], {"COMP-004"}),
            ([BASE + "ghost"], {"COMP-004"}),
            ([BASE + "package-01"], {"COMP-004"}),
            ([BASE + "license-01"], {"COMP-004"}),
        )
    },
    **{
        f"no file, {key} {purpose}": (
            _all(_drop("rel-01"), _set("package-01", **{key: value})),
            {"COMP-004"} if purpose in ("executable", "archive") else set(),
        )
        for purpose in ("executable", "archive", "container", "file")
        for key, value in (
            ("software_primaryPurpose", purpose),
            ("software_additionalPurpose", ["data", purpose]),
        )
    },
    "no hash": (_set("file-01", verifiedUsing=None), {"COMP-007"}),
    "sha256": (_hash("file-01", "sha256", "a" * 64), {"COMP-007"}),
    "hash of the package": (
        _all(
            _set("file-01", verifiedUsing=None),
            _hash("package-01", "sha512", "a" * 128),
        ),
        {"COMP-007"},
    ),
    "no purpose": (
        _set("file-01", software_additionalPurpose=None),
        {"COMP-010"},
    ),
    "container as primary purpose": (
        _set(
            "file-01",
            software_primaryPurpose="container",
            software_additionalPurpose=["archive"],
        ),
        {"COMP-010"},
    ),
    "firmware": (_set("file-01", software_additionalPurpose=["firmware"]), set()),
    "deployable, another type": (
        _ref("file-01", "sourceArtifact", "urn:x"),
        {"COMP-012"},
    ),
    "download location": (
        _all(
            _set("file-01", externalRef=None),
            _set("package-01", software_downloadLocation="https://example.com/x"),
        ),
        {"COMP-012"},
    ),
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
# identifies or locates nothing does not count. Exception X4: the comment of an effective
# license is the text of Table 12, and no more. Exception X5: a component is no
# evidence for itself.
EXCEPTIONS: dict[str, tuple[Edit, set[str]]] = {
    "X1 source": (_hash("source-01", "sha512", "not a hash!"), {"COMP-016"}),
    "X1 file": (_hash("file-01", "sha512", "not a hash!"), {"COMP-007"}),
    "X2 binaryArtifact, no locator": (_ref("file-01", "binaryArtifact"), {"COMP-012"}),
    "X2 binaryArtifact, locator NONE": (
        _ref("file-01", "binaryArtifact", "NONE"),
        {"COMP-012"},
    ),
    "X2 source, locator NONE": (
        _ref("source-01", "sourceArtifact", "NONE"),
        {"COMP-011"},
    ),
    "X4": (
        _set("rel-05", comment="hasEffectiveLicense: MIT"),
        {"COMP-015"},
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
    """Only an exception about a required field affects the verdict."""
    edit, rules = EXCEPTIONS[case]
    path = _write(tmp_path, edit)
    assert _compare(path, *rules) == rules
    checker = RuleBasedChecker(str(path), compliance=SPEC, sbom_spec="spdx3")
    assert checker.compliant is not bool(rules & REQUIRED)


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
    """Remove an object or a property, point a relationship elsewhere, or change
    its type, the external identifier of an object or the purpose of an artifact."""
    obj = rng.choice(graph)
    ids = [o["spdxId"] for o in graph if "spdxId" in o]
    actions = ["object", "property", "blank", "to", "from", "kind", "file", "file"]
    action = rng.choice(actions)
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
    elif action == "kind" and "relationshipType" in obj:
        types = ["contains", "dependsOn", "other", "hasDistributionArtifact"]
        obj["relationshipType"] = rng.choice(types)
    elif action == "kind" and "externalIdentifier" in obj:
        type_ = rng.choice(["email", "urlScheme", "other", "securityOther", "gitoid"])
        text = rng.choice(["a@example.com", "https://example.com", "x"])
        _identifier(type_, text, obj["spdxId"][len(BASE) :])(graph)
    elif action == "file":
        _mutate_file(graph, rng)


def _mutate_file(graph: Graph, rng: random.Random) -> None:
    """Link a package to a file, to none or to one that is not defined; or change
    the purpose of an artifact or what a file states."""
    packages, files = (
        [o for o in graph if o["type"] == f"software_{name}"]
        for name in ("Package", "File")
    )
    action = rng.choice(["link", "primary", "additional", "hash", "ref"])
    if action == "link" and packages:
        ends = [NONE, BASE + "ghost", *(o["spdxId"] for o in files)]
        _add(
            "Relationship",
            f"link-{len(graph)}",
            relationshipType="hasDistributionArtifact",
            to=rng.sample(ends, rng.randint(1, 2)),
            **{"from": rng.choice(packages)["spdxId"]},
        )(graph)
    elif action in ("primary", "additional") and (packages or files):
        purpose = rng.choice(["archive", "executable", "firmware", "file"])
        value = purpose if action == "primary" else [purpose]
        rng.choice(packages + files)[f"software_{action}Purpose"] = value
    elif action == "hash" and files:
        algorithm = rng.choice(["sha512", "sha256"])
        _hash(rng.choice(files)["spdxId"][len(BASE) :], algorithm, "a" * 128)(graph)
    elif action == "ref" and files:
        type_ = rng.choice(["binaryArtifact", "sourceArtifact"])
        _ref(rng.choice(files)["spdxId"][len(BASE) :], type_, "urn:x")(graph)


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
