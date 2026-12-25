# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Tests of the G7 SBOM for AI rules (rules/g7ai.yaml)."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from ntia_conformance_checker import RuleBasedChecker, SbomChecker, main
from ntia_conformance_checker.registry import get_spec

DATA = Path(__file__).parent / "data"
CONFORMANT = DATA / "spdx3" / "g7ai" / "conformant.json"
SPDX2 = DATA / "no_elements_missing" / "SPDXJSONExample-v2.3.spdx.json"
BASE = "https://spdx.org/spdxdocs/g7ai-tests/"
PREFIX = "BOM-G7AI2026-"

Graph = list[dict[str, Any]]
Edit = Callable[[Graph], None]


def _check(path: Path, sbom_spec: str = "spdx3") -> RuleBasedChecker:
    """Check an SBOM through the factory."""
    checker = SbomChecker(str(path), compliance="g7ai", sbom_spec=sbom_spec)
    assert isinstance(checker, RuleBasedChecker)
    return checker


def _rules(checker: RuleBasedChecker, outcome: str) -> set[str]:
    """Get the rules with an outcome, without the prefix of their ids."""
    results = checker.rule_results().items()
    return {k.removeprefix(PREFIX) for k, v in results if v.outcome == outcome}


def _edited(tmp_path: Path, *edits: Edit) -> RuleBasedChecker:
    """Check a copy of the conformant SBOM with a changed graph."""
    document = json.loads(CONFORMANT.read_text(encoding="utf-8"))
    for edit in edits:
        edit(document["@graph"])
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    checker = _check(path)
    assert not checker.parsing_errors and not checker.validation_messages
    return checker


def _set(element_name: str, **properties: Any) -> Edit:
    """Set properties of an element; None removes one."""

    def edit(graph: Graph) -> None:
        element = next(e for e in graph if e.get("spdxId") == BASE + element_name)
        for key, value in properties.items():
            element.pop(key, None)
            if value is not None:
                element[key] = value

    return edit


def _add(kind: str, ident: str, /, **properties: Any) -> Edit:
    """Add an element; ``source`` and ``to`` are the ends of a relationship."""
    if "source" in properties:
        properties["from"] = BASE + properties.pop("source")
        properties["to"] = [BASE + to for to in properties["to"]]

    def edit(graph: Graph) -> None:
        graph.append(
            {
                "type": kind,
                "spdxId": BASE + ident,
                "creationInfo": "_:g7ai-creationinfo",
                **properties,
            }
        )

    return edit


def _relate(source: str, relationship: str, *targets: str) -> Edit:
    """Add a relationship between elements."""
    name = f"Rel-{source}-{relationship}-added"
    return _add(
        "Relationship", name, relationshipType=relationship, source=source, to=targets
    )


def _remove(*names: str) -> Edit:
    """Remove elements, and the relationships that have one as an end."""
    ids = {BASE + name for name in names}

    def edit(graph: Graph) -> None:
        for e in graph:
            if "to" in e:
                e["to"] = [to for to in e["to"] if to not in ids]
        graph[:] = [
            e
            for e in graph
            if e.get("spdxId") not in ids
            and e.get("from") not in ids
            and e.get("to") != []
        ]

    return edit


def _ref(kind: str, value: str = "https://example.com/x") -> dict[str, Any]:
    """Make an external reference, or an external identifier of a type."""
    if kind.startswith("id:"):
        kind = kind.removeprefix("id:")
        return {
            "type": "ExternalIdentifier",
            "externalIdentifierType": kind,
            "identifier": value,
        }
    return {"type": "ExternalRef", "externalRefType": kind, "locator": [value]}


def _file(name: str, **properties: Any) -> Edit:
    """Add a file."""
    return _add("software_File", name, name=name, **properties)


_HASH = [{"type": "Hash", "algorithm": "sha256", "hashValue": "ab" * 32}]
# Not a Hash, with the same properties (SPDX 3.0.1 Core/Classes/Hash and
# Core/Classes/PackageVerificationCode).
_CODE = [
    {"type": "PackageVerificationCode", "algorithm": "sha1", "hashValue": "aa" * 20}
]
_CONTENT_ID = {
    "type": "software_ContentIdentifier",
    "software_contentIdentifierType": "gitoid",
    "software_contentIdentifierValue": "gitoid:blob:sha256:" + "ab" * 32,
}
_CONTAINS = "Rel-system-contains"
_MODEL_DESCRIPTION = (
    _set("Model1", description=None, ai_limitation=None, ai_domain=None),
    _remove("Rel-model-descendantOf", "Rel-model-dependsOn"),
)
_DATASET_PROVENANCE = (
    _set(
        "Dataset1",
        dataset_sensor=None,
        dataset_dataCollectionProcess=None,
        dataset_dataPreprocessing=None,
        originatedBy=None,
    ),
)
_NO_ROLE = (_set("Dataset1", dataset_intendedUse=None), _remove("Rel-model-trainedOn"))
_no_tool = _remove("Rel-dataset-usesTool")
_no_model_license = _remove("Rel-model-license")
_no_purl = _set("Dataset1", software_packageUrl=None)
_no_infra = _remove("Rel-system-runtime", "Rel-system-hardware")
_POLICY = _ref("securityPolicy")
_ADVISORY = _ref("securityAdvisory")
_no_security_refs = _set("System1", externalRef=None)

# The evidence of each checked rule, removed or made weaker: edits, and the
# rules that are then missing. A roll-up is missing with its last sub-rule.
_MISSING: dict[str, tuple[tuple[Edit, ...], str]] = {
    "author without name": ((_set("Person1", name=None),), "MD-001"),
    "tool without name": ((_set("Tool1", name=None),), "MD-006"),
    "SBOM without type": ((_set("SBOM1", software_sbomType=None),), "MD-008"),
    "system has an optional component only": (
        (_set(_CONTAINS, relationshipType="hasOptionalComponent"), _no_infra),
        "MD-010 INF-001 INF-002",
    ),
    "system without name": ((_set("System1", name=None),), "SLP-001"),
    "system depends on its parts": (
        (_set(_CONTAINS, relationshipType="dependsOn"),),
        "SLP-002",
    ),
    "system contains a file only": (
        (
            _file("Readme"),
            _set(_CONTAINS, to=[BASE + "Readme"]),
            _relate("System1", "dependsOn", "Model1", "Dataset1"),
        ),
        "SLP-002",
    ),
    "system without producer": ((_set("System1", originatedBy=None),), "SLP-003"),
    "producer without name": (
        (_set("Org1", name=None),),
        "SLP-003 MDL-005 DP-006.5",
    ),
    "system without version": (
        (_set("System1", software_packageVersion=None),),
        "SLP-004",
    ),
    "system without time": ((_set("System1", releaseTime=None),), "SLP-005"),
    "system without domain": ((_set("System1", ai_domain=None),), "SLP-009"),
    "system is not an AI package": (
        (_set("System1", type="software_Package", ai_domain=None),),
        "SLP-009",
    ),
    "model without name": ((_set("Model1", name=None),), "MDL-001"),
    "model without identifier": (
        (_set("Model1", software_packageUrl=None),),
        "MDL-002",
    ),
    "model with a CVE as identifier": (
        (
            _set(
                "Model1",
                software_packageUrl=None,
                externalIdentifier=[_ref("id:cve", "CVE-2026-0001")],
            ),
        ),
        "MDL-002",
    ),
    "model without version": (
        (_set("Model1", software_packageVersion=None),),
        "MDL-003",
    ),
    "model without time": ((_set("Model1", releaseTime=None),), "MDL-004"),
    "model without producer": ((_set("Model1", originatedBy=None),), "MDL-005"),
    "model without any description": (
        _MODEL_DESCRIPTION,
        "MDL-006 MDL-006.2 MDL-006.3 MDL-006.4 MDL-006.5",
    ),
    "model with the parts of a description only": (
        (_set("Model1", description=None),),
        "MDL-006",
    ),
    "model without limitation": ((_set("Model1", ai_limitation=None),), "MDL-006.2"),
    "model without lineage": ((_remove("Rel-model-descendantOf"),), "MDL-006.3"),
    "model without domain": ((_set("Model1", ai_domain=None),), "MDL-006.4"),
    "model without dependency": ((_remove("Rel-model-dependsOn"),), "MDL-006.5"),
    "model without hash": ((_set("Model1", verifiedUsing=None),), "MDL-007 MDL-008"),
    "model with a package verification code": (
        (_set("Model1", verifiedUsing=_CODE),),
        "MDL-007 MDL-008",
    ),
    "model without type": (
        (_set("Model1", ai_typeOfModel=None),),
        "MDL-009.1 MDL-011.1",
    ),
    "model without hyperparameter": (
        (_set("Model1", ai_hyperparameter=None),),
        "MDL-009.4",
    ),
    "hyperparameter without value": (
        (
            _set(
                "Model1",
                ai_hyperparameter=[{"type": "DictionaryEntry", "key": "layers"}],
            ),
        ),
        "MDL-009.4",
    ),
    "model without properties": (
        (_set("Model1", ai_typeOfModel=None, ai_hyperparameter=None),),
        "MDL-009 MDL-009.1 MDL-009.4 MDL-011.1",
    ),
    "model without training information": (
        (_set("Model1", ai_informationAboutTraining=None),),
        "MDL-011",
    ),
    "model without license": ((_no_model_license,), "MDL-012"),
    "model with a license of no assertion": (
        (_set("MIT", simplelicensing_licenseExpression="NOASSERTION"),),
        "MDL-012",
    ),
    "model without external reference": (
        (_set("Model1", externalRef=None),),
        "MDL-013",
    ),
    "external reference without locator": (
        (
            _set(
                "Model1",
                externalRef=[{"type": "ExternalRef", "externalRefType": "other"}],
            ),
        ),
        "MDL-013",
    ),
    "dataset without name": ((_set("Dataset1", name=None),), "DP-001"),
    "dataset without description": (
        (_set("Dataset1", description=None),),
        "DP-002",
    ),
    "dataset without role": (_NO_ROLE, "DP-002.1"),
    "dataset without availability": (
        (_set("Dataset1", dataset_datasetAvailability=None),),
        "DP-002.2",
    ),
    "dataset without confidentiality level": (
        (_set("Dataset1", dataset_confidentialityLevel=None),),
        "DP-002.3",
    ),
    "data file without content type": (
        (_set("DataFile1", contentType=None),),
        "DP-003.2",
    ),
    "dataset type of no assertion": (
        (_set("Dataset1", dataset_datasetType=["noAssertion"]),),
        "DP-003.3",
    ),
    "dataset without content": (
        (
            _set("DataFile1", contentType=None),
            _set("Dataset1", dataset_datasetType=["noAssertion"]),
        ),
        "DP-003 DP-003.2 DP-003.3",
    ),
    "dataset without identifier": ((_no_purl,), "DP-004"),
    "dataset with another kind of identifier": (
        (_no_purl, _set("Dataset1", externalIdentifier=[_ref("id:other", "ds-1")])),
        "DP-004",
    ),
    "dataset with a download location": (
        (_no_purl, _set("Dataset1", software_downloadLocation="https://example.com")),
        "DP-004",
    ),
    "dataset without hash": ((_set("Dataset1", verifiedUsing=None),), "DP-005"),
    "dataset with a package verification code": (
        (_set("Dataset1", verifiedUsing=_CODE),),
        "DP-005",
    ),
    "dataset without source": ((_set("Dataset1", dataset_sensor=None),), "DP-006.1"),
    "dataset derived from a model": (
        (
            _set("Dataset1", dataset_sensor=None),
            _relate("Dataset1", "descendantOf", "Model1"),
        ),
        "DP-006.1",
    ),
    "dataset without collection method": (
        (_set("Dataset1", dataset_dataCollectionProcess=None),),
        "DP-006.2",
    ),
    "dataset without preprocessing": (
        (_set("Dataset1", dataset_dataPreprocessing=None),),
        "DP-006.3",
    ),
    "dataset without creator": ((_set("Dataset1", originatedBy=None),), "DP-006.5"),
    "dataset without provenance": (
        _DATASET_PROVENANCE,
        "DP-006 DP-006.1 DP-006.2 DP-006.3 DP-006.5",
    ),
    "dataset without personal information": (
        (_set("Dataset1", dataset_hasSensitivePersonalInformation=None),),
        "DP-008 DP-008.1",
    ),
    "personal information of no assertion": (
        (_set("Dataset1", dataset_hasSensitivePersonalInformation="noAssertion"),),
        "DP-008 DP-008.1",
    ),
    # A level says who can see the data, not what type of data it is
    "confidentiality level is not sensitivity": (
        (
            _set(
                "Dataset1",
                dataset_hasSensitivePersonalInformation=None,
                dataset_confidentialityLevel="red",
            ),
        ),
        "DP-008 DP-008.1",
    ),
    "dataset without tool": ((_no_tool,), "DP-009"),
    "dataset that depends on a tool": (
        (_no_tool, _relate("Dataset1", "dependsOn", "LabelTool1")),
        "DP-009",
    ),
    "system without security policy": (
        (_set("System1", externalRef=[_ADVISORY]),),
        "SP-003",
    ),
    "system without vulnerability reference": (
        (_set("System1", externalRef=[_POLICY]),),
        "SP-004",
    ),
    "security references of the dataset only": (
        (_no_security_refs, _set("Dataset1", externalRef=[_POLICY, _ADVISORY])),
        "SP-003 SP-004",
    ),
    "other security references": (
        (_set("System1", externalRef=[_ref("securityOther"), _ref("documentation")]),),
        "SP-003 SP-004",
    ),
    "dataset without license": ((_remove("Rel-dataset-license"),), "DP-010"),
    "system without infrastructure software": (
        (_remove("Rel-system-runtime"),),
        "INF-001",
    ),
    "dependency of another scope": (
        (_set("Rel-system-runtime", scope="build"),),
        "INF-001",
    ),
    "system without hardware": ((_remove("Rel-system-hardware"),), "INF-002"),
    "hardware without purpose": (
        (_set("Device1", software_primaryPurpose=None),),
        "INF-002",
    ),
}


@pytest.fixture(name="blocking", scope="module")
def _blocking() -> set[str]:
    """The rules that affect the verdict, without the prefix of their ids."""
    spec = get_spec("g7ai")
    return {spec.rule_id(r).removeprefix(PREFIX) for r in spec.blocking_rules()}


@pytest.mark.parametrize(("edits", "rules"), _MISSING.values(), ids=_MISSING.keys())
def test_missing_evidence(
    tmp_path: Path, blocking: set[str], edits: tuple[Edit, ...], rules: str
) -> None:
    """Without its evidence a rule is missing, and no other rule is."""
    checker = _edited(tmp_path, *edits)
    missing = set(rules.split())
    assert _rules(checker, "missing") == missing
    assert checker.compliant == (not missing & blocking)


def test_every_checked_rule_has_a_missing_case(blocking: set[str]) -> None:
    """The table covers the checked rules but those that every SBOM passes."""
    covered = {rule for _, rules in _MISSING.values() for rule in rules.split()}
    checked = _rules(_check(CONFORMANT), "present")
    # specVersion and created are mandatory (SPDX 3.0.1 Core/Classes/CreationInfo).
    assert checked - covered == {"MD-004", "MD-009"}
    assert len(checked) == 54 and len(blocking) == 36


_BUILD = (
    _no_tool,
    _add("build_Build", "Build1", build_buildType="https://example.com/labeling"),
    _relate("Build1", "hasOutput", "Dataset1"),
)
_model_license_ref = _set(
    "Model1", externalRef=[_ref("documentation"), _ref("license")]
)

# Relationships between a vulnerability and System1 or Model1 (SP-004).
_vulnerability = _add("security_Vulnerability", "Vuln1", name="CVE-2026-0001")
_EXPLOIT = {
    "relationshipType": "hasAssessmentFor",
    "security_catalogType": "kev",
    "security_exploited": True,
    "security_locator": "https://example.com/kev",
}
_EPSS = {
    "relationshipType": "hasAssessmentFor",
    "security_probability": "0.1",
    "security_percentile": "0.2",
    "security_publishedTime": "2026-10-01T00:00:00Z",
}


def _assessed(kind: str, target: str, **properties: Any) -> tuple[Edit, ...]:
    """Replace the security references of the system by an assessment."""
    ends = {"source": "Vuln1", "to": [target]}
    assessment = _add(f"security_{kind}", "Assessment1", **ends, **properties)
    return (_no_security_refs, _vulnerability, assessment)


# The types of external identifier that the rows of DP-004 have.
_DATASET_ID_TYPES = ("swhid", "gitoid", "packageUrl", "cpe22", "cpe23", "swid")

# The relationships of MDL-006.5 but dependsOn, which the conformant SBOM has.
_DEPENDENCY_TYPES = (
    "hasStaticLink",
    "hasDynamicLink",
    "hasOptionalDependency",
    "hasProvidedDependency",
)

# The purposes of the rows of INF-001, and one that no row has.
_INFRASTRUCTURE_PURPOSES = {
    "container": "present",
    "operatingSystem": "present",
    "framework": "present",
    "library": "present",
    "platform": "present",
    "firmware": "present",
    "application": "missing",
}

# Other evidence that the rows of a rule accept: edits, rules, outcome.
_ALTERNATIVES: dict[str, tuple[tuple[Edit, ...], str, str]] = {
    "version stated as unknown": (
        (_set("System1", software_packageVersion="NOASSERTION"),),
        "SLP-004",
        "present",
    ),
    "system built": (
        (_set("System1", releaseTime=None, builtTime="2026-09-01T00:00:00Z"),),
        "SLP-005",
        "present",
    ),
    "system derived from another": (
        (
            _set(_CONTAINS, relationshipType="hasOptionalComponent"),
            _no_infra,
            _relate("System1", "descendantOf", "Lib1"),
        ),
        "MD-010",
        "present",
    ),
    "system that contains a package": ((_no_infra,), "MD-010", "present"),
    "system that contains a file": (
        (_file("Readme"), _set(_CONTAINS, to=[BASE + "Readme"]), _no_infra),
        "MD-010",
        "missing",
    ),
    "model with a content identifier": (
        (
            _set(
                "Model1",
                software_packageUrl=None,
                software_contentIdentifier=[_CONTENT_ID],
            ),
        ),
        "MDL-002",
        "present",
    ),
    **{
        f"model with a coordinate in {registry}": (
            (
                _set(
                    "Model1",
                    software_packageUrl=None,
                    externalRef=[_ref(registry, "example/model@1.0")],
                ),
            ),
            "MDL-002",
            "present",
        )
        for registry in ("bower", "mavenCentral", "npm", "nuget")
    },
    **{
        f"model with a hash of {algorithm}": (
            (_set("Model1", verifiedUsing=[{**_HASH[0], "algorithm": algorithm}]),),
            "MDL-007 MDL-008",
            "missing",
        )
        for algorithm in ("adler32", "crystalsDilithium", "crystalsKyber", "falcon")
    },
    "model built": (
        (_set("Model1", releaseTime=None, builtTime="2026-09-01T00:00:00Z"),),
        "MDL-004",
        "present",
    ),
    "model with a URL as identifier": (
        (
            _set(
                "Model1",
                software_packageUrl=None,
                externalIdentifier=[_ref("id:urlScheme")],
            ),
        ),
        "MDL-002",
        "missing",
    ),
    "limitation as description": (
        (
            _set("Model1", description=None, ai_domain=None),
            _remove("Rel-model-descendantOf", "Rel-model-dependsOn"),
        ),
        "MDL-006",
        "missing",
    ),
    "domain as description": (
        (*_MODEL_DESCRIPTION, _set("Model1", ai_domain=["computer-vision"])),
        "MDL-006",
        "missing",
    ),
    "dependency as description": (
        (*_MODEL_DESCRIPTION, _relate("Model1", "dependsOn", "Lib1")),
        "MDL-006",
        "missing",
    ),
    "lineage as description": (
        (*_MODEL_DESCRIPTION, _relate("Model1", "descendantOf", "Lib1")),
        "MDL-006",
        "missing",
    ),
    "description without its parts": (
        (*_MODEL_DESCRIPTION, _set("Model1", description="A classifier.")),
        "MDL-006",
        "present",
    ),
    "derivative of the model": (
        (_remove("Rel-model-descendantOf"), _relate("Model1", "ancestorOf", "Lib1")),
        "MDL-006.3",
        "present",
    ),
    "ancestor of the model": (
        (_remove("Rel-model-descendantOf"), _relate("Lib1", "ancestorOf", "Model1")),
        "MDL-006.3",
        "present",
    ),
    **{
        f"model with {relationship}": (
            (_remove("Rel-model-dependsOn"), _relate("Model1", relationship, "Lib1")),
            "MDL-006.5",
            "present",
        )
        for relationship in _DEPENDENCY_TYPES
    },
    **{
        f"hash of a file that the model {relationship}": (
            (
                _set("Model1", verifiedUsing=None),
                _file("Weights", verifiedUsing=_HASH),
                _relate("Model1", relationship, "Weights"),
            ),
            "MDL-007 MDL-008",
            "present",
        )
        for relationship in ("hasDistributionArtifact", "contains", "hasDataFile")
    },
    **{
        f"hash of a package that {element} {relationship}": (
            (
                *(_set(name, verifiedUsing=None) for name in (element, "DataFile1")),
                _add("software_Package", "Part", name="Part", verifiedUsing=_HASH),
                _relate(element, relationship, "Part"),
            ),
            rules,
            outcome,
        )
        for element, rules in (("Model1", "MDL-007 MDL-008"), ("Dataset1", "DP-005"))
        for relationship, outcome in (
            ("contains", "missing"),
            ("hasDistributionArtifact", "present"),
        )
    },
    **{
        f"verification code of a file that {element} contains": (
            (
                *(_set(name, verifiedUsing=None) for name in (element, "DataFile1")),
                _file("Archive", verifiedUsing=_CODE),
                _relate(element, "contains", "Archive"),
            ),
            rules,
            "missing",
        )
        for element, rules in (("Model1", "MDL-007 MDL-008"), ("Dataset1", "DP-005"))
    },
    "verification code of the model file": (
        (
            _set("Model1", verifiedUsing=None),
            _file("Weights", verifiedUsing=_CODE),
            _relate("Model1", "hasDataFile", "Weights"),
        ),
        "MDL-007 MDL-008",
        "missing",
    ),
    "link to the model license": (
        (_no_model_license, _model_license_ref),
        "MDL-012",
        "present",
    ),
    "concluded license": (
        (_no_model_license, _relate("Model1", "hasConcludedLicense", "MIT")),
        "MDL-012",
        "present",
    ),
    "description without intended use": (
        (_set("Dataset1", dataset_intendedUse=None),),
        "DP-002",
        "present",
    ),
    "training as role": (
        (_set("Dataset1", dataset_intendedUse=None),),
        "DP-002.1",
        "present",
    ),
    "testing as role": (
        (*_NO_ROLE, _relate("Model1", "testedOn", "Dataset1")),
        "DP-002.1",
        "present",
    ),
    **{
        f"dataset with a {kind} as identifier": (
            (
                _no_purl,
                _set(
                    "Dataset1",
                    externalIdentifier=[_ref(f"id:{kind}", "pkg:generic/data@1")],
                ),
            ),
            "DP-004",
            "present",
        )
        for kind in _DATASET_ID_TYPES
    },
    "dataset with a content identifier": (
        (_no_purl, _set("Dataset1", software_contentIdentifier=[_CONTENT_ID])),
        "DP-004",
        "present",
    ),
    "dataset with a URL as identifier": (
        (_no_purl, _set("Dataset1", externalIdentifier=[_ref("id:urlScheme")])),
        "DP-004",
        "present",
    ),
    "hash of the data file": (
        (_set("Dataset1", verifiedUsing=None), _set("DataFile1", verifiedUsing=_HASH)),
        "DP-005",
        "present",
    ),
    **{
        f"hash of a file that the dataset {relationship}": (
            (
                _set("Dataset1", verifiedUsing=None),
                _file("Archive", verifiedUsing=_HASH),
                _relate("Dataset1", relationship, "Archive"),
            ),
            "DP-005",
            "present",
        )
        for relationship in ("hasDistributionArtifact", "hasDataFile")
    },
    "verification code of the data file": (
        (
            _set("Dataset1", verifiedUsing=None),
            _file("Archive", verifiedUsing=_CODE),
            _relate("Dataset1", "hasDataFile", "Archive"),
        ),
        "DP-005",
        "missing",
    ),
    "dataset derived from a dataset": (
        (
            _set("Dataset1", dataset_sensor=None),
            _no_tool,
            _add(
                "dataset_DatasetPackage",
                "Dataset2",
                name="Raw",
                dataset_datasetType=["image"],
            ),
            _relate("Dataset1", "descendantOf", "Dataset2"),
        ),
        "DP-006.1 DP-009",
        "present",
    ),
    "preprocessing stated by the model": (
        (
            _set("Dataset1", dataset_dataPreprocessing=None),
            _set("Model1", ai_modelDataPreprocessing=["normalized"]),
        ),
        "DP-006.3",
        "present",
    ),
    "one part of provenance": (
        (_set("Dataset1", dataset_sensor=None, originatedBy=None),),
        "DP-006",
        "present",
    ),
    "dataset derived from another element": (
        (_no_tool, _relate("Dataset1", "descendantOf", "Lib1")),
        "DP-009",
        "missing",
    ),
    **{
        f"{source} uses {target}": (
            (*_BUILD, _relate(source, "usesTool", target)),
            "DP-009",
            outcome,
        )
        for source in ("Dataset1", "Build1")
        for target, outcome in (
            ("LabelTool1", "present"),
            ("Tool1", "present"),
            ("Org1", "missing"),
            ("MIT", "missing"),
        )
    },
    "tool of a model that has the dataset as output": (
        (
            _no_tool,
            _relate("Model1", "hasOutput", "Dataset1"),
            _relate("Model1", "usesTool", "LabelTool1"),
        ),
        "DP-009",
        "missing",
    ),
    "build of the dataset without tool": (_BUILD, "DP-009", "missing"),
    "link to the dataset license": (
        (
            _remove("Rel-dataset-license"),
            _set("Dataset1", externalRef=[_ref("license")]),
        ),
        "DP-010",
        "present",
    ),
    "concluded license of the dataset": (
        (
            _remove("Rel-dataset-license"),
            _relate("Dataset1", "hasConcludedLicense", "CC-BY-4.0"),
        ),
        "DP-010",
        "present",
    ),
    **{
        f"system that depends on a package with purpose {purpose}": (
            (
                _set(
                    "Rel-system-runtime",
                    type="Relationship",
                    scope=None,
                    to=[BASE + "Lib1"],
                ),
                _set("Lib1", software_primaryPurpose=purpose),
            ),
            "INF-001",
            outcome,
        )
        for purpose, outcome in _INFRASTRUCTURE_PURPOSES.items()
    },
    "security policy of the model": (
        (_no_security_refs, _set("Model1", externalRef=[_POLICY])),
        "SP-003",
        "present",
    ),
    **{
        f"{ref['externalRefType']} of {element} is no evidence for {rule}": (
            (_no_security_refs, _set(element, externalRef=[ref])),
            rule,
            "missing",
        )
        for ref, rule in ((_ADVISORY, "SP-003"), (_POLICY, "SP-004"))
        for element in ("System1", "Model1")
    },
    **{
        f"{kind} of {element}": (
            (_no_security_refs, _set(element, externalRef=[_ref(kind)])),
            "SP-004",
            "present",
        )
        for kind in (
            "securityAdvisory",
            "vulnerabilityExploitabilityAssessment",
            "vulnerabilityDisclosureReport",
        )
        for element in ("System1", "Model1")
    },
    **{
        f"entry of {element} in an exploit catalog": (
            _assessed("ExploitCatalogVulnAssessmentRelationship", element, **_EXPLOIT),
            "SP-004",
            outcome,
        )
        for element, outcome in (
            ("System1", "present"),
            ("Model1", "present"),
            ("Dataset1", "missing"),
        )
    },
    **{
        f"exploit probability of {element} without a catalog": (
            _assessed("EpssVulnAssessmentRelationship", element, **_EPSS),
            "SP-004",
            "missing",
        )
        for element in ("System1", "Model1")
    },
    "vulnerability without reference": (
        (
            _no_security_refs,
            _vulnerability,
            _relate("System1", "hasAssociatedVulnerability", "Vuln1"),
        ),
        "SP-004",
        "missing",
    ),
}


@pytest.mark.parametrize(
    ("edits", "rules", "outcome"), _ALTERNATIVES.values(), ids=_ALTERNATIVES.keys()
)
def test_alternative_evidence(
    tmp_path: Path, edits: tuple[Edit, ...], rules: str, outcome: str
) -> None:
    """A rule passes on each kind of evidence that shows what it asks for, and
    not on weaker evidence."""
    results = _edited(tmp_path, *edits).rule_results()
    assert {results[PREFIX + rule].outcome for rule in rules.split()} == {outcome}


def test_conformant() -> None:
    """The conformant SBOM has every checked element; the others are listed."""
    checker = _check(CONFORMANT)
    assert not checker.parsing_errors and not checker.validation_messages
    assert checker.compliant
    assert len(checker.rule_results()) == 83
    assert len(_rules(checker, "present")) == 54
    unchecked = _rules(checker, "not-checked")
    assert len(unchecked) == 29
    # Gap, informative, absence is no finding, no probe, roll-up without sub-rule
    assert {"MD-003", "SP-001", "DP-006.4", "MD-007", "MDL-010"} <= unchecked
    (message,) = [m.validation_message for m in checker.conformance_messages]
    assert message.startswith('Advisory: The G7 minimum elements "are not mandatory"')
    assert "Not checked (29 of 83 rules): SBOM version, " in message
    assert "not legal or regulatory conformance" in message


_software = _set("System1", type="software_Package", ai_domain=None)

# An SBOM without a kind of component: edits, the clusters whose checked rules
# are all missing, and a note of their findings.
_WITHOUT: dict[str, tuple[tuple[Edit, ...], str, str]] = {
    "no model": (
        (_remove("Model1"),),
        "MDL",
        "The SBOM has no component of kind 'ai_model'.",
    ),
    "no dataset": (
        (_remove("Dataset1"),),
        "DP",
        "The SBOM has no component of kind 'dataset'.",
    ),
    "no system": (
        (_set("SBOM1", rootElement=[BASE + "Org1"]),),
        "MD-010 SLP MDL DP INF SP",
        "No component is reachable from the SBOM root, so none was evaluated.",
    ),
    "software only": (
        (
            _remove("Model1", "Dataset1"),
            _software,
            _relate("System1", "contains", "Lib1"),
        ),
        "SLP-009 MDL DP",
        "The SBOM has no component of kind 'dataset'.",
    ),
}


@pytest.mark.parametrize(
    ("edits", "clusters", "note"), _WITHOUT.values(), ids=_WITHOUT.keys()
)
def test_sbom_without_a_kind_of_component(
    tmp_path: Path, edits: tuple[Edit, ...], clusters: str, note: str
) -> None:
    """Without a system, a model or a dataset, an SBOM is not conformant."""
    checker = _edited(tmp_path, *edits)
    results = checker.rule_results()
    missing = _rules(checker, "missing")
    checked = _rules(_check(CONFORMANT), "present")
    assert missing == {r for r in checked if r.startswith(tuple(clusters.split()))}
    assert not _rules(checker, "not-applicable")
    assert not checker.compliant
    notes = {f.note for r in missing for f in results[PREFIX + r].findings}
    assert note in notes


def test_spdx2_is_not_covered() -> None:
    """No rule applies to an SPDX 2 SBOM, so it is not conformant."""
    checker = _check(SPDX2, "spdx2")
    outcomes = {result.outcome for result in checker.rule_results().values()}
    assert outcomes == {"not-applicable", "not-checked"}
    assert not checker.compliant


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("print", "2026 G7 SBOM for AI Minimum Elements (partial; SPDX 3 only)"),
        ("print", "Not checked (29 of 83 rules): SBOM version, "),
        ("print", "The following advisories apply to this result:"),
        ("json", '"complianceStandard": "g7ai"'),
        ("html", ">Model description provided?</td>"),
        ("html", "Not checked (29 of 83 rules): SBOM version, "),
        ("sarif", '"complianceStandard": "g7ai"'),
    ],
)
def test_cli(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    output: str,
    expected: str,
) -> None:
    """``-c g7ai`` works with every report format, and lists what is not checked."""
    monkeypatch.setattr(
        sys, "argv", ["sbomcheck", str(CONFORMANT), "-c", "g7ai", "-r", output]
    )
    with pytest.raises(SystemExit) as exc:
        main.main()
    assert exc.value.code == 0
    assert expected in capsys.readouterr().out
