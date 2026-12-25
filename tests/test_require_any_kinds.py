# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Tests of ``require_any`` with probes about several kinds of component."""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

import pytest

from ntia_conformance_checker import RuleBasedChecker
from ntia_conformance_checker.spec import SpecKind

from .test_spdx3_probe_extensions import (
    INTENDED,
    MODEL_COMMENT,
    MODEL_NAME,
    NOT_FOUND,
    _any,
)
from .test_spdx3_probes import (
    APPLICATION,
    BASE,
    NO_PACKAGE,
    RULE_ID,
    _add,
    _check,
    _drop,
    _failing,
    _link,
    _set,
    _spec,
)

if TYPE_CHECKING:
    from pathlib import Path

    from .test_spdx3_probes import Edit

SYSTEM_COMMENT = MODEL_COMMENT.replace("ai_model", "system")
SYSTEM_VERSION = "property kind: system, properties: [software_packageVersion]"
SYSTEM_OR_MODEL = _any(SYSTEM_COMMENT, MODEL_COMMENT)
_MODEL = {"name": "B", "software_primaryPurpose": "model"}
_TWO_MODELS = [
    _add("ai_AIPackage", "other", **_MODEL),
    _link("app", "contains", "other"),
]
_dataset_root = _set("sbom", rootElement=[BASE + "dataset"])
_two_systems = _set("sbom", rootElement=[BASE + "app", BASE + "dataset"])


@pytest.mark.parametrize(
    ("params", "edits", "outcome", "failing"),
    [
        (SYSTEM_OR_MODEL, [], "missing", ["app", "model"]),
        (SYSTEM_OR_MODEL, [_set("app", comment="x")], "present", []),
        (SYSTEM_OR_MODEL, [_set("model", comment="x")], "present", []),
        (SYSTEM_OR_MODEL, [_set("dataset", comment="x")], "missing", ["app", "model"]),
        # One of two models, or of two systems, does not pass for the other
        (
            SYSTEM_OR_MODEL,
            [*_TWO_MODELS, _set("model", comment="x")],
            "missing",
            ["app", "other"],
        ),
        (
            SYSTEM_OR_MODEL,
            [*_TWO_MODELS, *(_set(m, comment="x") for m in ("model", "other"))],
            "present",
            [],
        ),
        (
            SYSTEM_OR_MODEL,
            [_two_systems, _set("app", comment="x")],
            "missing",
            ["dataset", "model"],
        ),
        # A model as the root is both: it is found once
        (
            SYSTEM_OR_MODEL,
            [_set("sbom", rootElement=[BASE + "model"])],
            "missing",
            ["model"],
        ),
        # A kind without a component does not pass for the other one
        (SYSTEM_OR_MODEL, APPLICATION, "missing", ["app"]),
        (
            _any(MODEL_COMMENT, INTENDED),
            [*APPLICATION, _set("test-dataset", dataset_intendedUse="x")],
            "missing",
            ["dataset"],
        ),
        (SYSTEM_OR_MODEL, NO_PACKAGE, *NOT_FOUND),
        (_any(MODEL_COMMENT, INTENDED), [_drop("rel-contains")], *NOT_FOUND),
        # Several probes about one of the kinds
        (_any(SYSTEM_COMMENT, MODEL_COMMENT, MODEL_NAME), [], "present", []),
        (
            _any(SYSTEM_COMMENT, SYSTEM_VERSION, MODEL_COMMENT),
            [_set("app", software_packageVersion="1")],
            "present",
            [],
        ),
    ],
)
def test_require_any_of_several_kinds(
    tmp_path: Path, params: str, edits: list[Edit], outcome: str, failing: list[str]
) -> None:
    """Every component of one of the kinds must pass; any of the kinds will do."""
    checker = _check(tmp_path, "any", params, *edits)
    assert checker.rule_results()[RULE_ID].outcome == outcome
    assert sorted(_failing(checker)) == sorted(failing)


def test_require_any_of_several_kinds_that_do_not_apply(tmp_path: Path) -> None:
    """Without a component of any of the kinds the rule is not applicable."""
    edits = [*APPLICATION, _drop("rel-trained"), _drop("rel-tested")]
    edits += [_drop("dataset"), _drop("test-dataset")]
    checker = _check(tmp_path, "any", _any(MODEL_COMMENT, INTENDED), *edits)
    assert checker.rule_results()[RULE_ID].outcome == "not-applicable"
    (entry,) = checker.output_json()["conformanceMessages"]
    assert entry["message"].endswith("that they are about: ai_model, dataset.")


def test_rule_that_a_model_meets_without_a_system(tmp_path: Path) -> None:
    """A rule about the system or the models is met by a model, so no report
    says that it could not be met without a system."""
    types = {"types": ("software_Package",), "not_types": ("dataset_DatasetPackage",)}
    edits = [_dataset_root, _link("dataset", "contains", "model")]
    file = _check(
        tmp_path, "any", SYSTEM_OR_MODEL, *edits, _set("model", comment="x")
    ).file
    spec = replace(
        _spec(tmp_path, "any", SYSTEM_OR_MODEL),
        kinds=(SpecKind(name="system", root=True, **types),),
    )
    checker = RuleBasedChecker(file, compliance=spec, sbom_spec="spdx3")
    assert checker.rule_results()[RULE_ID].outcome == "present"
    assert not checker.conformance_messages


def test_rule_about_a_system_that_is_left_out(tmp_path: Path) -> None:
    """Without a system to ask it of, and without a model, the rule is not
    checked, or missing if the spec requires a model."""
    types = {"types": ("software_Package",), "not_types": ("dataset_DatasetPackage",)}
    edits = [_dataset_root, *APPLICATION]
    file = _check(tmp_path, "any", SYSTEM_OR_MODEL, *edits).file
    spec = replace(
        _spec(tmp_path, "any", SYSTEM_OR_MODEL),
        kinds=(SpecKind(name="system", root=True, **types),),
    )
    for required, outcome in (((), "not-checked"), (("ai_model",), "missing")):
        checker = RuleBasedChecker(
            file, compliance=replace(spec, required_kinds=required), sbom_spec="spdx3"
        )
        assert checker.rule_results()[RULE_ID].outcome == outcome
        assert not checker.compliant
