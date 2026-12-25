# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Tests of ``require_any`` with probes about several kinds of component."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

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
