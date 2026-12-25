# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Tests for the names and types that a probe of SPDX 3 can ask for."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from spdx_python_model.bindings import v3_0_1 as spdx3

from ntia_conformance_checker.spdx3_utils import (
    get_spdx3_attribute_name,
    get_spdx3_concrete_classes,
    get_spdx3_property_names,
)

from .test_spdx3_probes import (
    BASE,
    _check,
    _failing,
    _set,
)

if TYPE_CHECKING:
    from pathlib import Path


def _hash(algorithm: str, value: str = "ab") -> dict[str, str]:
    return {"type": "Hash", "algorithm": algorithm, "hashValue": value}


def _code(algorithm: str, value: str = "ab") -> dict[str, str]:
    """A PackageVerificationCode, which has the same properties as a Hash."""
    return {**_hash(algorithm, value), "type": "PackageVerificationCode"}


@pytest.mark.parametrize(
    ("path", "entry", "passes"),
    [
        ("import", {}, True),
        ("import", {"externalSpdxId": " "}, False),
    ],
)
def test_import(tmp_path: Path, path: str, entry: dict[str, str], passes: bool) -> None:
    """A property that is a Python keyword is named as in SPDX 3 JSON."""
    imports = [{"type": "ExternalMap", "externalSpdxId": BASE + "x", **entry}]
    edit = _set("doc", **{"import": imports})
    checker = _check(tmp_path, "document_property", f"properties: [{path}]", edit)
    assert _failing(checker) == ([] if passes else ["document"])


@pytest.mark.parametrize(
    ("path", "passes"),
    [
        ("createdBy@Person", False),
    ],
)
def test_type_of_a_value_of_the_document(
    tmp_path: Path, path: str, passes: bool
) -> None:
    """The document and its creation information can be asked for a type too."""
    edit = _set("doc", verifiedUsing=[_code("sha512")])
    checker = _check(tmp_path, "document_property", f"properties: [{path}]", edit)
    assert _failing(checker) == ([] if passes else ["document"])


def test_every_property_name_has_an_attribute() -> None:
    """The names in SPDX 3 JSON can all be read from the model bindings."""
    for cls in get_spdx3_concrete_classes(spdx3.SHACLObject):
        obj = cls()
        for name in get_spdx3_property_names(cls):
            assert hasattr(obj, get_spdx3_attribute_name(name)), (cls, name)
