# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Checks of the kinds of component that a spec defines."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from .probes.spdx3 import check_kind_condition
from .spdx3_utils import (
    SPDX3_KIND_CLASSES,
    check_spdx3_not_types,
    get_spdx3_element_types,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

    from .spec import SpecKind

# What a probe can be about that a spec cannot define: the document, and the kinds
# of the adapter but ``system``.
_RESERVED = frozenset({"document", *SPDX3_KIND_CLASSES}) - {"system"}
_NAME = re.compile(r"[a-z][a-z0-9_]*")
_PACKAGE_TYPE = "software_Package"  # A component of any kind is a package


def check_kinds(kinds: Sequence[SpecKind], sbom_specs: Sequence[str]) -> None:
    """
    Check the kinds that a spec defines.

    Args:
        kinds: The :attr:`~.spec.Spec.kinds`.
        sbom_specs: The :attr:`~.spec.Spec.sbom_specs`.

    Raises:
        ValueError: If there is a kind but the spec is not about SPDX 3 only; a
            kind cannot be defined, or is defined twice; or a definition is not
            valid (see :func:`_check_kind`).
    """
    if kinds and tuple(sbom_specs) != ("spdx3",):
        raise ValueError(
            "spec kinds names SPDX 3 types, so spec sbom_specs must be "
            f"['spdx3']; got {list(sbom_specs)!r}"
        )
    names = [kind.name for kind in kinds]
    valid = all(_NAME.fullmatch(name) and name not in _RESERVED for name in names)
    if not valid or len(set(names)) != len(names):
        raise ValueError(
            "spec kinds can only define ['system'] and kinds with a name of their "
            f"own, in lowercase, once, as {sorted(_RESERVED)!r} have a meaning "
            f"already; got {names!r}"
        )
    for kind in kinds:
        try:
            _check_kind(kind)
        except ValueError as err:
            raise ValueError(f"spec kinds.{kind.name}: {err}") from err


def _check_kind(kind: SpecKind) -> None:
    """
    Check the definition of a kind.

    Args:
        kind: The definition.

    Raises:
        ValueError: If ``types`` is empty, or has a name that is not the SPDX 3
            type of a package; one of ``not_types`` is not a subclass of one of
            ``types``; a condition is not valid; or ``others_advisory`` is blank
            but not empty. For ``system``, also if ``root`` is not true, or there
            is a condition or an ``others_advisory``.
    """
    if kind.name == "system":
        if kind.root is not True:
            raise ValueError(
                f"root must be true, as the {kind.name} is a root element of the "
                f"SBOM; got {kind.root!r}"
            )
        if kind.any_of or kind.others_advisory:
            raise ValueError("any_of and others_advisory are for other kinds")
    classes = get_spdx3_element_types()
    if not kind.types:
        raise ValueError("types is empty")
    unknown = [name for name in kind.types if name not in classes]
    if unknown:
        raise ValueError(f"types has unknown SPDX 3 names: {unknown!r}")
    package = classes[_PACKAGE_TYPE]
    others = [n for n in kind.types if not issubclass(classes[n], package)]
    if others:
        raise ValueError(
            f"types must be {_PACKAGE_TYPE} or subclasses of it, as a component "
            f"is a package; got {others!r}"
        )
    check_spdx3_not_types(kind.types, kind.not_types)
    for i, condition in enumerate(kind.any_of, 1):
        try:
            check_kind_condition(condition, kind.types, kind.not_types)
        except ValueError as err:
            raise ValueError(f"any_of, item {i}: {err}") from err
    if kind.others_advisory and not kind.others_advisory.strip():
        raise ValueError(f"others_advisory is blank; got {kind.others_advisory!r}")
