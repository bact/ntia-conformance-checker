# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Checks of the kinds of component that a spec defines."""

from __future__ import annotations

from typing import TYPE_CHECKING

from .spdx3_utils import check_spdx3_not_types, get_spdx3_element_types

if TYPE_CHECKING:
    from collections.abc import Sequence

    from .spec import SpecKind

# The kinds that a spec can define; the adapter says what the others are. A
# component of any kind is a package.
_DEFINABLE_KINDS = frozenset({"system"})
_PACKAGE_TYPE = "software_Package"


def check_kinds(kinds: Sequence[SpecKind], sbom_specs: Sequence[str]) -> None:
    """
    Check the kinds that a spec defines.

    Args:
        kinds: The :attr:`~.spec.Spec.kinds`.
        sbom_specs: The :attr:`~.spec.Spec.sbom_specs`.

    Raises:
        ValueError: If there is a kind but the spec is not about SPDX 3 only; a
            kind cannot be defined, or is defined twice; its ``root`` is not
            true; its ``types`` is empty, or has a name that is not the SPDX 3
            type of a package; or one of its ``not_types`` is not a subclass of
            one of ``types``.
    """
    if kinds and tuple(sbom_specs) != ("spdx3",):
        raise ValueError(
            "spec kinds names SPDX 3 types, so spec sbom_specs must be "
            f"['spdx3']; got {list(sbom_specs)!r}"
        )
    names = [kind.name for kind in kinds]
    unknown = [name for name in names if name not in _DEFINABLE_KINDS]
    if unknown or len(set(names)) != len(names):
        raise ValueError(
            f"spec kinds can only define {sorted(_DEFINABLE_KINDS)!r}, once, as "
            f"the adapter says what the other kinds are; got {names!r}"
        )
    for kind in kinds:
        try:
            _check_kind(kind)
        except ValueError as err:
            raise ValueError(f"spec kinds.{kind.name}: {err}") from err


def _check_kind(kind: SpecKind) -> None:
    """
    Check the definition of the kind ``system``.

    Args:
        kind: The definition.

    Raises:
        ValueError: See :func:`check_kinds`.
    """
    if kind.root is not True:
        raise ValueError(
            f"root must be true, as the {kind.name} is a root element of the "
            f"SBOM; got {kind.root!r}"
        )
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
