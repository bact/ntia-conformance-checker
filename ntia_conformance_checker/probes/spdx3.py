# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Probes of SPDX 3 properties.

Each probe is one general way to obtain and evaluate information, which many
rules share. A rule gives it the SPDX names, so a new requirement needs no new
probe. They let a rule say which SPDX 3 property one kind of
component must have, such as ``ai_typeOfModel`` on an AI model.  A spec that
uses them must cover SPDX 3 only (``sbom_specs: [spdx3]``).

Property and type names are those of SPDX 3.0.1 JSON, and are checked against the
model bindings when a spec is loaded. ``name@Type`` asks for a value of that type
or of a subclass, such as ``createdBy@Organization``, and ``name@!Type`` for one
that is not, such as ``createdBy@!SoftwareAgent``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, TypeAlias

from spdx_python_model.bindings import v3_0_1 as spdx3

from ..model import Finding
from ..spdx3_utils import (
    SPDX3_KIND_CLASSES,
    get_spdx3_concrete_classes,
    get_spdx3_property_names,
    get_spdx3_range_classes,
    split_spdx3_path_segment,
)
from ._registry import CheckerProtocol, probe

if TYPE_CHECKING:
    from collections.abc import Collection, Iterable, Mapping


# Names that every element or creation information has in SPDX 3 JSON (minimum
# count 1 in SPDX 3.0.1 Core/Classes/Element and Core/Classes/CreationInfo), so
# requiring one checks nothing. Other properties that the model requires can have a
# value that says nothing.
_ALWAYS_PRESENT = frozenset(
    {"created", "creationInfo", "spdxId", "specVersion", "type"}
)

Classes: TypeAlias = "Collection[type[spdx3.SHACLObject]]"


# ---- Params checks --------------------------------------------------------


def _check_kind(params: Mapping[str, object]) -> str:
    """
    Check the ``kind`` param.

    Args:
        params: The params of a rule's probe.

    Returns:
        str: The kind.

    Raises:
        ValueError: If it is not a kind of component.
    """
    kind = params.get("kind")
    if not isinstance(kind, str) or kind not in SPDX3_KIND_CLASSES:
        raise ValueError(
            f"kind must be one of {sorted(SPDX3_KIND_CLASSES)!r}; got {kind!r}"
        )
    return kind


def _check_list(params: Mapping[str, object], key: str) -> list[object]:
    """
    Check a param that is a list.

    Args:
        params: The params of a rule's probe.
        key: The param.

    Returns:
        list[object]: The items.

    Raises:
        ValueError: If it is not a list (or tuple) of at least one item.
    """
    items = params.get(key)
    if not isinstance(items, (list, tuple)) or not items:
        raise ValueError(f"{key} must be a non-empty list; got {items!r}")
    return list(items)


def _check_properties(params: Mapping[str, object], key: str, classes: Classes) -> None:
    """
    Check a param that lists SPDX 3 properties: ``name``; ``name@Type`` for a
    property whose value must be of a type, ``name@!Type`` if it must not.

    Args:
        params: The params of a rule's probe.
        key: The param.
        classes: Classes that can have the properties; not abstract.

    Raises:
        ValueError: If no class has one of the properties, it is in
            ``_ALWAYS_PRESENT``, or a type cannot be asked for.
    """
    for entry in _check_list(params, key):
        if not isinstance(entry, str):
            raise ValueError(f"{key} has unknown SPDX 3 names: {[entry]!r}")
        name, at, _ = entry.partition("@")
        if name in _ALWAYS_PRESENT:
            raise ValueError(
                f"{key} has names that every element has, or creation "
                f"information: {[entry]!r}"
            )
        _check_property(key, name, classes)
        if at:
            _check_range(f"{key} has {entry!r}", entry, classes)


def _check_property(key: str, name: str, classes: Classes) -> None:
    """
    Check that a class has a property.

    Args:
        key: The param that names the property.
        name: The property name.
        classes: Classes that can have the property; not abstract.

    Raises:
        ValueError: If none has it.
    """
    if name not in get_spdx3_property_names(*classes):
        raise ValueError(f"{key} has unknown SPDX 3 names: {[name]!r}")


def _check_range(where: str, segment: str, classes: Classes) -> None:
    """
    Check the type in ``name@Type`` or ``name@!Type``.

    Args:
        where: What to start the error message with.
        segment: The property and the type.
        classes: Classes that can have the property; not abstract.

    Raises:
        ValueError: If the values are not objects, the type is not an SPDX 3 type,
            it is not the range of the property or a subclass of it, or
            ``!Type`` leaves no class.
    """
    name, type_name = split_spdx3_path_segment(segment)
    owners = {c for cls in classes for c in get_spdx3_range_classes(cls, name)}
    if not owners:
        raise ValueError(f"{where}, but the values of {name!r} have no type")
    excluded = type_name.startswith("!")
    type_name = type_name.removeprefix("!")
    base = spdx3.SHACLObject.CLASSES.get(type_name)
    if base is None:
        raise ValueError(f"{where}, but {type_name!r} is not an SPDX 3 type")
    narrowed = set(get_spdx3_concrete_classes(base))
    if not narrowed <= owners:
        raise ValueError(
            f"{where}, but the values of {name!r} cannot be of type {type_name!r}"
        )
    if excluded and narrowed == owners:
        raise ValueError(f"{where}, but every value of {name!r} is of that type")


def _check_property_params(params: Mapping[str, object]) -> None:
    """
    Check the params of :func:`require_property`.

    Args:
        params: The params of a rule's probe.

    Raises:
        ValueError: If ``kind`` is unknown, or the classes of the kind do not
            have one of ``properties`` or it cannot have the type.
    """
    classes = SPDX3_KIND_CLASSES[_check_kind(params)]
    _check_properties(params, "properties", classes)


def _check_document_params(params: Mapping[str, object]) -> None:
    """
    Check the params of :func:`require_document_property`.

    Args:
        params: The params of a rule's probe.

    Raises:
        ValueError: If neither SPDX 3.0.1 Core/Classes/SpdxDocument nor
            Core/Classes/CreationInfo has one of ``properties`` or it cannot
            have the type.
    """
    _check_properties(params, "properties", (spdx3.SpdxDocument, spdx3.CreationInfo))


# ---- Probes ---------------------------------------------------------------


@probe("require_property", validate=_check_property_params, spdx3_only=True)
def require_property(
    checker: CheckerProtocol,
    *,
    kind: str,
    properties: list[str],
) -> Iterable[Finding]:
    """Require every component of ``kind`` to have one of ``properties``.

    A property counts if its value says something: not if it is blank, a
    no-assertion value, or an agent or tool that has no name. A reference to an
    element counts only if the document defines or imports the element.

    With ``name@Type``, only the values of that type or of a subclass are
    considered. An element must then be defined in the document, as nothing says
    what type an imported one has. ``Type`` is the range of the property or a
    subclass of it. ``name@!Type`` leaves out the values that the document defines
    as of that type or a subclass, e.g. ``createdBy@!SoftwareAgent``; an imported
    element, whose type is unknown, counts.

    Args:
        checker: the running checker instance.
        kind: a key of
            :data:`~ntia_conformance_checker.spdx3_utils.SPDX3_KIND_CLASSES`.
        properties: SPDX 3 property names, e.g. ``["builtTime", "releaseTime"]``,
            or ``name@Type``, e.g. ``["suppliedBy@Organization"]``.

    Yields:
        Finding: One for each component that has none of the properties.
    """
    for name, spdx_id in checker.components_without_property(kind, properties):
        yield Finding(component_id=spdx_id, component_name=name)


@probe("require_document_property", validate=_check_document_params, spdx3_only=True)
def require_document_property(
    checker: CheckerProtocol, *, properties: list[str]
) -> Iterable[Finding]:
    """Require the document or its creation information to have a property.

    Args:
        checker: the running checker instance.
        properties: SPDX 3 property names, e.g. ``["createdUsing"]``; one that
            says something is enough, as in :func:`require_property`, also
            ``name@Type``, e.g. ``["createdBy@Organization"]``.

    Yields:
        Finding: One for the document if it has none of the properties.
    """
    if not checker.document_declares(properties):
        yield Finding(component_id="document")
