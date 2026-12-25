# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Probes of SPDX 3 properties and relationships.

Each probe is one general way to obtain and evaluate information, which many
rules share. A rule gives it the SPDX names, so a new requirement needs no new
probe. They let a rule say which SPDX 3 property or relationship one kind of
component must have, such as ``ai_typeOfModel`` on an AI model.  A spec that
uses them must cover SPDX 3 only (``sbom_specs: [spdx3]``).

Property, relationship and type names are those of SPDX 3.0.1 JSON, and are
checked against the model bindings when a spec is loaded. ``name@Type`` asks for
a value of that type or of a subclass, such as ``createdBy@Organization``, and
``name@!Type`` for one that is not, such as ``createdBy@!SoftwareAgent``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, TypeAlias

from spdx_python_model.bindings import v3_0_1 as spdx3

from ..model import ElementPattern, Finding, RelationshipPattern
from ..spdx3_utils import (
    SPDX3_KIND_CLASSES,
    SPDX3_RELATIONSHIP_TYPES,
    get_spdx3_concrete_classes,
    get_spdx3_element_types,
    get_spdx3_property_names,
    get_spdx3_range_classes,
    split_spdx3_path_segment,
)
from ._registry import CheckerProtocol, probe

if TYPE_CHECKING:
    from collections.abc import Collection, Iterable


# Names that every element or creation information has in SPDX 3 JSON (minimum
# count 1 in SPDX 3.0.1 Core/Classes/Element and Core/Classes/CreationInfo), so
# requiring one checks nothing. Other properties that the model requires can have a
# value that says nothing.
_ALWAYS_PRESENT = frozenset(
    {"created", "creationInfo", "spdxId", "specVersion", "type"}
)

# The keys of the patterns that require_relationship takes; the probe has those of
# a relationship as params.
_RELATIONSHIP_KEYS = frozenset({"relationships", "target"})
_ELEMENT_KEYS = frozenset({"types", "has"})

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


def _check_names(
    params: Mapping[str, object], key: str, allowed: frozenset[str]
) -> list[str]:
    """
    Check a param that lists SPDX 3 names.

    Args:
        params: The params of a rule's probe.
        key: The param.
        allowed: The names that it can have.

    Returns:
        list[str]: The names.

    Raises:
        ValueError: If it is not a list of at least one such name.
    """
    names = _check_list(params, key)
    unknown = [n for n in names if not isinstance(n, str) or n not in allowed]
    if unknown:
        raise ValueError(f"{key} has unknown SPDX 3 names: {unknown!r}")
    return [str(name) for name in names]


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


def _check_keys(pattern: object, allowed: frozenset[str]) -> Mapping[str, object]:
    """
    Check that a pattern is a mapping, and leave out the keys without a value.

    Args:
        pattern: The pattern.
        allowed: The keys that it can have.

    Returns:
        Mapping[str, object]: The keys and values.

    Raises:
        ValueError: If it is not a mapping, is empty, or has an unknown key.
    """
    if not isinstance(pattern, Mapping):
        raise ValueError(f"must be a mapping; got {pattern!r}")
    unknown = [key for key in pattern if key not in allowed]
    if unknown:
        raise ValueError(f"unknown keys {unknown!r}; use {sorted(allowed)!r}")
    given = {key: value for key, value in pattern.items() if value is not None}
    if not given:
        raise ValueError(f"must have at least one of {sorted(allowed)!r}")
    return given


def _check_element_pattern(pattern: object) -> None:
    """
    Check the pattern of the element at the other end of a relationship.

    Args:
        pattern: The pattern; see :func:`require_relationship`.

    Raises:
        ValueError: If it is not a mapping of known keys, or is empty; a type is
            not that of an SPDX 3 element; or no element of these types can
            have one of the properties.
    """
    given = _check_keys(pattern, _ELEMENT_KEYS)
    types = get_spdx3_element_types()
    names = ["Element"]
    if "types" in given:
        names = _check_names(given, "types", frozenset(types))
    classes = get_spdx3_concrete_classes(*(types[name] for name in names))
    if "has" in given:
        _check_properties(given, "has", classes)


def _check_relationship_pattern(pattern: object) -> None:
    """
    Check the pattern of a relationship.

    Args:
        pattern: The pattern; see :func:`require_relationship`.

    Raises:
        ValueError: If it is not a mapping of known keys, a relationship type
            is unknown, or ``target`` is not valid.
    """
    given = _check_keys(pattern, _RELATIONSHIP_KEYS)
    _check_names(given, "relationships", SPDX3_RELATIONSHIP_TYPES)
    if "target" in given:
        try:
            _check_element_pattern(given["target"])
        except ValueError as err:
            raise ValueError(f"target: {err}") from err


def _element_pattern(pattern: Mapping[str, Any]) -> ElementPattern:
    """Make an element pattern from one that :func:`_check_element_pattern` accepts."""
    return ElementPattern(
        types=tuple(pattern.get("types") or ()),
        has=tuple(pattern.get("has") or ()),
    )


def _relationship_pattern(pattern: Mapping[str, Any]) -> RelationshipPattern:
    """Make a relationship pattern from one that
    :func:`_check_relationship_pattern` accepts."""
    target = pattern.get("target")
    return RelationshipPattern(
        relationships=tuple(pattern["relationships"]),
        target=_element_pattern(target) if target else None,
    )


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


def _check_relationship_params(params: Mapping[str, object]) -> None:
    """
    Check the params of :func:`require_relationship`.

    Args:
        params: The params of a rule's probe.

    Raises:
        ValueError: If ``kind`` is unknown, or the other params are not a valid
            pattern of a relationship.
    """
    _check_kind(params)
    pattern = {key: value for key, value in params.items() if key != "kind"}
    _check_relationship_pattern(pattern)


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


@probe("require_relationship", validate=_check_relationship_params, spdx3_only=True)
def require_relationship(
    checker: CheckerProtocol,
    *,
    kind: str,
    relationships: list[str],
    target: dict[str, Any] | None = None,
) -> Iterable[Finding]:
    """Require every component of ``kind`` to be in one of ``relationships``.

    A relationship counts if its other end is another element that the document
    defines or imports. ``NoneElement`` and ``NoneLicense`` count too, as they
    state that there is none; no-assertion values do not.

    The ``to`` of a ``hasDeclaredLicense`` or ``hasConcludedLicense`` must be a
    license: not ``NoneElement``, ``SpdxOrganization``, or an element that the
    document defines as another type than ``simplelicensing_AnyLicenseInfo``. It
    need not be defined if it is on the SPDX License List, whose licenses have an IRI,
    e.g. ``https://spdx.org/licenses/MIT`` (SPDX 3.0.1
    ExpandedLicensing/Classes/ListedLicense, Annex B "SPDX license
    expressions"). The IRI is recognized by its form; whether the list has the
    license is not checked. A license expression that is blank or
    ``NOASSERTION`` does not count.

    The params but ``kind`` are the pattern of a relationship, and ``target`` is
    the pattern of the element at the other end, with at least one of the keys:

    * ``types``: SPDX 3 type names, e.g. ``["software_File"]``; the element is
      of one of them, or of a subclass.
    * ``has``: properties as in :func:`require_property`, e.g.
      ``["contentType"]``; the element has at least one of them.

    All conditions must hold for the same relationship and the same element.
    With ``target``, the element must be defined in the document: an imported
    element, a listed license that is not defined and the none individuals do
    not count then, as nothing says what they are or have.

    Args:
        checker: the running checker instance.
        kind: a key of
            :data:`~ntia_conformance_checker.spdx3_utils.SPDX3_KIND_CLASSES`.
        relationships: SPDX 3 relationship types, e.g. ``["dependsOn"]``.
        target: the pattern of the element at the other end.

    Yields:
        Finding: One for each component that is in none of the relationships.
    """
    pattern = _relationship_pattern({"relationships": relationships, "target": target})
    for name, spdx_id in checker.components_without_relationship(kind, pattern):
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
