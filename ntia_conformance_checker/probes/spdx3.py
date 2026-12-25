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
checked against the model bindings when a spec is loaded. A property can be
``name/value``, to ask for one value of a vocabulary: that of the property, such
as ``software_primaryPurpose/container``, or the type of an external reference or
identifier, such as ``externalRef/securityPolicy``; or ``name=text``, to ask for
one text, such as ``comment=reviewed``. It can also be a path of any
length, ``a.b``, to ask for a property of the value of another, such as
``suppliedBy.name`` or ``externalIdentifier.issuingAuthority``. ``name@Type``, for
any property of a path, asks for a value of that type or of a subclass, such as
``verifiedUsing@Hash.algorithm/sha512``, and ``name@!Type`` for one that is not,
such as ``createdBy@!SoftwareAgent``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, TypeAlias

from spdx_python_model.bindings import v3_0_1 as spdx3

from ..model import Finding, RelationshipPattern
from ..spdx3_utils import (
    SPDX3_KIND_CLASSES,
    SPDX3_RELATIONSHIP_TYPES,
    SPDX3_TYPED_PROPERTIES,
    SPDX3_VALUE_FORMS,
    check_spdx3_not_types,
    get_spdx3_concrete_classes,
    get_spdx3_element_types,
    get_spdx3_property_names,
    get_spdx3_range_classes,
    get_spdx3_vocabulary,
    spdx3_property_takes_text,
    split_spdx3_path_segment,
)
from ._registry import CheckerProtocol, probe

if TYPE_CHECKING:
    from collections.abc import Collection, Iterable, Sequence


# Names that every element, relationship or creation information has in SPDX 3
# JSON (minimum count 1 in SPDX 3.0.1 Core/Classes/Element,
# Core/Classes/Relationship and Core/Classes/CreationInfo), so requiring one
# checks nothing. No other class has properties of these names. Other properties
# that the model requires can have a value that says nothing, such as a
# dataset_datasetType of noAssertion.
_ALWAYS_PRESENT = frozenset(
    {
        "created",
        "creationInfo",
        "from",
        "relationshipType",
        "spdxId",
        "specVersion",
        "to",
        "type",
    }
)

# The keys of the patterns that require_relationship takes; the probe has those of
# a relationship as params.
_RELATIONSHIP_KEYS = frozenset(
    {"relationships", "direction", "relationship_has", "target"}
)
_ELEMENT_KEYS = frozenset({"types", "not_types", "has", "has_all", "relationship"})
_CONDITION_KEYS = frozenset({"linked", "has", "relationship"})

# How many relationships a pattern can follow from the component.
_MAX_DEPTH = 4

_VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)")

Classes: TypeAlias = "Collection[type[spdx3.SHACLObject]]"


# ---- Params checks --------------------------------------------------------


def _check_kind(params: Mapping[str, object]) -> str:
    """
    Check the ``kind`` param.

    Args:
        params: The params of a rule's probe.

    Returns:
        str: The kind. It can be one that the spec defines, so
            :func:`.spec_probes.probe_problem` checks if there is such a kind.

    Raises:
        ValueError: If it is not a text.
    """
    kind = params.get("kind")
    if not isinstance(kind, str):
        raise ValueError(
            f"kind must be one of {sorted(SPDX3_KIND_CLASSES)!r}, or one that the "
            f"spec defines; got {kind!r}"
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
    Check a param that lists SPDX 3 properties: ``name``, ``name/value``,
    ``name=text`` or a path, such as ``originatedBy.externalIdentifier/email``;
    ``name@Type`` for a property whose value must be of a type, ``name@!Type`` if
    it must not.

    Args:
        params: The params of a rule's probe.
        key: The param.
        classes: Classes that can have the properties; not abstract.

    Raises:
        ValueError: If no class has one of the properties, it is in
            ``_ALWAYS_PRESENT``, a property before a dot does not have objects
            as values, or a value, a text or a type cannot be asked for.
    """
    for entry in _check_list(params, key):
        if not isinstance(entry, str):
            raise ValueError(f"{key} has unknown SPDX 3 names: {[entry]!r}")
        path, slash, value = entry.partition("=")[0].partition("/")
        *heads, last = path.split(".")
        where = f"{key} has {entry!r}"
        owners = classes
        for head in heads:
            _check_property(key, split_spdx3_path_segment(head)[0], owners)
            owners = _check_range(where, head, owners)
            if not owners:
                raise ValueError(
                    f"{where}, but the values of {head!r} have no properties"
                )
        name, at, _ = last.partition("@")
        if name in _ALWAYS_PRESENT:
            raise ValueError(
                f"{key} has names that every element has, or every relationship "
                f"or creation information: {[entry]!r}"
            )
        _check_property(key, name, owners)
        if at and slash:
            raise ValueError(f"{where}, but {last!r} cannot take a value too")
        if at:
            _check_range(where, last, owners)
        if slash:
            _check_value(where, name, value, owners)
        _check_text(key, entry, owners)


def _check_has_all(params: Mapping[str, object], classes: Classes) -> None:
    """
    Check the ``has_all`` param of the pattern of an element.

    Args:
        params: The pattern.
        classes: Classes that the element can have; not abstract.

    Raises:
        ValueError: If a property is not valid (see :func:`_check_properties`),
            or no class has all of them.
    """
    _check_properties(params, "has_all", classes)
    for cls in classes:
        try:
            _check_properties(params, "has_all", (cls,))
        except ValueError:
            continue
        return
    raise ValueError(
        f"has_all has names that no type has together: {params['has_all']!r}"
    )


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


def _check_range(where: str, segment: str, classes: Classes) -> Classes:
    """
    Check the type in ``name@Type`` or ``name@!Type``, and get the classes of
    the values.

    Args:
        where: What to start the error message with.
        segment: The property, as ``name``, ``name@Type`` or ``name@!Type``.
        classes: Classes that can have the property; not abstract.

    Returns:
        Classes: The classes, not abstract, that a value can have: those of
            ``Type`` if there is one, or the others for ``!Type``. Empty if the
            values are not objects.

    Raises:
        ValueError: If there is a type but the values are not objects, it is not
            an SPDX 3 type, it is not the range of the property or a subclass
            of it, or ``!Type`` leaves no class.
    """
    name, type_name = split_spdx3_path_segment(segment)
    owners = {c for cls in classes for c in get_spdx3_range_classes(cls, name)}
    if "@" not in segment:
        return owners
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
    if not excluded:
        return narrowed
    if narrowed == owners:
        raise ValueError(f"{where}, but every value of {name!r} is of that type")
    return owners - narrowed


def _check_value(where: str, name: str, value: str, classes: Classes) -> None:
    """
    Check the value in ``name/value``.

    Args:
        where: What to start the error message with.
        name: The property name.
        value: The value.
        classes: Classes that can have the property; not abstract.

    Raises:
        ValueError: If it is not in the vocabulary of the property, or is a
            no-assertion value, which does not count.
    """
    allowed = {e for cls in classes for e in get_spdx3_vocabulary(cls, name)}
    if not allowed:
        raise ValueError(f"{where}, but {name!r} does not take a value")
    if value not in allowed:
        raise ValueError(f"{where}; the value must be one of {sorted(allowed)!r}")
    if value.lower().startswith("noassertion"):
        raise ValueError(f"{where}, but a no-assertion value does not count")


def _check_text(key: str, entry: str, classes: Classes) -> None:
    """
    Check the text in ``name=text``, if a property has one.

    Args:
        key: The param that names the property.
        entry: The property.
        classes: Classes that can have the last property of its path; not
            abstract.

    Raises:
        ValueError: If the text is blank or ``NOASSERTION``, which does not
            count, or cannot be the value of the property, or a type or value is
            asked for too.
    """
    path, equals, text = entry.partition("=")
    if not equals:
        return
    where, name = f"{key} has {entry!r}", path.split(".")[-1]
    if "@" in name or "/" in path:
        raise ValueError(f"{where}, but only a property name can take a text")
    if not text.strip() or text.strip().upper() == "NOASSERTION":
        raise ValueError(f"{where}, but a blank or no-assertion text does not count")
    if not any(spdx3_property_takes_text(cls, name, text) for cls in classes):
        raise ValueError(f"{where}, but {name!r} cannot have this text")


def _check_value_forms(params: Mapping[str, object]) -> None:
    """
    Check the ``value_forms`` param, after ``properties``.

    Args:
        params: The params of a rule's probe.

    Raises:
        ValueError: If it is not a mapping of at least one type of external
            identifier or reference that ``properties`` asks for, each to a key
            of ``SPDX3_VALUE_FORMS``.
    """
    forms = params.get("value_forms")
    if forms is None:
        return
    if not isinstance(forms, Mapping) or not forms:
        raise ValueError(f"value_forms must be a non-empty mapping; got {forms!r}")
    asked = {_type_asked(str(entry)) for entry in _check_list(params, "properties")}
    for type_, form in forms.items():
        if not type_ or type_ not in asked:
            raise ValueError(
                f"value_forms has {type_!r}, but properties asks for no external "
                f"identifier or reference of this type"
            )
        if not isinstance(form, str) or form not in SPDX3_VALUE_FORMS:
            raise ValueError(
                f"value_forms has {form!r}; use one of {sorted(SPDX3_VALUE_FORMS)!r}"
            )


def _type_asked(entry: str) -> str:
    """Get the type of external identifier or reference that an entry of
    ``properties`` asks for; empty if it asks for none."""
    path, _, value = entry.partition("/")
    is_typed = "=" not in path and path.split(".")[-1] in SPDX3_TYPED_PROPERTIES
    return value if is_typed else ""


def _with_forms(
    properties: list[str], value_forms: Mapping[str, str] | None
) -> list[str]:
    """
    Add the forms of ``value_forms`` to the properties that they are about.

    Args:
        properties: The ``properties`` of a probe.
        value_forms: Its ``value_forms``.

    Returns:
        list[str]: The properties, ``name/value~form`` in place of ``name/value``
            if the type has a form.
    """
    forms = value_forms or {}
    return [
        f"{entry}~{forms[_type_asked(entry)]}" if _type_asked(entry) in forms else entry
        for entry in properties
    ]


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


def _check_element_pattern(pattern: object, depth: int) -> None:
    """
    Check the pattern of the element at the other end of a relationship.

    Args:
        pattern: The pattern; see :func:`require_relationship`.
        depth: How many relationships lead to the element.

    Raises:
        ValueError: If it is not a mapping of known keys, or is empty; a type is
            not that of an SPDX 3 element; one of ``not_types`` is not a
            subclass of one of ``types``, or of ``Element`` if there is none, or
            they leave no type; no element of these types can have one of the
            properties, or all of ``has_all``; or the pattern of its
            relationship is not valid.
    """
    given = _check_keys(pattern, _ELEMENT_KEYS)
    types = get_spdx3_element_types()
    names = ["Element"]
    if "types" in given:
        names = _check_names(given, "types", frozenset(types))
    classes = get_spdx3_concrete_classes(*(types[name] for name in names))
    if "not_types" in given:
        left_out = _check_list(given, "not_types")
        check_spdx3_not_types(names, left_out)
        excluded = tuple(types[str(name)] for name in left_out)
        classes = tuple(cls for cls in classes if not issubclass(cls, excluded))
        if not classes:
            raise ValueError(f"types and not_types leave no type: {left_out!r}")
    if "has" in given:
        _check_properties(given, "has", classes)
    if "has_all" in given:
        _check_has_all(given, classes)
    if "relationship" in given:
        try:
            _check_relationship_pattern(given["relationship"], depth + 1)
        except ValueError as err:
            raise ValueError(f"relationship: {err}") from err


def _check_relationship_pattern(pattern: object, depth: int = 1) -> None:
    """
    Check the pattern of a relationship.

    Args:
        pattern: The pattern; see :func:`require_relationship`.
        depth: How many relationships the pattern is from the component, itself
            included.

    Raises:
        ValueError: If it is not a mapping of known keys, or is too deep; a
            relationship type or ``direction`` is unknown; no relationship can
            have one of ``relationship_has``, or one goes through ``to``; or
            ``target`` is not valid.
    """
    if depth > _MAX_DEPTH:
        raise ValueError(f"a pattern can have at most {_MAX_DEPTH} relationships")
    given = _check_keys(pattern, _RELATIONSHIP_KEYS)
    _check_names(given, "relationships", SPDX3_RELATIONSHIP_TYPES)
    if given.get("direction", "from") not in ("from", "to"):
        raise ValueError(
            f"direction must be 'from' or 'to'; got {given['direction']!r}"
        )
    if "relationship_has" in given:
        classes = get_spdx3_concrete_classes(spdx3.Relationship)
        _check_properties(given, "relationship_has", classes)
        through_to = [
            entry
            for entry in _check_list(given, "relationship_has")
            if isinstance(entry, str) and entry.startswith(("to.", "to@"))
        ]
        if through_to:
            raise ValueError(
                "relationship_has cannot go through 'to', which can be several "
                f"elements; use target: {through_to!r}"
            )
    if "target" in given:
        try:
            _check_element_pattern(given["target"], depth)
        except ValueError as err:
            raise ValueError(f"target: {err}") from err


def check_kind_condition(
    condition: object, types: Sequence[str], not_types: Sequence[str]
) -> None:
    """
    Check a condition of a kind that a spec defines.

    Args:
        condition: The condition; see :attr:`~.spec.SpecKind.any_of`.
        types: The ``types`` of the kind, already checked.
        not_types: Its ``not_types``, already checked.

    Raises:
        ValueError: If it is not a mapping of known keys, or is empty; ``linked``
            is not a list of relationship types; or the other keys are not valid
            in the pattern of an element of the types.
    """
    given = dict(_check_keys(condition, _CONDITION_KEYS))
    if "linked" in given:
        _check_names(given, "linked", SPDX3_RELATIONSHIP_TYPES)
        del given["linked"]
    _check_element_pattern(
        {**given, "types": types, "not_types": not_types or None}, depth=0
    )


def _check_property_params(params: Mapping[str, object]) -> None:
    """
    Check the params of :func:`require_property`.

    Args:
        params: The params of a rule's probe.

    Raises:
        ValueError: If ``kind`` is unknown, the classes of the kind do not have
            one of ``properties`` or it cannot have the value, a ``via`` is not
            a relationship type, or ``value_forms`` is not valid. For ``system``
            and a kind that the spec defines, the classes are those of any package.
    """
    any_package = SPDX3_KIND_CLASSES["system"]
    classes = SPDX3_KIND_CLASSES.get(_check_kind(params), any_package)
    _check_properties(params, "properties", classes)
    _check_value_forms(params)
    if params.get("via") is not None:
        _check_names(params, "via", SPDX3_RELATIONSHIP_TYPES)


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


def _check_statement_params(params: Mapping[str, object]) -> None:
    """
    Check the params of :func:`require_relationship_statement`.

    Args:
        params: The params of a rule's probe.

    Raises:
        ValueError: If ``kind`` is unknown, ``relationships`` or
            ``relationship_has`` is not valid as in :func:`require_relationship`,
            or ``has`` is not a list of names of properties that a relationship
            can have, other than those in ``_ALWAYS_PRESENT``.
    """
    _check_kind(params)
    _check_relationship_pattern(
        {key: params.get(key) for key in ("relationships", "relationship_has")}
    )
    if params.get("has") is not None:
        classes = get_spdx3_concrete_classes(spdx3.Relationship)
        names = get_spdx3_property_names(*classes) - _ALWAYS_PRESENT
        _check_names(params, "has", names)


def _check_document_params(params: Mapping[str, object]) -> None:
    """
    Check the params of :func:`require_document_property`.

    Args:
        params: The params of a rule's probe.

    Raises:
        ValueError: If neither SPDX 3.0.1 Core/Classes/SpdxDocument nor
            Core/Classes/CreationInfo has one of ``properties`` or it cannot
            have the value, or ``value_forms`` is not valid.
    """
    _check_properties(params, "properties", (spdx3.SpdxDocument, spdx3.CreationInfo))
    _check_value_forms(params)


def _check_version_params(params: Mapping[str, object]) -> None:
    """
    Check the params of :func:`require_spec_version`.

    Args:
        params: The params of a rule's probe.

    Raises:
        ValueError: If ``minimum`` is not a text of three numbers with dots.
    """
    minimum = params.get("minimum")
    if not isinstance(minimum, str) or not _VERSION.fullmatch(minimum):
        raise ValueError(f"minimum must be a version like '3.0.1'; got {minimum!r}")


def _version_numbers(version: str) -> tuple[int, ...]:
    """Get the three numbers that a version starts with; empty if it does not."""
    match = _VERSION.match(version)
    return tuple(map(int, match.groups())) if match else ()


# ---- Probes ---------------------------------------------------------------


@probe("require_property", validate=_check_property_params, spdx3_only=True)
def require_property(
    checker: CheckerProtocol,
    *,
    kind: str,
    properties: list[str],
    via: list[str] | None = None,
    value_forms: dict[str, str] | None = None,
) -> Iterable[Finding]:
    """Require every component of ``kind`` to have one of ``properties``.

    A property counts if its value says something: not if it is blank, a
    no-assertion value (also as the text of a license expression), an agent or
    tool that has no name, an external identifier of a type that does not
    identify a component, or a dictionary entry without a value. A reference to
    an element, by any property, counts only if the document defines or imports
    the element, or it is a license on the SPDX License List (see
    :func:`require_relationship`) as the value of a property that takes a
    license. The key of a ``dataset_sensor`` entry is
    enough, as it names the sensor (SPDX 3.0.1 Dataset/Properties/sensor).

    With ``name/value``, only that value counts: an entry of the vocabulary of
    the property, or an external reference (with a locator) or identifier of
    that type. An external identifier of any type counts if its type is asked
    for, e.g. ``externalIdentifier/cve``. With ``name=text``, only that text
    counts, e.g. ``comment=reviewed``.

    With a path ``a.b``, one value of ``a`` that has ``b`` is enough. The value
    must be defined in the document, not imported, and if it is not an element
    it must count as a value of ``a`` alone does, e.g. a hash must have a value.
    So ``externalIdentifier.identifier`` leaves out the types that do not
    identify a component, unless the path asks for a type, e.g.
    ``externalIdentifier.externalIdentifierType/cve``.

    With ``name@Type``, alone or in a path, only the values of that type or of a
    subclass are considered, e.g. ``verifiedUsing@Hash`` leaves out a
    ``PackageVerificationCode`` (SPDX 3.0.1 Core/Classes/Hash and
    Core/Classes/PackageVerificationCode). An element must then be defined in the
    document, as nothing says what type an imported one has. ``Type`` is the
    range of the property or a subclass of it, and cannot be combined with
    ``/value`` on the same property. ``name@!Type`` leaves out the values that
    the document defines as of that type or a subclass, e.g.
    ``createdBy@!SoftwareAgent``; an imported element, whose type is unknown,
    counts.

    Args:
        checker: the running checker instance.
        kind: a key of
            :data:`~ntia_conformance_checker.spdx3_utils.SPDX3_KIND_CLASSES`, or
            a kind that the spec defines.
        properties: SPDX 3 property names, e.g. ``["builtTime", "releaseTime"]``,
            ``name/value``, e.g. ``["externalRef/securityPolicy"]``, or a path,
            e.g. ``["originatedBy.externalIdentifier/email"]`` or
            ``["verifiedUsing@Hash.hashValue"]``.
        via: SPDX 3 relationship types, e.g. ``["hasDistributionArtifact"]``;
            a property of an element that the component has such a relationship
            to also counts.
        value_forms: the form that an external identifier or reference must
            have, by its type, e.g. ``{"email": "email", "urlScheme": "url"}``;
            each type is one that ``properties`` asks for. A key of
            :data:`~ntia_conformance_checker.spdx3_utils.SPDX3_VALUE_FORMS`:
            ``email`` (it has an ``@``) or ``url`` (it starts with ``http://`` or
            ``https://``).

    Yields:
        Finding: One for each component that has none of the properties.
    """
    for name, spdx_id in checker.components_without_property(
        kind, _with_forms(properties, value_forms), via or ()
    ):
        yield Finding(component_id=spdx_id, component_name=name)


@probe("require_relationship", validate=_check_relationship_params, spdx3_only=True)
def require_relationship(  # pylint: disable=too-many-arguments
    checker: CheckerProtocol,
    *,
    kind: str,
    relationships: list[str],
    direction: str = "from",
    relationship_has: list[str] | None = None,
    target: dict[str, Any] | None = None,
) -> Iterable[Finding]:
    """Require every component of ``kind`` to be in one of ``relationships``.

    A relationship counts if its other end is another element that the document
    defines or imports. ``NoneElement`` and ``NoneLicense`` count too, as they
    state that there is none; no-assertion values do not. With ``direction:
    to``, a relationship from an unreachable component does not count.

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
    * ``not_types``: subclasses of ``types``, or of ``Element`` without it,
      e.g. ``["dataset_DatasetPackage"]``; the element is of none of them, or
      of a subclass.
    * ``has``: properties as in :func:`require_property`, e.g.
      ``["contentType"]``; the element has at least one of them.
    * ``has_all``: the same; the element has every one of them. One of
      ``types``, or a subclass that is not left out, must be able to have them
      all.
    * ``relationship``: the element is in a relationship of this pattern, which
      has the same keys as the params of this probe but ``kind``; its
      ``direction`` is that of the element. The element at its other end must
      be one that the pattern has not come through, the component included, as
      an element is not evidence for itself. At most four relationships deep.

    All conditions must hold for the same relationship and the same element.
    With ``target``, the element must be defined in the document: an imported
    element, a listed license that is not defined and the none individuals do
    not count then, as nothing says what they are or have.

    Args:
        checker: the running checker instance.
        kind: a key of
            :data:`~ntia_conformance_checker.spdx3_utils.SPDX3_KIND_CLASSES`, or
            a kind that the spec defines.
        relationships: SPDX 3 relationship types, e.g. ``["dependsOn"]``.
        direction: the end that the component must be: ``"from"``, or ``"to"``,
            e.g. for a dataset that a model is ``trainedOn``.
        relationship_has: properties of the relationship itself, one of which
            it must have, e.g. ``["completeness"]`` or ``["scope/runtime"]``; a
            ``completeness`` of ``noAssertion`` does not count. A path can
            start at ``from``, e.g. ``["from.name"]``, but not at ``to``, which
            can be several elements; use ``target`` for conditions on the
            element at the other end.
        target: the pattern of the element at the other end.

    Yields:
        Finding: One for each component that is in none of the relationships.
    """
    pattern = RelationshipPattern.from_mapping(
        {
            "relationships": relationships,
            "direction": direction,
            "relationship_has": relationship_has,
            "target": target,
        }
    )
    for name, spdx_id in checker.components_without_relationship(kind, pattern):
        yield Finding(component_id=spdx_id, component_name=name)


@probe(
    "require_relationship_statement", validate=_check_statement_params, spdx3_only=True
)
def require_relationship_statement(
    checker: CheckerProtocol,
    *,
    kind: str,
    relationships: list[str],
    relationship_has: list[str] | None = None,
    has: list[str] | None = None,
) -> Iterable[Finding]:
    """Require every component of ``kind`` to state one of ``relationships``.

    This is about what the relationships say, not about their other end, which can
    be anything, also ``NoAssertionElement`` or an element that the document does
    not define; use :func:`require_relationship` to ask for another element.

    Args:
        checker: the running checker instance.
        kind: a key of
            :data:`~ntia_conformance_checker.spdx3_utils.SPDX3_KIND_CLASSES`, or
            a kind that the spec defines; the component is the ``from`` end.
        relationships: SPDX 3 relationship types, e.g. ``["dependsOn"]``.
        relationship_has: as in :func:`require_relationship`; a relationship
            without any of these properties does not count.
        has: names of properties, e.g. ``["completeness"]``. Every relationship
            of the component that counts must have one of them; "no assertion",
            such as a ``completeness`` of ``noAssertion``, is a value here.

    Yields:
        Finding: One for each component that has no such relationship, or has one
            without any of the properties in ``has``.
    """
    pattern = RelationshipPattern(
        relationships=tuple(relationships),
        relationship_has=tuple(relationship_has or ()),
    )
    for name, spdx_id in checker.components_without_relationship_statement(
        kind, pattern, has or ()
    ):
        yield Finding(component_id=spdx_id, component_name=name)


@probe("require_document_property", validate=_check_document_params, spdx3_only=True)
def require_document_property(
    checker: CheckerProtocol,
    *,
    properties: list[str],
    value_forms: dict[str, str] | None = None,
) -> Iterable[Finding]:
    """Require the SBOM or its creation information to have a property.

    The document, or every ``Bom`` that is a root of it, must have one.

    Args:
        checker: the running checker instance.
        properties: SPDX 3 property names, e.g. ``["createdUsing"]``; one that
            says something is enough, as in :func:`require_property`, also
            ``name/value``, e.g. ``["profileConformance/ai"]``, or a path, e.g.
            ``["createdBy.name"]`` or ``["createdBy@Organization.name"]``. A
            ``dataLicense`` counts as in :func:`require_relationship`.
        value_forms: as in :func:`require_property`.

    Yields:
        Finding: One for the document if that is not so.
    """
    if not checker.document_declares(_with_forms(properties, value_forms)):
        yield Finding(component_id="document")


@probe("require_spec_version", validate=_check_version_params, spdx3_only=True)
def require_spec_version(
    checker: CheckerProtocol, *, minimum: str
) -> Iterable[Finding]:
    """Require the document to be in a version of SPDX 3, or a higher one.

    The version is the ``specVersion`` of the ``SpdxDocument`` (SPDX 3.0.1
    Core/Properties/specVersion). Only its three numbers are compared, so
    ``3.1.0-dev`` is higher than ``3.0.1``.

    Args:
        checker: the running checker instance.
        minimum: the lowest version that passes, e.g. ``"3.0.1"``.

    Yields:
        Finding: One for the document if its version is lower, absent or not a
            version.
    """
    stated = checker.get_doc_spec_version() or ""
    if _version_numbers(stated) < _version_numbers(minimum):
        note = f"SPDX {minimum} or higher is required; found specVersion {stated!r}."
        yield Finding(component_id="document", note=note)
