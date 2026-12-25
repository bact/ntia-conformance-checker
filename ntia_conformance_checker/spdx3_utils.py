# SPDX-FileCopyrightText: 2025 SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Helpers for SPDX 3."""

from __future__ import annotations

import logging
import os
import re
from functools import lru_cache
from keyword import iskeyword
from typing import TYPE_CHECKING, Any, Union

from spdx_python_model.bindings import v3_0_1 as spdx3
from spdx_tools.spdx.validation.validation_message import (
    ValidationContext,
    ValidationMessage,
)

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Sequence


_LICENSING = "https://spdx.org/rdf/3.0.1/terms/Licensing/"
_LICENSE_INDIVIDUALS = spdx3.expandedlicensing_IndividualLicensingInfo.NAMED_INDIVIDUALS

#: Every other IRI of an individual in the SPDX 3.0.1 model, with the IRI of
#: the individual that it is ``owl:sameAs``: NoneLicense and NoAssertionLicense
#: (ExpandedLicensing/Individuals), and SpdxOrganization (Core/Individuals).
SPDX3_INDIVIDUAL_ALIASES: dict[str, str] = {
    f"{_LICENSING}None": _LICENSE_INDIVIDUALS["NoneLicense"],
    f"{_LICENSING}NoAssertion": _LICENSE_INDIVIDUALS["NoAssertionLicense"],
    "https://spdx.org/": spdx3.Organization.NAMED_INDIVIDUALS["SpdxOrganization"],
}


def _with_aliases(iris: Iterable[str]) -> frozenset[str]:
    """
    Add the aliases of individuals to their IRIs.

    Args:
        iris: IRIs of SPDX 3 individuals.

    Returns:
        frozenset[str]: The IRIs and those in ``SPDX3_INDIVIDUAL_ALIASES`` that
            are the same as one of them.
    """
    known = frozenset(iris)
    aliases = SPDX3_INDIVIDUAL_ALIASES.items()
    return known | {alias for alias, iri in aliases if iri in known}


#: SPDX 3.0.1 individuals for no value or an unknown value, not an element:
#: Core NoneElement ("a set of Elements with cardinality (number/count) of
#: zero"), NoAssertionElement ("a set of Elements of unknown identify or
#: cardinality (number)"), ExpandedLicensing NoneLicense ("no license is
#: present") and NoAssertionLicense ("no assertion can be made about its
#: actual value"), with the aliases of the last two.
SPDX3_NONE_AND_NOASSERTION_IRIS: frozenset[str] = _with_aliases(
    iri
    for cls in (
        spdx3.IndividualElement,
        spdx3.expandedlicensing_IndividualLicensingInfo,
    )
    for iri in cls.NAMED_INDIVIDUALS.values()
)

#: SPDX 3.0.1 individuals a document may refer to without defining them: the
#: none and no-assertion values above, and ``SpdxOrganization`` with its alias.
SPDX3_INDIVIDUAL_ELEMENT_IRIS: frozenset[str] = (
    SPDX3_NONE_AND_NOASSERTION_IRIS
    | _with_aliases(spdx3.Organization.NAMED_INDIVIDUALS.values())
)

#: The individuals above that are not a license, as those of Core/Individuals.
SPDX3_NOT_LICENSE_IRIS: frozenset[str] = SPDX3_INDIVIDUAL_ELEMENT_IRIS - _with_aliases(
    _LICENSE_INDIVIDUALS.values()
)

#: SPDX 3.0.1 relationship type names (Core/Vocabularies/RelationshipType).
SPDX3_RELATIONSHIP_TYPES: frozenset[str] = frozenset(
    spdx3.RelationshipType.NAMED_INDIVIDUALS
)

#: Kinds of component that a rule can be about, each with its SPDX 3.0.1
#: classes: Software/Classes/Package, AI/Classes/AIPackage and
#: Dataset/Classes/DatasetPackage. The last two are subclasses of the first.
#: ``ai_model`` leaves out an AIPackage that is an ``application`` and not also
#: a ``model``; ``system`` is a package that the SBOM has as a root element,
#: of the types that a spec gives (:attr:`~.spec.Spec.kinds`) if it does.
SPDX3_KIND_CLASSES: dict[str, tuple[type[spdx3.software_Package], ...]] = {
    "component": (spdx3.software_Package,),
    "ai_model": (spdx3.ai_AIPackage,),
    "dataset": (spdx3.dataset_DatasetPackage,),
    "system": (
        spdx3.software_Package,
        spdx3.ai_AIPackage,
        spdx3.dataset_DatasetPackage,
    ),
}


def get_spdx3_property_names(*classes: type[spdx3.SHACLObject]) -> frozenset[str]:
    """
    Get the names of the properties that SPDX 3 classes have.

    Args:
        classes: Classes of the SPDX 3 model bindings; not abstract.

    Returns:
        frozenset[str]: Names as in SPDX 3 JSON, such as ``ai_typeOfModel``,
            of the properties that any of the classes has or inherits, except
            ``spdxId``, which the bindings treat as the identifier of the
            object. See :func:`get_spdx3_attribute_name` to read one.
    """
    return frozenset(
        name
        for cls in classes
        for _, iri, name in cls().property_keys()
        if name and iri != "@id"
    )


def get_spdx3_attribute_name(prop: str) -> str:
    """
    Get the name that a property has in the SPDX 3 model bindings.

    Args:
        prop: A property name as in SPDX 3 JSON.

    Returns:
        str: The name of the Python attribute: the same, with ``_`` added if it
            is a Python keyword, as in ``from_`` (SPDX 3.0.1
            Core/Properties/from) and ``import_`` (Core/Properties/import).
    """
    return f"{prop}_" if iskeyword(prop) else prop


#: Properties whose values are objects with a type from a vocabulary, each with
#: the class of the objects and the property that has the type (SPDX 3.0.1
#: Core/Classes/ExternalIdentifier and Core/Classes/ExternalRef).
SPDX3_TYPED_PROPERTIES: dict[str, tuple[type[spdx3.SHACLObject], str]] = {
    "externalIdentifier": (spdx3.ExternalIdentifier, "externalIdentifierType"),
    "externalRef": (spdx3.ExternalRef, "externalRefType"),
}

#: Forms that a rule can ask of the text of an external identifier or reference,
#: each with what the text must contain.
SPDX3_VALUE_FORMS: dict[str, re.Pattern[str]] = {
    "email": re.compile("@"),
    "url": re.compile("^https?://"),
}


@lru_cache(maxsize=None)
def get_spdx3_element_types() -> dict[str, type[spdx3.Element]]:
    """
    Get the classes of the elements that an SPDX 3 document can define.

    Returns:
        dict[str, type[spdx3.Element]]: Type name as in SPDX 3 JSON, such as
            ``software_File``, to its class; abstract classes, such as
            ``software_SoftwareArtifact``, included. Treat as read-only.
    """
    return {
        name: cls
        for name, cls in spdx3.SHACLObject.CLASSES.items()
        if issubclass(cls, spdx3.Element) and "://" not in name
    }


def check_spdx3_not_types(types: Sequence[str], not_types: Sequence[object]) -> None:
    """
    Check the types that a pattern of element types leaves out.

    Args:
        types: Type names as in SPDX 3 JSON, of elements; a subclass counts.
        not_types: The names of the subclasses that do not count.

    Raises:
        ValueError: If one of ``not_types`` is not the type of an SPDX 3
            element, is one of ``types``, or is not a subclass of one of them.
    """
    classes = get_spdx3_element_types()
    unknown = [n for n in not_types if not isinstance(n, str) or n not in classes]
    if unknown:
        raise ValueError(f"not_types has unknown SPDX 3 names: {unknown!r}")
    bases = tuple(classes[name] for name in types)
    stray = [
        name
        for name in map(str, not_types)
        if name in types or not issubclass(classes[name], bases)
    ]
    if stray:
        raise ValueError(
            f"not_types must be subclasses of one of the types {list(types)!r}; "
            f"got {stray!r}"
        )


def _accepts(obj: spdx3.SHACLObject, prop: str, value: object) -> bool:
    """
    Check if a property can have a value, by setting it.

    Args:
        obj: An object that has the property; it is changed.
        prop: The property name as in SPDX 3 JSON.
        value: The value.

    Returns:
        bool: True if the bindings accept the value.
    """
    attribute = get_spdx3_attribute_name(prop)
    is_list = isinstance(getattr(obj, attribute), spdx3.ListProxy)
    try:
        setattr(obj, attribute, [value] if is_list else value)
    except (TypeError, ValueError):
        return False
    return True


def get_spdx3_concrete_classes(
    *bases: type[spdx3.SHACLObject],
) -> tuple[type[spdx3.SHACLObject], ...]:
    """
    Get the classes that an object of some SPDX 3 classes can have.

    Args:
        bases: Classes of the SPDX 3 model bindings.

    Returns:
        tuple[type[spdx3.SHACLObject], ...]: The classes and their subclasses,
            without the abstract ones.
    """
    return tuple(
        cls
        for name, cls in spdx3.SHACLObject.CLASSES.items()
        if "://" in name and issubclass(cls, bases) and not cls.IS_ABSTRACT
    )


@lru_cache(maxsize=None)
def _sample_objects() -> tuple[spdx3.SHACLObject, ...]:
    """
    Make an empty object of each SPDX 3 class that is not abstract.

    Returns:
        tuple[spdx3.SHACLObject, ...]: The objects. Treat as read-only.
    """
    return tuple(cls() for cls in get_spdx3_concrete_classes(spdx3.SHACLObject))


def get_spdx3_range_classes(
    cls: type[spdx3.SHACLObject], prop: str
) -> tuple[type[spdx3.SHACLObject], ...]:
    """
    Get the classes of the objects that a property of an SPDX 3 class can have.

    Args:
        cls: A class of the SPDX 3 model bindings; not abstract.
        prop: A property name as in SPDX 3 JSON.

    Returns:
        tuple[type[spdx3.SHACLObject], ...]: The classes, subclasses included,
            that are not abstract. Empty if the class does not have the
            property or its values are not objects.
    """
    if prop not in get_spdx3_property_names(cls):
        return ()
    obj = cls()
    return tuple(type(s) for s in _sample_objects() if _accepts(obj, prop, s))


@lru_cache(maxsize=None)
def get_spdx3_object_properties() -> dict[str, tuple[type[spdx3.SHACLObject], ...]]:
    """
    Get the properties whose values are objects, of any SPDX 3 class.

    Returns:
        dict[str, tuple[type[spdx3.SHACLObject], ...]]: Property name as in SPDX
            3 JSON to the classes of its values, as in
            :func:`get_spdx3_range_classes`. A property has the same range in
            every class of SPDX 3.0.1 that has it. Treat as read-only.
    """
    owners = {
        name: type(obj)
        for obj in _sample_objects()
        for name in get_spdx3_property_names(type(obj))
    }
    ranges = {name: get_spdx3_range_classes(cls, name) for name, cls in owners.items()}
    return {name: classes for name, classes in ranges.items() if classes}


def split_spdx3_path_segment(segment: str) -> tuple[str, str]:
    """
    Split a segment of a property path into a property and a type.

    Args:
        segment: The segment: ``name``, ``name@Type`` or ``name@!Type``.

    Returns:
        tuple[str, str]: The property name, and the type that its value must be,
            or must not be if it starts with ``!``; the type is empty if the
            segment has none.
    """
    name, _, type_name = segment.partition("@")
    return name, type_name


def get_spdx3_vocabulary(cls: type[spdx3.SHACLObject], prop: str) -> frozenset[str]:
    """
    Get the vocabulary entries that a property of an SPDX 3 class can have.

    Args:
        cls: A class of the SPDX 3 model bindings; not abstract.
        prop: A property name as in SPDX 3 JSON.

    Returns:
        frozenset[str]: Entry names as in SPDX 3 JSON, such as ``container``
            for ``software_primaryPurpose``, or the types of the objects for a
            property in ``SPDX3_TYPED_PROPERTIES``. Empty if the class does not
            have the property or its range is not a vocabulary.
    """
    cls, prop = SPDX3_TYPED_PROPERTIES.get(prop, (cls, prop))
    if prop not in get_spdx3_property_names(cls):
        return frozenset()
    # mypy takes the __hash__ of the instances for that of the class
    return _accepted_entries(cls, prop)  # type: ignore[arg-type]


@lru_cache(maxsize=None)
def _accepted_entries(cls: type[spdx3.SHACLObject], prop: str) -> frozenset[str]:
    """Get the vocabulary entries that a property accepts; empty if it accepts
    any IRI. See :func:`get_spdx3_vocabulary`."""
    obj = cls()
    if _accepts(obj, prop, "https://example.org/not-an-entry"):
        return frozenset()
    return frozenset(
        iri.rsplit("/", maxsplit=1)[-1]
        for vocabulary in spdx3.SHACLObject.CLASSES.values()
        for iri in vocabulary.NAMED_INDIVIDUALS.values()
        if _accepts(obj, prop, iri)
    )


def spdx3_property_takes_text(
    cls: type[spdx3.SHACLObject], prop: str, text: str
) -> bool:
    """
    Check if a property of an SPDX 3 class can have a text as its value.

    Args:
        cls: A class of the SPDX 3 model bindings; not abstract.
        prop: A property name as in SPDX 3 JSON.
        text: The text.

    Returns:
        bool: True if the class has the property, its values are strings and not
            objects or entries of a vocabulary, and the text is a valid one.
    """
    return (
        prop in get_spdx3_property_names(cls)
        and not get_spdx3_range_classes(cls, prop)
        and not get_spdx3_vocabulary(cls, prop)
        and _accepts(cls(), prop, text)
    )


def get_spdx3_element_id(value: Any) -> str:
    """
    Return the SPDX ID of an SPDX 3 element, or of an element reference.

    A reference to an element may be the element itself or its IRI as a
    string, as in ``Relationship.from_`` and ``Relationship.to``.

    Args:
        value: An SPDX 3 element, an IRI, or None.

    Returns:
        str: The SPDX ID, or an empty string if there is none.
    """
    if isinstance(value, str):
        return value
    spdx_id = getattr(value, "spdxId", "")
    return spdx_id if isinstance(spdx_id, str) else ""


def validate_spdx3_data(
    object_set: spdx3.SHACLObjectSet,
) -> tuple[spdx3.SpdxDocument | None, list[ValidationMessage]]:
    """
    Validate an SHACLObjectSet if it contains a valid SpdxDocument.

    The SPDX 3.0 specification states that "Any instance of serialization of
    SPDX data shall not contain more than one SpdxDocument element definition."

    See: https://spdx.github.io/spdx-spec/latest/model/Core/Classes/SpdxDocument/

    Args:
        object_set (spdx3.SHACLObjectSet): The SHACLObjectSet containing
                                            the SPDX 3 document.
    Returns:
        spdx3.SpdxDocument | None: An SpdxDocument if found, otherwise None.
        list[ValidationMessage]: A list of validation messages. Empty if no errors.

    """
    # Note that we use spdx_tools.spdx.validation.validation_message,
    # which is originally meant for SPDX 2, to report validation errors for
    # SPDX 3 as well, so the print/HTML/JSON output functions can be reused.

    doc: spdx3.SpdxDocument | None = None
    validation_messages: list[ValidationMessage] = []

    spdx_documents: list[spdx3.SpdxDocument] = list(
        object_set.foreach_type(spdx3.SpdxDocument)
    )

    # == SPDX 3 JSON serialization constraint =====

    # Collections of SPDX 3 Elements shall be inside SpdxDocument
    if not spdx_documents:
        error_msg = (
            "No SpdxDocument object found in the SPDX 3 JSON file. "
            "Expected exactly one."
        )
        validation_messages.append(ValidationMessage(error_msg, ValidationContext()))
        return (doc, validation_messages)

    if len(spdx_documents) != 1:
        error_msg = (
            "Multiple SpdxDocument objects found in the SPDX 3 JSON file. "
            "Allows no more than one. "
            "Ref: https://spdx.github.io/spdx-spec/latest/model/Core/Classes/SpdxDocument/"
        )
        validation_messages.append(ValidationMessage(error_msg, ValidationContext()))
        return (doc, validation_messages)

    # == ElementCollection constraint =====
    # SpdxDocument is an ElementCollection.

    doc = spdx_documents[0]
    doc_id = getattr(doc, "spdxId", None)
    elements: spdx3.ListProxy[Union[str, spdx3.Element]] = doc.element
    root_elements: spdx3.ListProxy[Union[str, spdx3.Element]] = doc.rootElement

    # ElementCollection constraint: if there is at least one element,
    # there shall also be at least one rootElement.
    # Ref: https://spdx.github.io/spdx-spec/latest/model/Core/Classes/ElementCollection/
    if elements and not root_elements:
        error_msg = (
            "The SpdxDocument has elements but no rootElement. "
            "An SpdxDocument with at least one element shall also have "
            "at least one rootElement. "
            "Ref: https://spdx.github.io/spdx-spec/latest/model/Core/Classes/ElementCollection/"
        )
        validation_messages.append(
            ValidationMessage(error_msg, ValidationContext(parent_id=doc_id))
        )

    # ElementCollection constraint: element items shall not be of type SpdxDocument.
    # Ref: https://spdx.github.io/spdx-spec/latest/model/Core/Classes/ElementCollection/
    for elem in elements:
        if isinstance(elem, spdx3.SpdxDocument):
            elem_id = getattr(elem, "spdxId", None)
            error_msg = (
                "An SpdxDocument element shall not be of type SpdxDocument. "
                "Ref: https://spdx.github.io/spdx-spec/latest/model/Core/Classes/ElementCollection/"
            )
            context = ValidationContext(parent_id=doc_id, spdx_id=elem_id)
            validation_messages.append(ValidationMessage(error_msg, context))

    # ElementCollection constraint: rootElement items shall not be of type SpdxDocument.
    # Ref: https://spdx.github.io/spdx-spec/latest/model/Core/Classes/ElementCollection/
    for root_elem in root_elements:
        if isinstance(root_elem, spdx3.SpdxDocument):
            root_elem_id = getattr(root_elem, "spdxId", None)
            error_msg = (
                "An SpdxDocument rootElement shall not be of type SpdxDocument. "
                "Ref: https://spdx.github.io/spdx-spec/latest/model/Core/Classes/ElementCollection/"
            )
            context = ValidationContext(parent_id=doc_id, spdx_id=root_elem_id)
            validation_messages.append(ValidationMessage(error_msg, context))

    return (doc, validation_messages)


def get_boms_from_spdx_document(
    spdx_doc: spdx3.SpdxDocument | None,
) -> list[spdx3.Bom]:
    """
    Retrieve the BOMs that are rootElements of an SPDX 3 SpdxDocument.

    Args:
        spdx_doc (spdx3.SpdxDocument | None): The SPDX 3 SpdxDocument.

    Returns:
        list[spdx3.Bom]: A list of BOMs if found, otherwise an empty list.
    """
    if not spdx_doc:
        return []

    return [elem for elem in spdx_doc.rootElement if isinstance(elem, spdx3.Bom)]


def get_packages_from_bom(
    bom: spdx3.Bom | None,
) -> list[spdx3.software_Package]:
    """
    Retrieve the /Software/Packages that are rootElements of an SPDX 3 BOM.

    Args:
        bom (spdx3.Bom | None): The SPDX 3 Bom.

    Returns:
        list[spdx3.software_Package]: A list of packages if found, otherwise an empty list.
    """
    if not bom:
        return []

    return [
        elem for elem in bom.rootElement if isinstance(elem, spdx3.software_Package)
    ]


def iter_objects_with_property(
    object_set: spdx3.SHACLObjectSet,
    typ: type[spdx3.SHACLObject] = spdx3.Artifact,
    property_name: str = "spdxId",
    reachable_ids: set[str] | None = None,
) -> Iterator[tuple[str, str, Any]]:
    """
    Yield (name, spdxId, property) for each SPDX 3 object.

    Objects are yielded sorted by (name, spdxId), as SHACLObjectSet
    iteration order is not stable across runs.

    Args:
        object_set (spdx3.SHACLObjectSet): The SHACLObjectSet to iterate over.
        typ (type[spdx3.SHACLObject]): The type of SPDX3 object
        property_name (str): The property name to retrieve.
        reachable_ids (set[str] | None): A set of reachable SPDX IDs from root.

    Yields:
        Iterator[tuple[str, str, Any]]: A tuple containing the name,
        SPDX ID, and the specified property of the object.
    """

    entries = sorted(
        (
            (
                (getattr(obj, "name", "") or "").strip(),
                (getattr(obj, "spdxId", "") or "").strip(),
                obj,
            )
            for obj in object_set.foreach_type(typ)
        ),
        key=lambda entry: entry[:2],
    )
    for name, spdx_id, obj in entries:
        if reachable_ids is not None and spdx_id not in reachable_ids:
            continue

        property_ = getattr(obj, property_name, None)
        yield name, spdx_id, property_


def iter_relationships_by_type(
    object_set: spdx3.SHACLObjectSet,
    rel_type: str,
) -> Iterator[tuple[str, list[str]]]:
    """
    Yield (from_id, to_ids_list) for each relationship of the specified relationship type.
    """
    for _, from_id, to_ids in iter_relationship_objects_by_type(object_set, rel_type):
        yield from_id, to_ids


def iter_relationship_objects_by_type(
    object_set: spdx3.SHACLObjectSet,
    rel_type: str,
) -> Iterator[tuple[spdx3.Relationship, str, list[str]]]:
    """
    Yield each relationship of a type, with the IDs of its ends.

    Args:
        object_set: The SPDX 3 object set.
        rel_type: The relationship type, such as ``contains``.

    Yields:
        tuple[spdx3.Relationship, str, list[str]]: The relationship, its
            ``from`` ID and its ``to`` IDs. One without either is left out.
    """

    for obj in object_set.foreach_type(spdx3.Relationship):
        _rel_type = getattr(obj, "relationshipType", "")
        # Remove the IRI prefix of entry name before compare
        if not _rel_type or _rel_type.split("/")[-1] != rel_type:
            continue
        from_: str | spdx3.Element | None = obj.from_
        to_elements: spdx3.ListProxy[Union[str, spdx3.Element]] = obj.to
        if not from_ or not to_elements:
            continue

        from_id = get_spdx3_element_id(from_)
        to_ids = []
        for to_item in to_elements:
            to_id = get_spdx3_element_id(to_item)
            if to_id:
                to_ids.append(to_id)

        if from_id and to_ids:
            yield obj, from_id, to_ids


def get_all_packages(object_set: spdx3.SHACLObjectSet) -> set[spdx3.software_Package]:
    """
    Retrieve all /Software/Package objects from an SHACLObjectSet.

    This includes instances of software_Package and its subclasses,
    such as ai_AIPackage and dataset_DatasetPackage.
    """
    packages: set[spdx3.software_Package] = set(
        object_set.foreach_type(spdx3.software_Package)
    )
    return packages


def get_all_package_ids(
    object_set: spdx3.SHACLObjectSet, reachable_ids: set[str] | None = None
) -> set[str]:
    """Retrieve spdxId for all /Software/Package objects from an SHACLObjectSet."""
    return {
        spdx_id
        for _name, spdx_id, _ in iter_objects_with_property(
            object_set, spdx3.software_Package, "spdxId", reachable_ids
        )
        if spdx_id
    }


def get_all_element_ids(
    object_set: spdx3.SHACLObjectSet, reachable_ids: set[str] | None = None
) -> set[str]:
    """Retrieve spdxId for all SPDX 3 Element objects from an SHACLObjectSet."""
    return {
        spdx_id
        for _name, spdx_id, _ in iter_objects_with_property(
            object_set, spdx3.Element, "spdxId", reachable_ids
        )
        if spdx_id
    }


def get_distribution_artifacts_map(
    object_set: spdx3.SHACLObjectSet,
) -> dict[str, list[spdx3.software_File]]:
    """
    Create a mapping of package spdxId to their linked software_File distribution artifacts.

    Returns:
        dict[str, list[spdx3.software_File]]: A dictionary mapping package spdxId to a list of
        linked software_File objects.
    """
    artifact_map: dict[str, list[spdx3.software_File]] = {}

    file_map: dict[str, spdx3.software_File] = {}
    for file_obj in object_set.foreach_type(spdx3.software_File):
        file_id = getattr(file_obj, "spdxId", "")
        if file_id:
            file_map[file_id] = file_obj

    for from_id, to_ids in iter_relationships_by_type(
        object_set, "hasDistributionArtifact"
    ):
        files = [file_map[to_id] for to_id in to_ids if to_id in file_map]
        if files:
            artifact_map.setdefault(from_id, []).extend(files)

    return artifact_map


def get_distribution_artifact_ids(
    object_set: spdx3.SHACLObjectSet,
) -> dict[str, list[str]]:
    """
    Map each element to the IDs its ``hasDistributionArtifact`` links point to.

    Every target counts, whether or not it is a ``software_File`` defined in
    the document, except ``NoneElement``, which states that there is none.

    Args:
        object_set: The SPDX 3 objects.

    Returns:
        dict[str, list[str]]: Element SPDX ID to its distribution artifact IDs;
            an element with no such link, or only a link to ``NoneElement``,
            is not included.
    """
    none_iri = spdx3.IndividualElement.NAMED_INDIVIDUALS["NoneElement"]
    target_map: dict[str, list[str]] = {}
    for from_id, to_ids in iter_relationships_by_type(
        object_set, "hasDistributionArtifact"
    ):
        targets = [to_id for to_id in to_ids if to_id != none_iri]
        if targets:
            target_map.setdefault(from_id, []).extend(targets)
    return target_map


def get_package_ids_with_purpose(
    object_set: spdx3.SHACLObjectSet, purposes: set[str]
) -> set[str]:
    """
    Get the packages that state one of the given software purposes.

    Args:
        object_set: The SPDX 3 objects.
        purposes: Purpose names, such as ``executable`` or ``archive``.

    Returns:
        set[str]: SPDX IDs of the packages with one of ``purposes`` as their
            primary or an additional purpose.
    """
    ids: set[str] = set()
    for pkg in object_set.foreach_type(spdx3.software_Package):
        stated: list[str] = [
            getattr(pkg, "software_primaryPurpose", None) or "",
            *(getattr(pkg, "software_additionalPurpose", None) or []),
        ]
        if {purpose.rsplit("/", 1)[-1] for purpose in stated} & purposes:
            ids.add(get_spdx3_element_id(pkg))
    return ids


def has_sha512_hash(file_obj: spdx3.SHACLObject) -> bool:
    """
    Check if a software_File has a SHA-512 hash declared in its verifiedUsing property.
    """
    verified_using = getattr(file_obj, "verifiedUsing", [])
    for verification in verified_using:
        if isinstance(verification, spdx3.Hash):
            algorithm = getattr(verification, "algorithm", "")
            hash_value = getattr(verification, "hashValue", "")

            if algorithm and "sha512" in algorithm.lower() and hash_value:
                return True

    return False


def get_dependency_relationships_stated_completeness(
    object_set: spdx3.SHACLObjectSet,
) -> dict[str, list[str | None]]:
    """
    Get the stated completeness of each dependency relationship.

    Dependency relationships are those of type ``contains`` or ``dependsOn``.
    Unlike :func:`get_dependency_relationships_completeness`, an absent
    ``completeness`` is kept as None.

    Args:
        object_set: The SPDX 3 object set.

    Returns:
        dict[str, list[str | None]]: A dictionary mapping each relationship's
        ``from`` SPDX ID to the ``completeness`` of each of its dependency
        relationships (``complete``, ``incomplete`` or ``noAssertion``), or
        None where ``completeness`` is absent.
    """
    completeness_map: dict[str, list[str | None]] = {}

    for obj in object_set.foreach_type(spdx3.Relationship):
        rel_type = getattr(obj, "relationshipType", "")
        if not rel_type:
            continue

        # Remove the IRI prefix of entry name before compare
        rel_type_name = rel_type.rsplit("/", maxsplit=1)[-1]
        if rel_type_name not in ("contains", "dependsOn"):
            continue

        from_id = get_spdx3_element_id(getattr(obj, "from_", None))
        if from_id:
            completeness_iri = getattr(obj, "completeness", None)
            completeness_map.setdefault(from_id, []).append(
                completeness_iri.rsplit("/", maxsplit=1)[-1]
                if completeness_iri
                else None
            )

    return completeness_map


def get_dependency_relationships_completeness(
    object_set: spdx3.SHACLObjectSet,
) -> dict[str, list[str]]:
    """
    Extract the completeness attribute for all dependency
    relationships ('contains', 'dependsOn') in the SPDX 3 document.

    An absent ``completeness`` is reported as ``noAssertion``.

    Args:
        object_set: The SPDX 3 object set.

    Returns:
        dict[str, list[str]]: A dictionary mapping each relationship's
        ``from`` SPDX ID to the ``completeness`` of each of its dependency
        relationships (``complete``, ``incomplete`` or ``noAssertion``).
    """
    return {
        from_id: [value or "noAssertion" for value in values]
        for from_id, values in get_dependency_relationships_stated_completeness(
            object_set
        ).items()
    }


def parse_spdx3_file(file_path: str) -> tuple[spdx3.SHACLObjectSet | None, list[str]]:
    """
    Parse SPDX 3 SBOM document.

    Returns:
        tuple[spdx3.SHACLObjectSet | None, list[str]]: A tuple containing the parsed
            SHACLObjectSet (or None if parsing failed) and a list of parsing error strings.
    """
    parsing_errors: list[str] = []

    if not file_path or file_path.strip() == "":
        logging.error("No file path provided.")
        return None, parsing_errors

    if not os.path.exists(file_path):
        logging.error("File not found: %s", file_path)
        return None, parsing_errors

    object_set: spdx3.SHACLObjectSet = spdx3.SHACLObjectSet()
    try:
        with open(file_path, "rb") as f:
            spdx3.JSONLDDeserializer().read(f, object_set)
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        NotImplementedError,
        RecursionError,
    ) as err:
        # json.JSONDecodeError is a ValueError; RecursionError is deeply nested
        # JSON. JSON that is not SPDX 3 JSON-LD raises the others, e.g.
        # NotImplementedError for an abstract type.
        logging.warning("SPDX3 deserialization failed: %s", err)
        parsing_errors.append(str(err))
        return None, parsing_errors

    return object_set, parsing_errors
