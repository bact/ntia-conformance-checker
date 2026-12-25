# SPDX-FileCopyrightText: 2026 SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""What a value of an SPDX 3 property says, whatever the document."""

from collections.abc import Iterable
from typing import Any

from spdx_python_model.bindings import v3_0_1 as spdx3

from ntia_conformance_checker.spdx3_utils import (
    SPDX3_INDIVIDUAL_ALIASES,
    SPDX3_TYPED_PROPERTIES,
    SPDX3_VALUE_FORMS,
    get_spdx3_attribute_name,
)

from .adapter_interface import is_blank_string, is_hash_value, is_identifier

# No-assertion individuals: the IRIs of NoAssertionElement, NoAssertionLicense
# and the noAssertion entry of every vocabulary that has one, such as SPDX 3.0.1
# Core/Vocabularies/SupportType and Dataset/Vocabularies/DatasetType; the alias
# of NoAssertionLicense; and the compact names of the first two.
# None individuals state "none", so are not blank.
_BLANK_INDIVIDUALS: frozenset[str] = frozenset(
    {
        iri
        for cls in spdx3.SHACLObject.CLASSES.values()
        for name, iri in cls.NAMED_INDIVIDUALS.items()
        if name.lower().startswith("noassertion")
    }
    | {
        alias
        for alias, iri in SPDX3_INDIVIDUAL_ALIASES.items()
        if iri.endswith("/NoAssertionLicense")
    }
    | {"NoAssertionElement", "expandedlicensing_NoAssertionLicense"}
)

# External identifier types that do not identify the component that has them,
# but a flaw, a mailbox, a security matter or a URI scheme (SPDX 3.0.1
# Core/Vocabularies/ExternalIdentifierType).
_NOT_COMPONENT_IDENTIFIER_TYPES = frozenset(
    {"cve", "email", "securityOther", "urlScheme"}
)

# Entries of SPDX 3.0.1 Core/Vocabularies/HashAlgorithm that are not cryptographic
# hash algorithms: a checksum, two signature schemes and a key encapsulation
# mechanism, by the documents that the vocabulary links to.
_NOT_CRYPTOGRAPHIC_HASHES = frozenset(
    {"adler32", "crystalsDilithium", "crystalsKyber", "falcon"}
)

# Classes of the objects that identify or locate something, and the properties
# that hold what they say.
_IDENTIFYING_CLASSES = (
    spdx3.software_ContentIdentifier,
    spdx3.ExternalIdentifier,
    spdx3.ExternalRef,
)
_IDENTIFYING_PROPERTIES = ("software_contentIdentifierValue", "identifier", "locator")

# Properties that hold what another non-element object says: DictionaryEntry (but
# see _KEY_ONLY_PROPERTIES), ExternalMap, EnergyConsumption and
# EnergyConsumptionDescription.
_CONTENT_PROPERTIES = (
    "value",
    "externalSpdxId",
    "ai_finetuningEnergyConsumption",
    "ai_inferenceEnergyConsumption",
    "ai_trainingEnergyConsumption",
    "ai_energyQuantity",
)


def _is_blank(value: object, noassertion: bool = False) -> bool:
    """
    Check whether an SPDX 3 field value should be treated as blank.

    Blank means falsy (``None``, ``""``, ...) or a blank string per
    :func:`is_blank_string`.

    Args:
        value: The field value to check.
        noassertion: Whether ``NOASSERTION`` strings count as blank.

    Returns:
        bool: True if the value is considered blank.
    """
    return not value or is_blank_string(value, noassertion)


def _is_blank_ref(value: object) -> bool:
    """
    Check whether an SPDX 3 element reference should be treated as blank.

    A reference is blank when it is blank per :func:`_is_blank` (with
    ``noassertion``), or when it points to ``NoAssertionElement`` or
    ``NoAssertionLicense`` (or its alias), as an IRI or an element object.

    Args:
        value: The reference to check (IRI string or element object).

    Returns:
        bool: True if the reference is considered blank.
    """
    ref = getattr(value, "spdxId", value)
    return _is_blank(value, noassertion=True) or (
        isinstance(ref, str) and ref.strip() in _BLANK_INDIVIDUALS
    )


def is_blank_license_expression(obj: object) -> bool:
    """
    Check whether an object is a license expression without license information.

    Args:
        obj: The object to check, e.g. a relationship target.

    Returns:
        bool: True if ``obj`` is a ``simplelicensing_LicenseExpression`` whose
        text is blank, ``NOASSERTION``, or names the
        ``NoAssertionLicense`` individual.
    """
    if not isinstance(obj, spdx3.simplelicensing_LicenseExpression):
        return False
    expr = getattr(obj, "simplelicensing_licenseExpression", "")
    return _is_blank(expr, noassertion=True) or (
        isinstance(expr, str) and expr.strip().upper() == "NOASSERTIONLICENSE"
    )


def _local_name(iri: object) -> str:
    """
    Get the entry name of a vocabulary IRI.

    Args:
        iri: The IRI, such as ``.../Software/SoftwarePurpose/model``.

    Returns:
        str: The last segment; empty if there is no IRI.
    """
    return str(iri or "").rsplit("/", maxsplit=1)[-1]


def _get_value(obj: object, prop: str) -> Any:
    """
    Get the value of a property of an SPDX 3 object.

    Args:
        obj: An SPDX 3 object.
        prop: The property name as in SPDX 3 JSON.

    Returns:
        Any: The value, or the list of its values; None if there is none.
    """
    return getattr(obj, get_spdx3_attribute_name(prop), None)


def _as_list(value: Any) -> list[Any]:
    """
    Get the values of a property.

    Args:
        value: The value of the property, or the list of its values.

    Returns:
        list[Any]: The values; empty if there is none.
    """
    if isinstance(value, (list, spdx3.ListProxy)):
        return list(value)
    return [] if value is None else [value]


def _values_of_type(value: Any, prop: str, wanted: str) -> list[object]:
    """
    Get the values of a property that are a vocabulary entry, or have it as type.

    Args:
        value: The value of the property, or the list of its values.
        prop: The property name.
        wanted: The name of the entry, such as ``container``.

    Returns:
        list[object]: The values that are the entry; for ``externalIdentifier``
            and ``externalRef``, the objects whose type is the entry.
    """
    _, type_prop = SPDX3_TYPED_PROPERTIES.get(prop, (None, ""))
    return [
        item
        for item in _as_list(value)
        if _local_name(getattr(item, type_prop, "") if type_prop else item) == wanted
    ]


def _identifies_component(identifier: spdx3.ExternalIdentifier) -> bool:
    """Check if the type of an external identifier is one that identifies the
    component that has it; see ``_NOT_COMPONENT_IDENTIFIER_TYPES``."""
    type_ = _local_name(identifier.externalIdentifierType)
    return type_ not in _NOT_COMPONENT_IDENTIFIER_TYPES


def _is_no_assertion(value: object) -> bool:
    """
    Check whether an SPDX 3 property value or reference is a no-assertion value.

    Args:
        value: The value: a string, an IRI or an object.

    Returns:
        bool: True for a no-assertion individual, a text of ``NOASSERTION``, and
            a license expression with that text, but not for an element with
            that name. A blank value says nothing, so it is not one.
    """
    if isinstance(value, spdx3.simplelicensing_LicenseExpression):
        text = value.simplelicensing_licenseExpression
        return is_blank_license_expression(value) and not _is_blank(text)
    return not _is_blank(value) and _is_blank_ref(value)


def _is_cryptographic_hash(
    value: spdx3.Hash | spdx3.PackageVerificationCode,
) -> bool:
    """Check whether an integrity method has the value of a cryptographic hash;
    see ``_NOT_CRYPTOGRAPHIC_HASHES``."""
    algorithm = _local_name(value.algorithm)
    return algorithm not in _NOT_CRYPTOGRAPHIC_HASHES and is_hash_value(value.hashValue)


def _identifying_texts(value: object) -> list[Any]:
    """Get what a content identifier, an external identifier or an external
    reference holds in its ``_IDENTIFYING_PROPERTIES``."""
    return [
        text
        for prop in _IDENTIFYING_PROPERTIES
        for text in _as_list(getattr(value, prop, None))
    ]


def _has_form(value: object, form: str) -> bool:
    """Check whether an external identifier or reference has a text of a form in
    ``SPDX3_VALUE_FORMS``."""
    pattern = SPDX3_VALUE_FORMS[form]
    return any(pattern.search(text) for text in _identifying_texts(value))


def _has_identifier(value: spdx3.SHACLObject) -> bool:
    """Check whether a content identifier, an external identifier or an external
    reference has a text that ``is_identifier``."""
    type_ = _local_name(getattr(value, "externalIdentifierType", ""))
    return any(
        is_identifier(text, package_url=type_ == "packageUrl")
        for text in _identifying_texts(value)
    )


def _has_content(value: spdx3.SHACLObject, noassertion: bool) -> bool:
    """Check whether an object that is not an agent or a tool says something; see
    ``_is_stated``."""
    if isinstance(value, (spdx3.Hash, spdx3.PackageVerificationCode)):
        return _is_cryptographic_hash(value)
    if isinstance(value, _IDENTIFYING_CLASSES):
        return _has_identifier(value)
    content = [getattr(value, p) for p in _CONTENT_PROPERTIES if hasattr(value, p)]
    return not content or any(_is_stated(item, noassertion) for item in content)


def _is_stated(value: object, noassertion: bool = False) -> bool:
    """
    Check whether an SPDX 3 property value says something.

    Args:
        value: A value of the property, or the list of its values.
        noassertion: Whether ``NOASSERTION`` strings say nothing.

    Returns:
        bool: True for a number, 0 included; for a string or reference that is
            not blank or a no-assertion individual; for an agent or tool with
            a name; for a cryptographic hash with a value; for an object that
            identifies or locates something, if it has an identifier; for any
            other object, unless its content says nothing; and for a list with
            such a value.
    """
    if value is None:
        return False
    if isinstance(value, str):
        return not (
            _is_blank(value, noassertion) or value.strip() in _BLANK_INDIVIDUALS
        )
    if isinstance(value, (spdx3.Agent, spdx3.Tool)):
        return _is_stated(value.name, noassertion)
    if isinstance(value, spdx3.SHACLObject):
        return _has_content(value, noassertion)
    if isinstance(value, Iterable):
        return any(_is_stated(item, noassertion) for item in value)
    return True
