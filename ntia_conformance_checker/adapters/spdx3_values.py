# SPDX-FileCopyrightText: 2026 SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""What a value of an SPDX 3 property says, whatever the document."""

from collections.abc import Iterable
from typing import Any

from spdx_python_model.bindings import v3_0_1 as spdx3

from ntia_conformance_checker.spdx3_utils import (
    SPDX3_INDIVIDUAL_ALIASES,
    get_spdx3_attribute_name,
)

from .adapter_interface import is_blank_string

_ELEMENT_INDIVIDUALS = spdx3.IndividualElement.NAMED_INDIVIDUALS
_LICENSE_INDIVIDUALS = spdx3.expandedlicensing_IndividualLicensingInfo.NAMED_INDIVIDUALS

# No-assertion individuals: the IRIs of NoAssertionElement and NoAssertionLicense,
# the alias of the latter, and the compact names of both.
# None individuals state "none", so are not blank.
_BLANK_INDIVIDUALS: frozenset[str] = frozenset(
    {
        _ELEMENT_INDIVIDUALS["NoAssertionElement"],
        _LICENSE_INDIVIDUALS["NoAssertionLicense"],
        "NoAssertionElement",
        "expandedlicensing_NoAssertionLicense",
    }
    | {
        alias
        for alias, iri in SPDX3_INDIVIDUAL_ALIASES.items()
        if iri.endswith("/NoAssertionLicense")
    }
)

# Properties that hold what a non-element object of the document says: Hash,
# ExternalIdentifier, ExternalRef and ExternalMap.
_CONTENT_PROPERTIES = ("hashValue", "identifier", "locator", "externalSpdxId")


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
    if isinstance(value, (str, spdx3.SHACLObject)):
        return [value]
    return list(value or [])


def _is_stated(value: object, noassertion: bool = False) -> bool:
    """
    Check whether an SPDX 3 property value says something.

    Args:
        value: A value of the property, or the list of its values.
        noassertion: Whether ``NOASSERTION`` strings say nothing.

    Returns:
        bool: True for a string or reference that is not blank or a no-assertion
            individual; for an agent or tool with a name; for any other object,
            unless its content says nothing; and for a list with such a value.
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
        content = [getattr(value, p) for p in _CONTENT_PROPERTIES if hasattr(value, p)]
        return not content or any(_is_stated(item, noassertion) for item in content)
    return isinstance(value, Iterable) and any(
        _is_stated(item, noassertion) for item in value
    )
