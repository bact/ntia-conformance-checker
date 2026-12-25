# SPDX-FileCopyrightText: 2026 SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""SPDX 2.x specific data extraction adapter."""

import re
from collections.abc import Sequence

from spdx_tools.spdx.model.actor import Actor, ActorType
from spdx_tools.spdx.model.checksum import ChecksumAlgorithm
from spdx_tools.spdx.model.document import Document
from spdx_tools.spdx.model.package import Package
from spdx_tools.spdx.model.spdx_no_assertion import SpdxNoAssertion
from spdx_tools.spdx.validation.validation_message import ValidationMessage

from ntia_conformance_checker.graph_utils import get_spdx2_root_ids

from .adapter_interface import (
    SbomAdapter,
    is_blank_string,
    is_hash_value,
    is_identifier,
)

# Element ids to the package fields of spdx-tools that can be NOASSERTION (SPDX
# 2.3.1 §7.5 "Package supplier field", §7.6 "Package originator field", §7.13
# "Concluded license field", §7.15 "Declared license field", §7.17 "Copyright
# text field").
_NO_ASSERTION_FIELDS = {
    "supplier": "supplier",
    "producer": "originator",
    "concluded_license": "license_concluded",
    "declared_license": "license_declared",
    "copyright_notice": "copyright_text",
}

# Types of the external references that identify a package (SPDX 2.3.1 §7.21
# "External reference field", Annex F), alone or as the URI of a listed type. The
# others, advisory, fix and url, locate information about it, and nothing says
# what a type of the category OTHER is, unless it has one of these names.
_IDENTIFIER_TYPE = re.compile(
    r"(?:https?://spdx\.org/rdf/references/)?"
    r"(?:cpe2[23]Type|swid|purl|maven-central|npm|nuget|bower|swh|gitoid)"
)

# The version in "Tool: toolidentifier-version" (SPDX 2.3.1 §6.8 "Creator field").
# A name can have a hyphen too, so what follows one is a version only if it is
# like "1.0" or "v1.0", or is, at the end, "10" or a commit hash with a digit.
_TOOL_VERSION = re.compile(r"\S-(?:[vV]?\d+(?:\.\d|$)|(?=[a-f]*\d)[0-9a-f]{7,64}$)")


def _is_blank(value: object, noassertion: bool = False) -> bool:
    """
    Check whether an SPDX 2 field value should be treated as blank.

    Blank means ``None``, ``SpdxNoAssertion``, or a blank string per
    :func:`is_blank_string`. spdx-tools keeps some keywords as plain strings,
    e.g. lowercase ``noassertion`` in ``copyrightText``.

    Args:
        value: The field value to check.
        noassertion: Whether ``NOASSERTION`` strings count as blank.

    Returns:
        bool: True if the value is considered blank.
    """
    if value is None or isinstance(value, SpdxNoAssertion):
        return True
    return is_blank_string(value, noassertion)


def _is_tool(value: object) -> bool:
    """Check whether a field value is a ``Tool``, which only a creator can be
    (SPDX 2.3.1 §6.8 "Creator field")."""
    return isinstance(value, Actor) and value.actor_type is ActorType.TOOL


def _has_element(package: Package, element_id: str) -> bool:
    """
    Check if a package has an element that only rules read.

    Args:
        package: The package.
        element_id: The element id.

    Returns:
        bool: True for ``producer`` if there is an originator, not a tool, with a
            name that is not blank or ``NOASSERTION``; for ``cryptographic_hash``
            and ``hash_algorithm`` if there is a checksum, which has both, of any
            algorithm but ADLER32, which is not cryptographic; for
            ``software_identifier`` if there is an external reference of an
            ``_IDENTIFIER_TYPE`` whose locator ``is_identifier``.

    Raises:
        ValueError: If it is another element.
    """
    match element_id:
        case "producer":
            name = getattr(package.originator, "name", package.originator)
            return not _is_blank(name, noassertion=True) and not _is_tool(
                package.originator
            )
        case "cryptographic_hash" | "hash_algorithm":
            return any(
                item.algorithm is not ChecksumAlgorithm.ADLER32
                and is_hash_value(item.value)
                for item in package.checksums
            )
        case "software_identifier":
            return any(
                _IDENTIFIER_TYPE.fullmatch(ref.reference_type)
                and is_identifier(ref.locator, ref.reference_type.endswith("purl"))
                for ref in package.external_references
            )
    raise ValueError(f"Cannot evaluate component element {element_id!r}")


class Spdx2Adapter(SbomAdapter):
    """Adapter for extracting data from SPDX 2.x documents."""

    def __init__(self, doc: Document) -> None:
        self.doc = doc

    def get_doc_spec_version(self) -> str | None:
        doc_creation_info = getattr(self.doc, "creation_info", None)
        if doc_creation_info:
            return getattr(doc_creation_info, "spdx_version", None)
        return None

    def check_author(self) -> bool:
        # Note that the spdx-tools's parser will raise an SPDXParsingError
        # anyway, if the document does not contain a creator.
        # So in practice, this section should always return True
        doc_creation_info = getattr(self.doc, "creation_info", None)
        if doc_creation_info:
            return bool(getattr(doc_creation_info, "creators", []))
        return False

    def has_author_of_type(self, agent_types: Sequence[str]) -> bool:
        # SPDX 2.3.1 §6.8 "Creator field": a creator is a Person, an
        # Organization or a Tool.
        creation_info = getattr(self.doc, "creation_info", None)
        return any(
            creator.actor_type.name.capitalize() in agent_types
            and not _is_blank(creator.name, noassertion=True)
            for creator in getattr(creation_info, "creators", [])
        )

    def check_timestamp(self) -> bool:
        # Note that the spdx-tools's parser will raise an SPDXParsingError,
        # if the document does not contain a timestamp.
        # So in practice, this section should always return True.
        doc_creation_info = getattr(self.doc, "creation_info", None)
        if doc_creation_info:
            return bool(getattr(doc_creation_info, "created", None))
        return False

    def get_sbom_name(self) -> str:
        doc_creation_info = getattr(self.doc, "creation_info", None)
        if doc_creation_info:
            return getattr(doc_creation_info, "name", "")
        return ""

    def get_components_without_names(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        return [
            (package.name or "", package.spdx_id or "")
            for package in getattr(self.doc, "packages", [])
            if package.spdx_id in reachable_ids and _is_blank(package.name)
        ]

    def get_components_without_versions(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        return [
            (package.name or "", package.spdx_id or "")
            for package in getattr(self.doc, "packages", [])
            if package.spdx_id in reachable_ids and _is_blank(package.version)
        ]

    def get_components_without_suppliers(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        return [
            (package.name or "", package.spdx_id or "")
            for package in getattr(self.doc, "packages", [])
            if package.spdx_id in reachable_ids
            and _is_blank(package.supplier, noassertion=True)
        ]

    def get_components_without_identifiers(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        return [
            (package.name or "", package.spdx_id or "")
            for package in getattr(self.doc, "packages", [])
            if _is_blank(package.spdx_id)
        ]

    def get_components_without_concluded_licenses(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        # Note: concluded license is mandatory in SPDX-2.2 and SPDX-2.3
        return [
            (package.name or "", package.spdx_id or "")
            for package in getattr(self.doc, "packages", [])
            if package.spdx_id in reachable_ids
            and _is_blank(package.license_concluded, noassertion=True)
        ]

    def get_components_without_declared_licenses(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        return [
            (package.name or "", package.spdx_id or "")
            for package in getattr(self.doc, "packages", [])
            if package.spdx_id in reachable_ids
            and _is_blank(package.license_declared, noassertion=True)
        ]

    def get_components_without_copyright_texts(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        return [
            (package.name or "", package.spdx_id or "")
            for package in getattr(self.doc, "packages", [])
            if package.spdx_id in reachable_ids
            and _is_blank(package.copyright_text, noassertion=True)
        ]

    def get_components_without(
        self, element_id: str, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        return [
            (package.name or "", package.spdx_id or "")
            for package in self.doc.packages
            if package.spdx_id in reachable_ids
            and not _has_element(package, element_id)
        ]

    def has_document_element(self, element_id: str) -> bool:
        names = [
            creator.name.strip()
            for creator in self.doc.creation_info.creators
            if creator.actor_type is ActorType.TOOL
            and not _is_blank(creator.name, noassertion=True)
        ]
        match element_id:
            case "tool_name":
                return bool(names)
            case "tool_version":
                return any(map(_TOOL_VERSION.search, names))
        return super().has_document_element(element_id)

    def get_components_of_kind(
        self, kind: str, reachable_ids: set[str] | None
    ) -> list[tuple[str, str]]:
        if kind not in ("component", "system"):
            return super().get_components_of_kind(kind, reachable_ids)
        root_ids = get_spdx2_root_ids(self.doc) if kind == "system" else None
        return [
            (package.name or "", package.spdx_id or "")
            for package in getattr(self.doc, "packages", [])
            if (reachable_ids is None or package.spdx_id in reachable_ids)
            and (root_ids is None or package.spdx_id in root_ids)
        ]

    def get_ids_with_no_assertion_for(self, attribute: str) -> set[str]:
        field = _NO_ASSERTION_FIELDS[attribute]
        values = [(p.spdx_id, getattr(p, field)) for p in self.doc.packages]
        return {
            spdx_id
            for spdx_id, stated in values
            # An agent can have the name NOASSERTION
            for value in [stated.name if isinstance(stated, Actor) else stated]
            # An absent or empty field, unlike NOASSERTION, states nothing.
            if value is not None
            and not (attribute == "producer" and _is_tool(stated))
            and _is_blank(value, noassertion=True)
            and not is_blank_string(value)
        }

    def get_element_names(self) -> dict[str, str]:
        return {
            element.spdx_id: element.name
            for elements in (self.doc.packages, self.doc.files, self.doc.snippets)
            for element in elements
            if element.name and not _is_blank(element.name)
        }

    def get_total_number_components(self) -> int:
        """In SPDX 2, this returns the total count of packages."""
        return len(getattr(self.doc, "packages", []))

    def get_sbom_types(
        self, conformance_messages: list[ValidationMessage]
    ) -> list[str]:
        # SBOM type is only available in SPDX 3
        return []
