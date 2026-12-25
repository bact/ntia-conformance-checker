# SPDX-FileCopyrightText: 2026 SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""SPDX 2.x specific data extraction adapter."""

from collections.abc import Sequence

from spdx_tools.spdx.model.actor import Actor
from spdx_tools.spdx.model.document import Document
from spdx_tools.spdx.model.spdx_no_assertion import SpdxNoAssertion
from spdx_tools.spdx.validation.validation_message import ValidationMessage

from ntia_conformance_checker.graph_utils import get_spdx2_root_ids

from .adapter_interface import SbomAdapter, is_blank_string

# Element ids to the package fields of spdx-tools that can be NOASSERTION (SPDX
# 2.3.1 §7.5 "Package supplier field", §7.13 "Concluded license field", §7.15
# "Declared license field", §7.17 "Copyright text field").
_NO_ASSERTION_FIELDS = {
    "supplier": "supplier",
    "concluded_license": "license_concluded",
    "declared_license": "license_declared",
    "copyright_notice": "copyright_text",
}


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
