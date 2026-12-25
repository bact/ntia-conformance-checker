# SPDX-FileCopyrightText: 2026 SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Adapter for when parsing fails."""

from collections.abc import Sequence

from spdx_tools.spdx.validation.validation_message import ValidationMessage

from ntia_conformance_checker.model import RelationshipPattern

from .adapter_interface import SbomAdapter


# pylint: disable-next=too-many-public-methods
class NullAdapter(SbomAdapter):
    """Adapter returning defaults, used when parsing fails."""

    def get_doc_spec_version(self) -> str | None:
        return None

    def check_author(self) -> bool:
        return False

    def has_author_of_type(self, agent_types: Sequence[str]) -> bool:
        return False

    def check_timestamp(self) -> bool:
        return False

    def get_sbom_name(self) -> str:
        return ""

    def get_components_without_names(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        return []

    def get_components_without_versions(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        return []

    def get_components_without_suppliers(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        return []

    def get_components_without_identifiers(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        return []

    def get_components_without_concluded_licenses(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        return []

    def get_components_without_declared_licenses(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        return []

    def get_components_without_copyright_texts(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        return []

    def get_components_without(
        self, element_id: str, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        return []

    def has_document_element(self, element_id: str) -> bool:
        return False

    def get_components_of_kind(
        self, kind: str, reachable_ids: set[str] | None
    ) -> list[tuple[str, str]]:
        return []

    def get_components_without_properties(
        self,
        kind: str,
        properties: Sequence[str],
        reachable_ids: set[str],
        via: Sequence[str] = (),
    ) -> list[tuple[str, str]]:
        return []

    def get_components_without_relationships(
        self, kind: str, pattern: RelationshipPattern, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        return []

    def get_components_without_relationship_statements(
        self,
        kind: str,
        pattern: RelationshipPattern,
        has: Sequence[str],
        reachable_ids: set[str],
    ) -> list[tuple[str, str]]:
        return []

    def get_ids_with_no_assertion_for(self, attribute: str) -> set[str]:
        return set()

    def document_declares(self, properties: Sequence[str]) -> bool:
        return False

    def get_total_number_components(self) -> int:
        return 0

    def get_sbom_types(
        self, conformance_messages: list[ValidationMessage]
    ) -> list[str]:
        return []
