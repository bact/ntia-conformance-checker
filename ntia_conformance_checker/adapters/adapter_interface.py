# SPDX-FileCopyrightText: 2026 SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Blueprint interface for SBOM adapters."""

from abc import ABC, abstractmethod
from collections.abc import Sequence

from spdx_tools.spdx.validation.validation_message import ValidationMessage

from ntia_conformance_checker.model import RelationshipPattern
from ntia_conformance_checker.spec import SpecKind

_SPDX3_ONLY = (
    "Cannot evaluate an SPDX 3 property or relationship on this SBOM; "
    "limit the spec with sbom_specs: [spdx3]"
)


def is_blank_string(value: object, noassertion: bool = False) -> bool:
    """
    Check whether a value is a blank string.

    Blank means whitespace-only, or ``NOASSERTION`` (any case) when
    ``noassertion`` is set. Use ``noassertion`` only for fields where the SPDX
    specification defines it (supplier, license, copyright). ``NONE`` is a
    statement, so it is not blank.

    Args:
        value: The value to check.
        noassertion: Whether ``NOASSERTION`` counts as blank.

    Returns:
        bool: True if ``value`` is a blank string.
    """
    if not isinstance(value, str):
        return False
    text = value.strip().upper()
    return not text or (noassertion and text == "NOASSERTION")


# pylint: disable-next=too-many-public-methods
class SbomAdapter(ABC):
    """Abstract base class defining the standard interface for all SBOM adapters."""

    @abstractmethod
    def get_doc_spec_version(self) -> str | None:
        """Retrieve the document's specification version."""

    def check_doc_version(self) -> bool:
        """Check if the document's specification version exists."""
        return bool(self.get_doc_spec_version())

    @abstractmethod
    def check_author(self) -> bool:
        """
        Check if the SBOM names any creator.

        What it is does not matter: on SPDX 2 a tool counts too. See
        :meth:`has_author_of_type` for a named person or organization.
        """

    @abstractmethod
    def has_author_of_type(self, agent_types: Sequence[str]) -> bool:
        """
        Check if a named agent of some types is an author of the SBOM data.

        Args:
            agent_types: ``Person`` and/or ``Organization``, as SPDX 2 and SPDX 3
                both call them.

        Returns:
            bool: True if there is an author of one of the types whose name is
                not blank or ``NOASSERTION``.
        """

    @abstractmethod
    def check_timestamp(self) -> bool:
        """Check if the SBOM creation timestamp exists."""

    @abstractmethod
    def get_sbom_name(self) -> str:
        """Retrieve the name of the SBOM."""

    @abstractmethod
    def get_components_without_names(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        """
        Retrieve components missing a name.

        Returns:
            list[tuple[str, str]]: A list of tuples of the form
            (component_name, spdx_id). Consumers should extract the
            preferred value (name or SPDX ID) as needed.
        """

    @abstractmethod
    def get_components_without_versions(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        """
        Retrieve components missing version information.

        Returns:
            list[tuple[str, str]]: A list of tuples of the form
            (component_name, spdx_id). Consumers should extract the
            preferred value (name or SPDX ID) as needed.
        """

    @abstractmethod
    def get_components_without_suppliers(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        """
        Retrieve components missing supplier information.

        Returns:
            list[tuple[str, str]]: A list of tuples of the form
            (component_name, spdx_id). Consumers should extract the
            preferred value (name or SPDX ID) as needed.
        """

    @abstractmethod
    def get_components_without_identifiers(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        """
        Retrieve components missing unique identifiers (SPDX IDs).

        Returns:
            list[tuple[str, str]]: A list of tuples of the form
            (component_name, spdx_id). Consumers should extract the
            preferred value (name or SPDX ID) as needed.
        """

    @abstractmethod
    def get_components_without_concluded_licenses(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        """
        Retrieve components missing a concluded license.

        Returns:
            list[tuple[str, str]]: A list of tuples of the form
            (component_name, spdx_id). Consumers should extract the
            preferred value (name or SPDX ID) as needed.
        """

    @abstractmethod
    def get_components_without_declared_licenses(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        """
        Retrieve components missing a declared license.

        Returns:
            list[tuple[str, str]]: A list of tuples of the form
            (component_name, spdx_id). Consumers should extract the
            preferred value (name or SPDX ID) as needed.
        """

    @abstractmethod
    def get_components_without_copyright_texts(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        """
        Retrieve components missing a copyright text.

        Returns:
            list[tuple[str, str]]: A list of tuples of the form
            (component_name, spdx_id). Consumers should extract the
            preferred value (name or SPDX ID) as needed.
        """

    def define_kind(self, kind: SpecKind) -> None:
        """
        Say which components are of a kind, in place of what the adapter says.

        Args:
            kind: The kind and its SPDX 3 types. An adapter of another SBOM
                specification has no such types, so it leaves the kind as it is.
        """

    def get_components_of_kind(
        self, kind: str, reachable_ids: set[str] | None
    ) -> list[tuple[str, str]]:
        """
        Retrieve the components of a kind.

        Args:
            kind: A key of :data:`~.spdx3_utils.SPDX3_KIND_CLASSES`; if the SBOM
                is SPDX 2, only ``component`` or ``system``.
            reachable_ids: Only components with these IDs; None for any.

        Returns:
            list[tuple[str, str]]: (component_name, spdx_id) of each component.

        Raises:
            ValueError: If the SBOM specification does not tell the kind.
        """
        raise ValueError(_SPDX3_ONLY)

    def has_only_excluded_roots(self, kind: str) -> bool:
        """
        Check if the SBOM is about packages that :meth:`define_kind` leaves out.

        Args:
            kind: A kind that is a root of the SBOM.

        Returns:
            bool: True if a root of the SBOM is a package, and every such root is
                of one of the ``not_types`` of the kind.
        """
        del kind
        return False

    def get_components_without_properties(
        self,
        kind: str,
        properties: Sequence[str],
        reachable_ids: set[str],
        via: Sequence[str] = (),
    ) -> list[tuple[str, str]]:
        """
        Retrieve components of a kind that have none of some SPDX 3 properties.

        Args:
            kind: A key of :data:`~.spdx3_utils.SPDX3_KIND_CLASSES`.
            properties: SPDX 3 property names; ``name/value`` for a value of a
                vocabulary, such as ``software_primaryPurpose/container``;
                ``a.b`` for a property ``b`` of the value of ``a``, such as
                ``originatedBy.name``; or ``name@Type``, alone or in a path, for
                a value of that type, such as ``verifiedUsing@Hash.hashValue``.
            reachable_ids: IDs of the components to check.
            via: Relationship types; a property of an element that the
                component has such a relationship to also counts.

        Returns:
            list[tuple[str, str]]: (component_name, spdx_id) of each component.

        Raises:
            ValueError: If the SBOM is not SPDX 3.
        """
        raise ValueError(_SPDX3_ONLY)

    def get_components_without_relationships(
        self, kind: str, pattern: RelationshipPattern, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        """
        Retrieve components of a kind that are in no relationship of a pattern.

        A relationship counts if its other end is another element, which the
        document defines or imports, or a "none" individual, and not a
        no-assertion value. A component at that end must be reachable if it is
        the ``from`` end, as what an unreachable component states is ignored;
        an element that is not a component, such as a Build, need not be. Only
        an element that the document defines can match ``pattern.target``.

        Args:
            kind: A key of :data:`~.spdx3_utils.SPDX3_KIND_CLASSES`.
            pattern: The relationships that count, seen from the component.
            reachable_ids: IDs of the components to check.

        Returns:
            list[tuple[str, str]]: (component_name, spdx_id) of each component.

        Raises:
            ValueError: If the SBOM is not SPDX 3.
        """
        raise ValueError(_SPDX3_ONLY)

    def get_element_names(self) -> dict[str, str]:
        """
        Get the names of the elements that the SBOM defines.

        Returns:
            dict[str, str]: SPDX ID to name. An element without a name is left
                out.
        """
        return {}

    def get_ids_with_no_assertion(
        self, properties: Sequence[str], relationships: Sequence[str]
    ) -> set[str]:
        """
        Retrieve the components that state "no assertion" for some information.

        Args:
            properties: SPDX 3 properties, as in
                :meth:`get_components_without_properties`; the first property
                of a path is read.
            relationships: SPDX 3 relationship types.

        Returns:
            set[str]: SPDX ID of each component with a no-assertion value in
                one of the properties, or at the ``to`` end of one of the
                relationships. A blank or absent value is not one, nor is one
                that the property does not allow.

        Raises:
            ValueError: If the SBOM is not SPDX 3.
        """
        raise ValueError(_SPDX3_ONLY)

    @abstractmethod
    def get_ids_with_no_assertion_for(self, attribute: str) -> set[str]:
        """
        Retrieve the components that state "no assertion" for an element.

        Args:
            attribute: A component element id in
                :data:`~ntia_conformance_checker.model.NO_ASSERTION_ELEMENT_IDS`.

        Returns:
            set[str]: SPDX ID of each component. A blank or absent value is not
                a statement.
        """

    def without_imported(self) -> "SbomAdapter":
        """
        Get an adapter of the same SBOM to which imported elements say nothing.

        Returns:
            SbomAdapter: The adapter. An element counts only if the SBOM or the
                SPDX 3 model defines it, or it is a listed license.

        Raises:
            ValueError: If the SBOM is not SPDX 3.
        """
        raise ValueError(_SPDX3_ONLY)

    def document_declares(self, properties: Sequence[str]) -> bool:
        """
        Check if the document or its creation information has an SPDX 3 property.

        Args:
            properties: SPDX 3 properties, as in
                :meth:`get_components_without_properties`.

        Returns:
            bool: True if at least one of the properties has a value.

        Raises:
            ValueError: If the SBOM is not SPDX 3.
        """
        raise ValueError(_SPDX3_ONLY)

    @abstractmethod
    def get_total_number_components(self) -> int:
        """
        Retrieve total number of components.

        Returns:
            int: The total number of components.
        """

    @abstractmethod
    def get_sbom_types(
        self, conformance_messages: list[ValidationMessage]
    ) -> list[str]:
        """Get SBOM types from the rootElement of the SpdxDocument.

        CISA Framing Software Component Transparency (2024) listed
        "SBOM type" as one of baseline attributes, see Table 1 (p. 22) in:
        https://www.cisa.gov/resources-tools/resources/framing-software-component-transparency-2024
        """
