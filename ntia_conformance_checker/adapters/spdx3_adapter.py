# SPDX-FileCopyrightText: 2026 SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""SPDX 3.x specific data extraction adapter."""

import re
from collections.abc import Callable, Iterator, Sequence
from functools import cached_property
from typing import Any, Union

from spdx_python_model.bindings import v3_0_1 as spdx3
from spdx_tools.spdx.validation.validation_message import (
    ValidationContext,
    ValidationMessage,
)

from ntia_conformance_checker.graph_utils import (
    _collect_spdx3_known_and_package_ids,
    get_spdx3_root_ids,
)
from ntia_conformance_checker.model import ElementPattern, RelationshipPattern
from ntia_conformance_checker.spdx3_utils import (
    SPDX3_INDIVIDUAL_ELEMENT_IRIS,
    SPDX3_KIND_CLASSES,
    SPDX3_NONE_AND_NOASSERTION_IRIS,
    SPDX3_NOT_LICENSE_IRIS,
    get_all_package_ids,
    get_all_packages,
    get_spdx3_element_id,
    get_spdx3_element_types,
    get_spdx3_object_properties,
    iter_objects_with_property,
    iter_relationship_objects_by_type,
    iter_relationships_by_type,
    split_spdx3_path_segment,
)
from ntia_conformance_checker.spec import SpecKind

from .adapter_interface import SbomAdapter, is_identifier
from .spdx3_values import (
    _as_list,
    _get_value,
    _has_form,
    _identifies_component,
    _is_blank,
    _is_blank_ref,
    _is_no_assertion,
    _is_stated,
    _local_name,
    _values_of_type,
    is_blank_license_expression,
)

# Relationships to a license (SPDX 3.0.1 Core/Vocabularies/RelationshipType).
_LICENSE_RELATIONSHIPS = frozenset({"hasConcludedLicense", "hasDeclaredLicense"})

# Element ids to the properties and the relationships that state them.
_NO_ASSERTION_SOURCES: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "supplier": (("suppliedBy",), ()),
    "concluded_license": ((), ("hasConcludedLicense",)),
    "declared_license": ((), ("hasDeclaredLicense",)),
    "copyright_notice": (("software_copyrightText",), ()),
}

# IRI of a license on the SPDX License List: "the canonical identifier is
# translated to a URI in RDF documents" (SPDX 3.0.1 Annex B "SPDX license
# expressions"). Whether the list has the identifier is not checked. The
# address of a page of the list (.html, .json) does not identify a license, and
# NONE and NOASSERTION are not on the list.
_LISTED_LICENSE_IRI = re.compile(
    r"https?://spdx\.org/licenses/"
    r"(?!(?:NONE|NOASSERTION)$)(?!.*\.(?:html|json)$)[A-Z0-9.+-]+",
    re.IGNORECASE,
)

# Dictionary properties whose entries say something by the key alone, as SPDX
# 3.0.1 Core/Classes/DictionaryEntry does not require a value. SPDX 3.0.1
# Dataset/Properties/sensor "Describes a sensor used for collecting the data",
# and the value is its calibration; other dictionary properties of a package,
# such as AI/Properties/hyperparameter ("Records a hyperparameter value"), are
# about the value.
_KEY_ONLY_PROPERTIES = frozenset({"dataset_sensor"})

# Properties for which the checker reads NOASSERTION as no value.
_NOASSERTION_PROPERTIES = frozenset(
    {
        "createdBy",
        "createdUsing",
        "originatedBy",
        "software_copyrightText",
        "suppliedBy",
    }
)


def _is_model(package: spdx3.software_Package) -> bool:
    """
    Check if an AI package is a model, not an application built around one.

    SPDX 3.0.1 AI/Classes/AIPackage describes "an AI application or trained AI
    model". Of the purposes in Software/Vocabularies/SoftwarePurpose, only
    ``application`` ("a software application") says that it is the former; the
    others, such as ``file`` or ``archive``, can also be how a model is
    packaged.

    Args:
        package: The AI package.

    Returns:
        bool: False if ``application`` is among its purposes and ``model`` is
            not; True otherwise, also if it states no purpose.
    """
    primary = package.software_primaryPurpose
    purposes = set(map(_local_name, [primary, *package.software_additionalPurpose]))
    return "application" not in purposes or "model" in purposes


def _has_walk(
    spdx_id: str, levels: Sequence[dict[str, set[str]]], walked: frozenset[str]
) -> bool:
    """
    Check if relationships lead from an element, one in each level.

    Args:
        spdx_id: The ID of the element.
        levels: The relationships of each step; see ``Spdx3Adapter._levels``.
        walked: IDs of the elements that led to this one.

    Returns:
        bool: True if there is a walk through all levels on which no element
            is there twice.
    """
    if not levels:
        return True
    walked = walked | {spdx_id}
    return any(
        far not in walked and _has_walk(far, levels[1:], walked)
        for far in levels[0].get(spdx_id, ())
    )


# pylint: disable-next=too-many-public-methods
class Spdx3Adapter(SbomAdapter):
    """Adapter for extracting data from SPDX 3.x documents."""

    def __init__(
        self,
        object_set: spdx3.SHACLObjectSet,
        spdx3_doc: spdx3.SpdxDocument | None,
        count_imported: bool = True,
    ) -> None:
        self.object_set = object_set
        self.spdx3_doc = spdx3_doc
        self._count_imported = count_imported
        self._kinds: dict[str, SpecKind] = {}

    def without_imported(self) -> SbomAdapter:
        adapter = Spdx3Adapter(self.object_set, self.spdx3_doc, count_imported=False)
        for kind in self._kinds.values():
            adapter.define_kind(kind)
        return adapter

    def get_doc_spec_version(self) -> str | None:
        doc_creation_info = getattr(self.spdx3_doc, "creationInfo", None)
        if doc_creation_info:
            return getattr(doc_creation_info, "specVersion", None)
        return None

    def check_doc_version(self) -> bool:
        return self._has_creation_value("specVersion")

    def check_author(self) -> bool:
        return self._has_creation_value("createdBy")

    def has_author_of_type(self, agent_types: Sequence[str]) -> bool:
        return self.document_declares([f"createdBy@{name}" for name in agent_types])

    def check_timestamp(self) -> bool:
        return self._has_creation_value("created")

    def _has_creation_value(self, name: str) -> bool:
        """
        Check if the creation information of the SBOM has a value.

        Args:
            name: A property of ``CreationInfo``.

        Returns:
            bool: True if it has one, by :meth:`_sbom_meets`.
        """
        return self._sbom_meets(
            lambda obj: bool(getattr(getattr(obj, "creationInfo", None), name, None))
        )

    def _sbom_meets(self, test: Callable[[Any], bool]) -> bool:
        """
        Check if what a file says about its SBOMs meets a test.

        Each ``Bom`` that is a root of the document is an SBOM (SPDX 3.0.1
        Core/Classes/Bom; an ``Sbom`` is one). What it does not say, the
        document that holds it can say for it. A root that the file does not
        define, such as an imported one, is skipped, as in :meth:`get_sbom_types`.

        Args:
            test: Takes the ``Bom`` or the ``SpdxDocument``.

        Returns:
            bool: True if the document, or every root ``Bom``, meets the test.
        """
        if not self.spdx3_doc:
            return False
        boms = [r for r in self.spdx3_doc.rootElement if isinstance(r, spdx3.Bom)]
        return test(self.spdx3_doc) or (bool(boms) and all(map(test, boms)))

    def get_sbom_name(self) -> str:
        return getattr(self.spdx3_doc, "name", "")

    def get_components_without_names(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        return [
            (name or "", spdx_id or "")
            for _, spdx_id, name in iter_objects_with_property(
                self.object_set,
                spdx3.software_Package,
                "name",
                reachable_ids,
            )
            if _is_blank(name)
        ]

    def get_components_without_versions(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        return [
            (name or "", spdx_id or "")
            for name, spdx_id, package_version in iter_objects_with_property(
                self.object_set,
                spdx3.software_Package,
                "software_packageVersion",
                reachable_ids,
            )
            if _is_blank(package_version)
        ]

    def get_components_without_suppliers(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        return [
            (name or "", spdx_id or "")
            for name, spdx_id, supplier in iter_objects_with_property(
                self.object_set,
                spdx3.software_Package,
                "suppliedBy",
                reachable_ids,
            )
            # Agent suppliers carry ``name``; bare IRI strings are checked as-is.
            if _is_blank_ref(supplier)
            or _is_blank(getattr(supplier, "name", supplier), noassertion=True)
        ]

    def get_components_without_identifiers(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        """
        Note that SPDX 3 requires identifiers for all elements,
        so this should not happen in a valid SPDX 3 document.
        The spdx-python-model JSON deserializer will raise a ValueError
        if any element is missing an identifier.
        """
        return [
            (name or "", spdx_id or "")
            for name, spdx_id, _ in iter_objects_with_property(
                self.object_set,
                spdx3.software_Package,
                "spdxId",
                reachable_ids=None,
            )
            if _is_blank(spdx_id)
        ]

    def _is_blank_license(self, ref: str) -> bool:
        """Check whether a license reference carries no license information."""
        return _is_blank_ref(ref) or is_blank_license_expression(
            self.object_set.find_by_id(ref)
        )

    def get_components_without_concluded_licenses(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        """
        Retrieve components missing a concluded license.

        Any reference that is not blank counts as a license, also one that the
        document does not define. :meth:`get_components_without_relationships`
        is stricter: the license must be defined, imported or listed.
        """
        return self._components_without_license("hasConcludedLicense", reachable_ids)

    def get_components_without_declared_licenses(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        return self._components_without_license("hasDeclaredLicense", reachable_ids)

    def _components_without_license(
        self, relationship: str, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        """Retrieve components without a relationship of a type to a license that
        is not blank."""
        has_license_ids: set[str] = {
            from_id
            for from_id, to_ids in iter_relationships_by_type(
                self.object_set, relationship
            )
            if any(not self._is_blank_license(to_id) for to_id in to_ids)
        }

        return [
            (name or "", spdx_id or "")
            for name, spdx_id, _ in iter_objects_with_property(
                self.object_set,
                spdx3.software_Package,
                "spdxId",
                reachable_ids,
            )
            if spdx_id not in has_license_ids
        ]

    def get_components_without_copyright_texts(
        self, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        return [
            (name or "", spdx_id or "")
            for name, spdx_id, copyright_text in iter_objects_with_property(
                self.object_set,
                spdx3.software_Package,
                "software_copyrightText",
                reachable_ids,
            )
            if _is_blank(copyright_text, noassertion=True)
        ]

    @cached_property
    def _known_and_package_ids(self) -> tuple[set[str], set[str]]:
        """IDs of the elements that the document defines or imports, and of the
        packages that it defines, also inside another object."""
        known_ids, _ = _collect_spdx3_known_and_package_ids(self.object_set)
        return known_ids, get_all_package_ids(self.object_set)

    @cached_property
    def _root_ids(self) -> set[str]:
        """IDs of the elements that the SBOM is about."""
        return get_spdx3_root_ids(self.object_set, self.spdx3_doc)

    def define_kind(self, kind: SpecKind) -> None:
        self._kinds[kind.name] = kind

    def _kind_classes(self, kind: str) -> tuple[tuple[type, ...], tuple[type, ...]]:
        """
        Get the classes that say if a package can be of a kind.

        Args:
            kind: A key of ``SPDX3_KIND_CLASSES``, or a kind of :meth:`define_kind`.

        Returns:
            tuple[tuple[type, ...], tuple[type, ...]]: The classes that the
                package must be of one of, and those that it must not be of:
                the types of :meth:`define_kind` if the kind was defined.
        """
        defined = self._kinds.get(kind)
        if defined is None:
            return SPDX3_KIND_CLASSES[kind], ()
        types = get_spdx3_element_types()
        return (
            tuple(types[name] for name in defined.types),
            tuple(types[name] for name in defined.not_types),
        )

    def _packages_of_kind(
        self, kind: str, reachable_ids: set[str] | None
    ) -> list[tuple[str, str, spdx3.software_Package]]:
        """
        Retrieve the packages of a kind.

        Args:
            kind: A key of ``SPDX3_KIND_CLASSES``, or a kind of :meth:`define_kind`.
            reachable_ids: Only packages with these IDs; None for any.

        Returns:
            list[tuple[str, str, spdx3.software_Package]]: Name, SPDX ID and
                package, sorted by name and ID.
        """
        classes, not_classes = self._kind_classes(kind)
        packages = [
            package
            for package in get_all_packages(self.object_set)
            if isinstance(package, classes) and not isinstance(package, not_classes)
        ]
        if kind == "ai_model":
            packages = [p for p in packages if _is_model(p)]
        defined = self._kinds.get(kind)
        if kind == "system" or (defined and defined.root):
            packages = [
                p for p in packages if get_spdx3_element_id(p) in self._root_ids
            ]
        if defined and defined.any_of:
            ids = self._ids_meeting(defined, reachable_ids)
            packages = [p for p in packages if get_spdx3_element_id(p) in ids]
        entries = [
            ((p.name or "").strip(), get_spdx3_element_id(p).strip(), p)
            for p in packages
        ]
        return sorted(
            (e for e in entries if reachable_ids is None or e[1] in reachable_ids),
            key=lambda entry: entry[:2],
        )

    def _ids_meeting(self, kind: SpecKind, reachable_ids: set[str] | None) -> set[str]:
        """
        Get the IDs of the packages that meet a condition of a kind.

        Args:
            kind: A kind with :attr:`~.spec.SpecKind.any_of`.
            reachable_ids: IDs of the components that the root reaches; what the
                others state is ignored. None: none is.

        Returns:
            set[str]: The IDs. Imported elements count as in the SBOM, also in an
                adapter :meth:`without_imported`, as they say what the kind of a
                component is, not that the component meets a rule.
        """
        adapter = self
        if not self._count_imported:
            adapter = Spdx3Adapter(self.object_set, self.spdx3_doc)
        packages = self._known_and_package_ids[1]
        floating_ids = set() if reachable_ids is None else packages - reachable_ids
        ids: set[str] = set()
        for condition in kind.conditions:
            ids |= adapter.get_package_ids_matching(condition, floating_ids)
        return ids

    def get_package_ids_matching(
        self, pattern: ElementPattern, floating_ids: set[str]
    ) -> set[str]:
        """
        Get the IDs of the packages that match a pattern.

        Args:
            pattern: What the package must be, all of it.
            floating_ids: See :meth:`_levels`.

        Returns:
            set[str]: The IDs.
        """
        none_iri = spdx3.IndividualElement.NAMED_INDIVIDUALS["NoneElement"]
        linked_ids = {
            from_id
            for _, from_id, to_id in self._links(pattern.linked)
            if to_id != none_iri
        }
        nested = pattern.relationship
        levels = self._levels(nested, floating_ids) if nested else []
        return {
            spdx_id
            for spdx_id in self._known_and_package_ids[1]
            if (not pattern.linked or spdx_id in linked_ids)
            and self._matches(spdx_id, pattern)
            and _has_walk(spdx_id, levels, frozenset())
        }

    def _is_known(self, spdx_id: str) -> bool:
        """Check if the document or the SPDX 3 model defines an element, or, if
        imported elements count, the document imports it. An element that is
        written inside another object is defined too."""
        return (
            self.object_set.find_by_id(spdx_id) is not None
            or spdx_id in SPDX3_INDIVIDUAL_ELEMENT_IRIS
            or (self._count_imported and spdx_id in self._known_and_package_ids[0])
        )

    def _may_be_license(self, ref: object) -> bool:
        """Check that a reference is to an element that the document defines as
        a license (SPDX 3.0.1 SimpleLicensing/Classes/AnyLicenseInfo), or to
        one that it does not define and that the model does not say is another."""
        element = self._resolve(ref)[0]
        if element is None:
            return get_spdx3_element_id(ref) not in SPDX3_NOT_LICENSE_IRIS
        return isinstance(element, spdx3.simplelicensing_AnyLicenseInfo)

    def _refers_to_something(self, ref: object, is_license: bool = False) -> bool:
        """
        Check if a reference to an element says something.

        Args:
            ref: The reference: an element or its IRI.
            is_license: Whether the element must be a license (see
                ``_may_be_license``). The IRI of a license on the SPDX License
                List, recognized by its form, then counts without a definition:
                the list identifies the license (SPDX 3.0.1
                ExpandedLicensing/Classes/ListedLicense, Annex B "SPDX license
                expressions").

        Returns:
            bool: True if the document defines or imports the element (but see
                :meth:`without_imported`), or it is a listed license, and it is
                not a no-assertion individual or a blank license expression.
                The none individuals count, as they state that there is none;
                for a license, only ``NoneLicense`` does.
        """
        if is_license and not self._may_be_license(ref):
            return False
        ref_id = get_spdx3_element_id(ref)
        found = (
            isinstance(ref, spdx3.Element)  # Also one nested in another object
            or self._is_known(ref_id)
            or (is_license and bool(_LISTED_LICENSE_IRI.fullmatch(ref_id)))
        )
        return found and not (
            self._is_blank_license(ref_id) or is_blank_license_expression(ref)
        )

    def _get_values(self, obj: object, segment: str) -> Any:
        """
        Get the values of a property of an SPDX 3 object, of one type if asked.

        Args:
            obj: An SPDX 3 object.
            segment: The property name, ``name@Type`` or ``name@!Type``.

        Returns:
            Any: As ``_get_value``; with a type, the list of the objects that
                are of it or of a subclass. A reference counts as the object
                that it is to, which the document must define, as nothing else
                says what type it is. With ``!Type``, the list of the values
                that are not such an object.
        """
        prop, type_name = split_spdx3_path_segment(segment)
        value = _get_value(obj, prop)
        if not type_name:
            return value
        cls = spdx3.SHACLObject.CLASSES[type_name.removeprefix("!")]
        if type_name.startswith("!"):
            pairs = zip(_as_list(value), self._resolve(value))
            return [item for item, found in pairs if not isinstance(found, cls)]
        return [item for item in self._resolve(value) if isinstance(item, cls)]

    def _resolve(self, value: Any) -> list[Any]:
        """Get the values of a property as a list, each reference replaced by the
        object that it is to, or by None if the document does not define it."""
        return [
            self.object_set.find_by_id(item) if isinstance(item, str) else item
            for item in _as_list(value)
        ]

    def _nested_objects(
        self, obj: object, segment: str, noassertion: bool, any_type: bool = False
    ) -> list[spdx3.SHACLObject]:
        """
        Get the objects that a property of an object has or refers to.

        Args:
            obj: An SPDX 3 object.
            segment: The property name, or ``name@Type`` (see ``_get_values``).
            noassertion: Whether ``NOASSERTION`` strings say nothing.
            any_type: Whether an external identifier counts if its type does not
                identify a component.

        Returns:
            list[spdx3.SHACLObject]: The objects. One that the document does not
                define is left out, and so is one that is not an element and
                says nothing: a hash with a blank value, a dictionary entry
                without a value (or, in ``_KEY_ONLY_PROPERTIES``, a key), or an
                external identifier that does not identify a component.
        """
        prop, _ = split_spdx3_path_segment(segment)
        items = self._resolve(self._get_values(obj, segment))
        if prop == "externalIdentifier" and not any_type:
            items = [
                item
                for item in items
                if isinstance(item, spdx3.ExternalIdentifier)
                and _identifies_component(item)
            ]
        key_only = prop in _KEY_ONLY_PROPERTIES
        return [
            item
            for item in items
            if isinstance(item, spdx3.Element)
            or (
                isinstance(item, spdx3.SHACLObject)
                and _is_stated(
                    getattr(item, "key", None) if key_only else item, noassertion
                )
            )
        ]

    def _has_property(self, obj: object, prop: str, noassertion: bool = False) -> bool:
        """
        Check if an object states a property.

        Args:
            obj: An SPDX 3 object.
            prop: The property name, or ``name/value`` for one value of a
                vocabulary (see ``_values_of_type``), ``name/value~form`` if its
                text must have a form (see ``_has_form``), ``name=text`` for a
                text, or ``a.b`` for a property ``b`` of the value of ``a`` (see
                ``_nested_objects``). A property without ``/value`` or ``=text``
                can be ``name@Type`` (see ``_get_values``).
            noassertion: Whether ``NOASSERTION`` strings say nothing, as in
                ``_NOASSERTION_PROPERTIES`` and as the name of an agent.

        Returns:
            bool: True if a value says something (see ``_has_value``). On a
                path, an external identifier whose type does not identify a
                component counts only if the path asks for a type.
        """
        prop, equals, text = prop.partition("=")
        head, _, rest = prop.partition(".")
        if rest:
            name, _ = split_spdx3_path_segment(head)
            noassertion = noassertion or name in _NOASSERTION_PROPERTIES
            any_type = rest.startswith("externalIdentifierType/")
            return any(
                self._has_property(item, f"{rest}{equals}{text}", noassertion)
                for item in self._nested_objects(obj, head, noassertion, any_type)
            )
        if equals:
            return text in _as_list(_get_value(obj, prop))
        prop, _, wanted = prop.partition("/")
        name, _ = split_spdx3_path_segment(prop)
        noassertion = (
            noassertion
            or name in _NOASSERTION_PROPERTIES
            or (name == "name" and isinstance(obj, spdx3.Agent))
        )
        if wanted:
            wanted, _, form = wanted.partition("~")
            values = _values_of_type(_get_value(obj, prop), prop, wanted)
            if form:
                values = [value for value in values if _has_form(value, form)]
            return _is_stated(values, noassertion)
        return self._has_value(obj, prop, noassertion)

    def _has_value(self, obj: object, segment: str, noassertion: bool) -> bool:
        """
        Check if a value of a property of an object says something.

        Args:
            obj: An SPDX 3 object.
            segment: The property name, or ``name@Type`` (see ``_get_values``).
            noassertion: Whether ``NOASSERTION`` strings say nothing.

        Returns:
            bool: True if a value says something (see ``_is_stated``). If the
                SPDX 3.0.1 model gives the property elements as values, one
                does only if ``_refers_to_something``, and is not a none
                individual if the elements are agents or tools, as that names
                none and is neither (SPDX 3.0.1 Core/Individuals/NoneElement,
                Core/Classes/Agent, Core/Classes/Tool); if it gives it other
                objects, only one of
                ``_nested_objects`` does. The text of a license expression does
                not if it ``is_blank_license_expression``, nor does a package
                URL that is not one (see ``is_identifier``). A name is a text,
                never a reference.
        """
        value = self._get_values(obj, segment)
        if value is None:
            return False
        prop, _ = split_spdx3_path_segment(segment)
        classes = get_spdx3_object_properties().get(prop, ())
        if any(issubclass(cls, spdx3.Element) for cls in classes):
            is_license = all(
                issubclass(cls, spdx3.simplelicensing_AnyLicenseInfo) for cls in classes
            )
            refs = _as_list(value)
            if all(issubclass(cls, (spdx3.Agent, spdx3.Tool)) for cls in classes):
                none = SPDX3_NONE_AND_NOASSERTION_IRIS
                refs = [r for r in refs if get_spdx3_element_id(r) not in none]
            value = [r for r in refs if self._refers_to_something(r, is_license)]
        elif classes:
            return bool(self._nested_objects(obj, segment, noassertion))
        elif prop == "software_packageUrl":
            return is_identifier(value, package_url=True)
        elif prop == "simplelicensing_licenseExpression":
            return not is_blank_license_expression(obj)
        elif prop == "name":
            return not _is_blank(value, noassertion)
        return _is_stated(value, noassertion)

    def get_components_of_kind(
        self, kind: str, reachable_ids: set[str] | None
    ) -> list[tuple[str, str]]:
        return [entry[:2] for entry in self._packages_of_kind(kind, reachable_ids)]

    def has_only_excluded_roots(self, kind: str) -> bool:
        _, not_classes = self._kind_classes(kind)
        roots = [
            package
            for package in get_all_packages(self.object_set)
            if get_spdx3_element_id(package) in self._root_ids
        ]
        return bool(roots) and all(isinstance(root, not_classes) for root in roots)

    def get_components_without_properties(
        self,
        kind: str,
        properties: Sequence[str],
        reachable_ids: set[str],
        via: Sequence[str] = (),
    ) -> list[tuple[str, str]]:
        wanted = ElementPattern(has=tuple(properties))
        linked_ids = {
            from_id
            for _, from_id, to_id in self._links(via)
            if self._matches(to_id, wanted)
        }
        return [
            (name, spdx_id)
            for name, spdx_id, package in self._packages_of_kind(kind, reachable_ids)
            if spdx_id not in linked_ids
            and not self._has_any_property(package, properties)
        ]

    def _has_any_property(self, obj: object, properties: Sequence[str]) -> bool:
        """Check if an object states one of some properties; see ``_has_property``."""
        return any(self._has_property(obj, prop) for prop in properties)

    def _links(
        self, rel_types: Sequence[str], has: Sequence[str] = ()
    ) -> Iterator[tuple[spdx3.Relationship, str, str]]:
        """
        Get the ends of the relationships of some types.

        Args:
            rel_types: SPDX 3 relationship types.
            has: Properties; a relationship without any of them is left out.
                Empty: none is.

        Yields:
            tuple[spdx3.Relationship, str, str]: A relationship, its ``from``
                ID and one of its ``to`` IDs.
        """
        for rel_type in rel_types:
            for rel, from_id, to_ids in iter_relationship_objects_by_type(
                self.object_set, rel_type
            ):
                if has and not self._has_any_property(rel, has):
                    continue
                for to_id in to_ids:
                    yield rel, from_id, to_id

    def _says_something(
        self, rel: spdx3.Relationship, from_id: str, to_id: str
    ) -> bool:
        """Check if a relationship is between two different elements that say
        something; see ``_refers_to_something``."""
        is_license = _local_name(rel.relationshipType) in _LICENSE_RELATIONSHIPS
        return (
            from_id != to_id
            and self._refers_to_something(from_id)
            and self._refers_to_something(to_id, is_license)
        )

    def _matches(self, spdx_id: str, pattern: ElementPattern) -> bool:
        """
        Check if an element matches a pattern, but for ``pattern.relationship`` and
        ``pattern.linked``.

        Args:
            spdx_id: The ID of the element.
            pattern: What it must be.

        Returns:
            bool: True if the document defines the element and it satisfies
                every other condition. Nothing says what an imported element, a listed
                license or a none individual is, so they match no pattern.
        """
        element = self.object_set.find_by_id(spdx_id)
        types = get_spdx3_element_types()
        classes = tuple(types[name] for name in pattern.types or ("Element",))
        return (
            isinstance(element, classes)
            and not isinstance(element, tuple(types[n] for n in pattern.not_types))
            and (not pattern.has or self._has_any_property(element, pattern.has))
            and all(self._has_property(element, prop) for prop in pattern.has_all)
        )

    def _levels(
        self, pattern: RelationshipPattern, floating_ids: set[str]
    ) -> list[dict[str, set[str]]]:
        """
        Get the relationships of a pattern, and of each pattern nested in it.

        Args:
            pattern: The relationships that count, seen from the element.
            floating_ids: IDs of the components that the root does not reach;
                what they state is ignored.

        Returns:
            list[dict[str, set[str]]]: For the pattern, then for the one in its
                target, and so on: ID of each element at the ``direction`` end,
                to the IDs of the elements at the other end. The two are
                different and say something, and the other end matches the
                target. If the target is to be in a relationship, that is with
                an element other than the one at the ``direction`` end.
        """
        target = pattern.target
        nested: list[dict[str, set[str]]] = []
        if target and target.relationship:
            nested = self._levels(target.relationship, floating_ids)
        far_ids: dict[str, set[str]] = {}
        for rel, from_id, to_id in self._links(
            pattern.relationships, pattern.relationship_has
        ):
            if from_id in floating_ids or not self._says_something(rel, from_id, to_id):
                continue
            near, far = from_id, to_id
            if pattern.direction == "to":
                near, far = to_id, from_id
            # _has_walk checks the whole walk; a way that only leads back is left
            # out here so that it does not have to try each one.
            leads_on = not nested or any(i != near for i in nested[0].get(far, ()))
            if leads_on and (target is None or self._matches(far, target)):
                far_ids.setdefault(near, set()).add(far)
        return [far_ids, *nested]

    def get_components_without_relationships(
        self, kind: str, pattern: RelationshipPattern, reachable_ids: set[str]
    ) -> list[tuple[str, str]]:
        """
        Retrieve components that are not in a relationship of a pattern.

        An element is not evidence for itself: a nested pattern counts only if
        it leads to an element that is not yet on the walk from the component,
        the component included. How the SBOM groups the ``to`` elements of its
        relationships, or repeats them, makes no difference.
        """
        levels = self._levels(pattern, self._known_and_package_ids[1] - reachable_ids)
        return [
            entry
            for entry in self.get_components_of_kind(kind, reachable_ids)
            if not _has_walk(entry[1], levels, frozenset())
        ]

    def get_components_without_relationship_statements(
        self,
        kind: str,
        pattern: RelationshipPattern,
        has: Sequence[str],
        reachable_ids: set[str],
    ) -> list[tuple[str, str]]:
        stated: dict[str, bool] = {}
        for rel in self.object_set.foreach_type(spdx3.Relationship):
            if _local_name(rel.relationshipType) not in pattern.relationships:
                continue
            wanted = pattern.relationship_has
            if wanted and not self._has_any_property(rel, wanted):
                continue
            from_id = get_spdx3_element_id(rel.from_)
            complete = not has or any(self._has_or_no_assertion(rel, p) for p in has)
            stated[from_id] = complete and stated.get(from_id, True)
        return [
            entry
            for entry in self.get_components_of_kind(kind, reachable_ids)
            if not stated.get(entry[1])
        ]

    def _has_or_no_assertion(self, rel: spdx3.Relationship, name: str) -> bool:
        """Check if a relationship states a property, given by its name only, or
        states "no assertion" in it."""
        return self._has_property(rel, name) or any(
            map(_is_no_assertion, _as_list(_get_value(rel, name)))
        )

    def get_element_names(self) -> dict[str, str]:
        return {
            get_spdx3_element_id(element): element.name.strip()
            for element in self.object_set.foreach_type(spdx3.Element)
            if isinstance(element.name, str) and not _is_blank(element.name)
        }

    def get_ids_with_no_assertion(
        self, properties: Sequence[str], relationships: Sequence[str]
    ) -> set[str]:
        names = {re.split("[@./=]", prop)[0] for prop in properties}
        # No object property of a package, such as suppliedBy, which takes an Agent,
        # allows a no-assertion individual (SPDX 3.0.1 Core/Properties/suppliedBy,
        # Core/Individuals/NoAssertionElement)
        names.difference_update(get_spdx3_object_properties())
        ids = {
            get_spdx3_element_id(package)
            for package in get_all_packages(self.object_set)
            for name in names
            if any(map(_is_no_assertion, _as_list(_get_value(package, name))))
        }
        return ids | {
            from_id
            for _, from_id, to_id in self._links(relationships)
            if any(map(_is_no_assertion, (to_id, self.object_set.find_by_id(to_id))))
        }

    def get_ids_with_no_assertion_for(self, attribute: str) -> set[str]:
        return self.get_ids_with_no_assertion(*_NO_ASSERTION_SOURCES[attribute])

    def document_declares(self, properties: Sequence[str]) -> bool:
        return self._sbom_meets(
            lambda element: any(
                self._has_property(obj, prop)
                for obj in (element, getattr(element, "creationInfo", None))
                for prop in properties
            )
        )

    def get_total_number_components(self) -> int:
        """
        In SPDX 3, this returns the total count of packages and package
        subclasses (including AIPackage and DatasetPackage).
        """
        return len(get_all_packages(self.object_set))

    def get_sbom_types(
        self, conformance_messages: list[ValidationMessage]
    ) -> list[str]:
        """Get the SBOM types of every element in rootElement.

        In SPDX 3, SBOM type is only available in /Software/Sbom class.

        Returns:
            list[str]: The types of all the SBOM roots, each listed once, in
            root order. Empty when no root is an SBOM (a conformance message
            is added) or when any SBOM root has no type. Roots that are not
            resolved to an element are skipped.
        """
        if not self.spdx3_doc:
            return []

        root_elements: spdx3.ListProxy[Union[str, spdx3.Element]] = (
            self.spdx3_doc.rootElement
        )
        if not root_elements:
            return []

        sbom_types: list[str] = []

        # A document may have several roots (SPDX 3 Core/Properties/
        # rootElement has no maximum count); check every SBOM among them.
        sboms = [r for r in root_elements if isinstance(r, spdx3.software_Sbom)]
        if not sboms:
            doc_id = getattr(self.spdx3_doc, "spdxId", None)
            # Point at the root only when there is a single one
            root_elem_id = (
                getattr(root_elements[0], "spdxId", None)
                if len(root_elements) == 1
                else None
            )
            found = ", ".join(repr(type(r).__name__) for r in root_elements)
            error_msg = (
                "To have SBOM type (SBOM generation context) information, "
                "at least one rootElement of the SpdxDocument shall be of type "
                "/Software/Sbom. "
                f"Found: {found}"
            )
            context = ValidationContext(parent_id=doc_id, spdx_id=root_elem_id)
            conformance_messages.append(ValidationMessage(error_msg, context))
            return []

        for sbom in sboms:
            types = [t.strip() for t in getattr(sbom, "software_sbomType", [])]
            if not types:
                return []
            sbom_types.extend(t for t in types if t not in sbom_types)

        return sbom_types
