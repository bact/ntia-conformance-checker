# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Shared data types for the declarative-rules engine.

* :class:`Finding` -- one occurrence of a rule violation, format-agnostic.
  Probes yield ``Finding`` objects; the SARIF / JSON / text emitters
  convert them to their output shape.

* :class:`RuleResult` -- the :data:`Outcome` of one rule on one SBOM, with
  its findings.

* :class:`RelationshipPattern` and :class:`ElementPattern` -- which SPDX 3
  relationships and elements a probe counts.

* ``ELEMENT_IDS`` -- the canonical, presence-oriented vocabulary used
  throughout YAML rules, probes, and ``BaseChecker`` accessors.  Singular,
  spec-aligned names.  *Document-level* and *component-level* checks use
  the **same** vocabulary because the rule concept is the same (the
  element must be present).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from collections.abc import Mapping


@dataclass(frozen=True, kw_only=True)
class Finding:
    """One occurrence of a rule violation.

    ``component_id`` is the SPDX-style identifier (e.g. ``"SPDXRef-Pkg-foo"``)
    for component-level findings, or the literal string ``"document"`` for
    document-level findings.

    ``component_name`` is the human-readable name when known (empty string
    for document-level findings or anonymous components).

    ``note`` is an optional, finding-specific message that overrides the
    rule's default warning text.  Most probes leave it empty so the rule's
    :attr:`SpecRule.warning` flows through to output.
    """

    component_id: str
    component_name: str = ""
    note: str = ""

    @property
    def is_document_level(self) -> bool:
        """True if this finding is about the SBOM document, not a component."""
        return self.component_id == "document"


Outcome = Literal["present", "missing", "not-applicable", "out-of-scope", "not-checked"]
"""Result of one rule on one SBOM.

* ``present`` / ``missing`` -- the rule was checked and nothing / something is
  missing. A rule is also ``missing`` if the SBOM could not be parsed or has
  no component to check. This states a fact, whatever the provision of the
  rule: only a missing ``requirement`` affects the verdict, and a missing
  ``permission`` is not a problem.
* ``not-applicable`` -- the standard does not cover the SBOM's specification
  (:attr:`Spec.sbom_specs`), or the SBOM has no component of the kind that the
  rule is about and the standard does not require one
  (:attr:`Spec.required_kinds`).
* ``out-of-scope`` -- the rule is above the evaluated maturity level.
* ``not-checked`` -- the checker has no check for the rule
  (:attr:`SpecRule.status` is not ``active``), whatever the maturity level
  and the SBOM's specification, or has none for the SBOM's specification
  (:attr:`SpecRule.not_checked_on`); or the rule is about the system, and the
  standard says that no root package of the SBOM is one
  (:attr:`SpecKind.not_types`), so there is no system to ask it of.

The outcome of a roll-up comes from its sub-rules; see
:data:`~.spec.Aggregation`.
"""


@dataclass(frozen=True, kw_only=True)
class RuleResult:
    """The :data:`Outcome` of one rule and the findings behind it.

    ``findings`` is empty unless the outcome is ``missing``.
    """

    rule_id: str
    outcome: Outcome
    findings: tuple[Finding, ...] = ()


@dataclass(frozen=True, kw_only=True)
class ElementPattern:
    """What an SPDX 3 element that the SBOM defines must be.

    The same element must satisfy every condition; an empty one is not tested.
    Properties are written as in
    :meth:`.SbomAdapter.get_components_without_properties`.
    """

    types: tuple[str, ...] = ()
    """SPDX 3 JSON type names; the element is of one of these classes or of a
    subclass."""

    not_types: tuple[str, ...] = ()
    """SPDX 3 JSON type names; the element is of none of these classes or of a
    subclass."""

    has: tuple[str, ...] = ()
    """The element has at least one of these properties."""

    has_all: tuple[str, ...] = ()
    """The element has every one of these properties."""

    relationship: RelationshipPattern | None = None
    """The element is in such a relationship, with an element that the pattern
    has not come through."""

    linked: tuple[str, ...] = ()
    """SPDX 3 relationship types; only in a condition of a kind
    (:attr:`.SpecKind.any_of`).  The element is the ``from`` end of one of them, to
    anything but ``NoneElement``, also an element that the SBOM does not define."""

    @classmethod
    def from_mapping(cls, pattern: Mapping[str, Any]) -> ElementPattern:
        """
        Make a pattern from one of a rule file.

        Args:
            pattern: The pattern, already checked.

        Returns:
            ElementPattern: The pattern; a key that it does not have is not tested.
        """
        nested = pattern.get("relationship")
        return cls(
            types=tuple(pattern.get("types") or ()),
            not_types=tuple(pattern.get("not_types") or ()),
            has=tuple(pattern.get("has") or ()),
            has_all=tuple(pattern.get("has_all") or ()),
            relationship=RelationshipPattern.from_mapping(nested) if nested else None,
            linked=tuple(pattern.get("linked") or ()),
        )


@dataclass(frozen=True, kw_only=True)
class RelationshipPattern:
    """Which SPDX 3 relationships of an element count.

    All conditions must hold for the same relationship.
    """

    relationships: tuple[str, ...]
    """SPDX 3 relationship types; one of them."""

    direction: str = "from"
    """The end that the element is: ``from`` or ``to``."""

    relationship_has: tuple[str, ...] = ()
    """Properties; the relationship itself has at least one, such as
    ``completeness``.  Empty: not tested."""

    target: ElementPattern | None = None
    """What the element at the other end must be.  ``None``: any element, also
    one that the SBOM imports, or a "none" individual."""

    @classmethod
    def from_mapping(cls, pattern: Mapping[str, Any]) -> RelationshipPattern:
        """
        Make a pattern from one of a rule file.

        Args:
            pattern: The pattern, already checked.

        Returns:
            RelationshipPattern: The pattern; a key that it does not have has its
                default.
        """
        target = pattern.get("target")
        return cls(
            relationships=tuple(pattern["relationships"]),
            direction=pattern.get("direction") or "from",
            relationship_has=tuple(pattern.get("relationship_has") or ()),
            target=ElementPattern.from_mapping(target) if target else None,
        )


# Canonical element-id vocabulary.  These strings appear verbatim in YAML
# rules, on probe ``params``, and in SARIF ``rule.properties.elementId``.
# Choose them carefully -- they are public contract.
COMPONENT_ELEMENT_IDS: frozenset[str] = frozenset(
    {
        "name",
        "version",
        "unique_identifier",
        "supplier",
        "concluded_license",
        "declared_license",
        "copyright_notice",
        "producer",
        "software_identifier",
        "cryptographic_hash",
        "hash_algorithm",
        "relationship",
    }
)
"""Elements checked for presence on each component."""

RULE_ONLY_COMPONENT_ELEMENT_IDS: frozenset[str] = frozenset(
    {"producer", "software_identifier", "cryptographic_hash", "hash_algorithm"}
)
"""Component elements that only rules read, on SPDX 2 (see
:meth:`.SbomAdapter.get_components_without`): no checker has a list of the
components without them, and on SPDX 3 a rule reads the properties."""

DOCUMENT_ELEMENT_IDS: frozenset[str] = frozenset(
    {
        "author",
        "timestamp",
        "spec_version",
        "dependency_relationship",
        "primary_component",
        "sbom_type",
        "tool_name",
        "tool_version",
    }
)
"""Elements checked for presence on the SBOM as a whole."""

NO_ASSERTION_ELEMENT_IDS: frozenset[str] = frozenset(
    {
        "supplier",
        "producer",
        "concluded_license",
        "declared_license",
        "copyright_notice",
        "dependency_relationship",
    }
)
"""Elements for which the checker tells which components state "no assertion".
Only ``dependency_relationship`` is present all the same if so stated."""

ELEMENT_IDS: frozenset[str] = COMPONENT_ELEMENT_IDS | DOCUMENT_ELEMENT_IDS
