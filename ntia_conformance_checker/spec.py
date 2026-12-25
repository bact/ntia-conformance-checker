# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Generic per-element and per-standard specification for compliance checkers.

Defines three frozen dataclasses used as the single source of truth for every
output format (text table, JSON, SARIF, future OSCAL):

* :class:`SpecCategory` -- one category / cluster within a standard.  Maps to a
  SARIF taxon in the per-spec *category* taxonomy and to an OSCAL ``group``.

* :class:`SpecRule` -- one minimum-element check.  Holds rule identity, its
  location in the source spec (category + clause), the element under test, the
  human-facing meaning (element description, competency question, warning),
  maturity (which tier requires it), provision (how strong the requirement
  is), status, the probe that performs the check, and optional output
  mappings.

* :class:`Spec` -- a compliance standard's full rule catalogue.  Holds the
  standard id/title, general help URL (used as a fallback when a rule has
  no rule-specific URL), the categories and rules, and the taxonomy names.

Rule identifiers follow the ``[SPEC]-[CATEGORY]-[NNN]`` convention of the
BOM requirements ontology (https://w3id.org/bom), e.g.
``BOM-NTIA2021-DF-001``.  ``SPEC`` is :attr:`Spec.rule_prefix`, or ``SBOM-``
plus the uppercased :attr:`Spec.id` when that is empty -- the edition is part
of the id because each edition is a distinct standard with its own
requirements; ``CATEGORY`` is
:attr:`SpecCategory.code` (e.g. ``DF``, ``COMP``); ``NNN`` is
:attr:`SpecRule.number` zero-padded to three digits.  A sub-rule appends
``.M``, its :attr:`SpecRule.sub`, e.g. ``BOM-G7AI2026-MDL-006.1``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal, get_args

from .model import COMPONENT_ELEMENT_IDS, RULE_ONLY_COMPONENT_ELEMENT_IDS
from .spdx3_utils import check_spdx3_not_types, get_spdx3_element_types

if TYPE_CHECKING:
    from collections.abc import Sequence

Status = Literal["active", "catalogue-only", "tbd"]
"""Per-rule emission status.

* ``active`` -- rule appears in the SARIF rule catalogue *and* results are
  emitted when the check fails.
* ``catalogue-only`` -- rule appears in the catalogue (consumers can show
  the full spec surface) but the checker never emits results for it; either
  the attribute is aspirational or the check is not yet implemented.
* ``tbd`` -- identifier is reserved in :file:`RULES.md` only.  The rule is
  *not* added to the catalogue; it exists so that wiring up the check later
  does not require renumbering existing rules.
"""

Severity = Literal["error", "warning", "note", "none"]
"""Unified severity scale, ordered ``error > warning > note > none``.

Shared vocabulary for SARIF ``result.level``, a rule's default severity, and
the CLI log/verbosity threshold.  ``note`` is the informational band (logs and
tool notifications); no rule provision maps to it.
"""

Aggregation = Literal["", "any-of", "all-of", "self-only"]
"""How a rule relates to its sub-rules (those whose :attr:`SpecRule.parent`
names it).

* ``any-of`` / ``all-of`` -- a *roll-up*: it has no probe, and a component (or
  the document) passes when it passes any / every checked sub-rule.  The
  sub-rules have their own outcomes but do not affect the verdict.
* ``self-only`` -- the rule has its own probe; each sub-rule is a further,
  independent rule that counts on its own.
* ``""`` -- the rule has no sub-rules.
"""

Acceptance = Literal["no_assertion", "imported"]
"""What a rule can accept with an advisory message, as it says little.

* ``no_assertion`` -- a component states "no assertion" instead of a value.
  Without it, the component is missing the information; a
  ``dependency_relationship`` is present all the same, but there is no message.
* ``imported`` -- the only evidence is an element that the SBOM imports, so its
  name and other properties are not in the SBOM.  Without it, the evidence
  counts and there is no message.
"""

Provision = Literal["requirement", "recommendation", "permission"]
"""ISO/IEC Directives provision type -- the kind of provision a rule states,
independent of its maturity.  Determines severity and whether failure blocks
conformance:

* ``requirement`` -> ``error``, blocks compliance.
* ``recommendation`` -> ``warning``, advisory.
* ``permission`` -> ``none``, advisory (a permission cannot be *violated* by
  absence, so it never produces an actionable finding).

A single maturity level can mix all three.
"""

_PROVISION_TO_SEVERITY: dict[Provision, Severity] = {
    "requirement": "error",
    "recommendation": "warning",
    "permission": "none",
}


@dataclass(frozen=True, kw_only=True)
class ProbeRef:
    """Reference to a registered probe, with bound parameters.

    Loaded from the ``probe:`` block of a YAML rule.  The engine resolves
    ``name`` against :mod:`ntia_conformance_checker.probes._registry` and
    calls the probe with ``params`` as keyword arguments.
    """

    name: str
    """Probe name as registered with :func:`probes.probe`."""

    params: dict[str, Any] = field(default_factory=dict)
    """Keyword arguments passed to the probe; treat as read-only.  Probe
    functions declare every accepted parameter explicitly, and the loader
    rejects params that do not fit the probe's signature."""

    overrides: dict[str, ProbeRef] = field(default_factory=dict)
    """Probes to run instead of this one on some SBOM specifications, keyed by
    the id of the specification, e.g. ``"spdx3"``; treat as read-only.  Loaded
    from the keys of that name in the ``probe:`` block.  An override is about
    what this probe is about, and has no overrides itself.  This probe runs on
    every other SBOM, and is the one that identifies the rule: its element,
    labels and report keys."""

    accept_with_advisory: tuple[Acceptance, ...] = ()
    """What passes the probe with an advisory message; see
    :data:`Acceptance`.  For probes that have :attr:`sources`, or that read an
    element in :data:`~.model.NO_ASSERTION_ELEMENT_IDS`."""

    @property
    def alternatives(self) -> tuple[ProbeRef, ...]:
        """The probes that ``require_any`` combines, or else this probe."""
        nested = self.params.get("probes")
        if not isinstance(nested, (list, tuple)):
            return (self,)
        return tuple(
            ProbeRef(name=str(ref.get("name", "")), params=ref.get("params") or {})
            for ref in nested
            if isinstance(ref, dict) and isinstance(ref.get("params") or {}, dict)
        )

    @property
    def sources(self) -> tuple[tuple[str, ...], tuple[str, ...]]:
        """The SPDX 3 properties, and the types of the relationships from it, of
        which the probe requires a component, or the document, to have one."""
        refs = self.alternatives
        return (
            tuple(p for ref in refs for p in ref.params.get("properties") or ()),
            tuple(
                r
                for ref in refs
                if (ref.params.get("direction") or "from") == "from"
                for r in ref.params.get("relationships") or ()
            ),
        )

    @property
    def attributes(self) -> frozenset[str]:
        """The elements that the probe, or a probe that it combines, reads."""
        refs = self.alternatives
        return frozenset(
            str(ref.params["attribute"]) for ref in refs if "attribute" in ref.params
        )

    @property
    def by_kind(self) -> tuple[ProbeRef, ...]:
        """What the probe asks of each of its :attr:`component_kinds`: a
        ``require_any`` of the probes about the kind.  This probe, if it is not
        about several."""
        kinds = self.component_kinds
        if len(kinds) < 2:
            return (self,)
        groups: dict[tuple[str, ...], list[dict[str, Any]]] = {}
        for ref in self.alternatives:
            nested = {"name": ref.name, "params": ref.params}
            groups.setdefault(ref.component_kinds, []).append(nested)
        return tuple(
            ProbeRef(name=self.name, params={"probes": probes})
            for probes in groups.values()
        )

    @property
    def component_kinds(self) -> tuple[str, ...]:
        """The kinds of component that the probe is about: its ``kind`` param,
        which is ``component`` if not given with the ``attribute`` of a
        component; empty if it is about the document.  Only ``require_any`` can
        be about several: those of the probes that it combines, in their
        order."""
        if "probes" in self.params:
            refs = [ref for ref in self.alternatives if "probes" not in ref.params]
            return tuple(dict.fromkeys(k for ref in refs for k in ref.component_kinds))
        if str(self.params.get("attribute")) in COMPONENT_ELEMENT_IDS:
            return (str(self.params.get("kind", "component")),)
        kind = self.params.get("kind")
        return (str(kind),) if kind else ()


@dataclass(frozen=True, kw_only=True)
class SpecMaturity:
    """One maturity level within a :class:`Spec`.

    Declaring maturity levels is **optional** -- a flat spec with no tiers
    simply omits :attr:`Spec.maturity_levels`, and the loader substitutes
    :data:`DEFAULT_MATURITY_LEVELS` (a single ``required`` / level ``0`` /
    ``required`` baseline) so every rule still has a named level.

    When a spec *does* declare levels, :attr:`level` is a **universal ordinal**
    -- ``0`` is the baseline, higher numbers demand more depth / completeness.
    This ordering is shared across specs (level 0 = baseline everywhere), so it
    supports "is this rule within target level N?" and cross-spec comparison.

    The :attr:`id` is a **spec-defined** machine slug for the level (FSCT v3:
    ``minimum`` / ``recommended`` / ``aspirational``; NTIA: ``required``); the
    :attr:`title` is its human label.  Rules still reference the level by its
    integer :attr:`level`; ``id`` is for output and possible name-based
    selection.

    Maturity carries **no severity** -- it only scopes *which* requirements
    apply at a target level.  How bad a missing requirement is comes from the
    rule's :attr:`SpecRule.provision`, an orthogonal axis.
    """

    level: int
    """Universal maturity ordinal (``0`` = baseline; higher = deeper)."""

    id: str
    """Spec-specific machine slug for the level (e.g. ``"minimum"``,
    ``"required"``).  Lowercase, hyphen/underscore-friendly."""

    title: str = ""
    """Optional human-readable label (e.g. ``"Minimum Expected"``)."""

    description: str = ""
    """Optional one-line description of the maturity level."""


DEFAULT_MATURITY_LEVELS: tuple["SpecMaturity", ...] = (
    SpecMaturity(
        level=0,
        id="required",
        title="Required",
        description="A minimum element that the SBOM must provide.",
    ),
)
"""Applied to any spec that does not declare its own ``maturity_levels`` -- a
flat spec then has a single, named baseline level (``required``) instead of an
anonymous one.  Severity comes from each rule's provision, not the tier."""


@dataclass(frozen=True, kw_only=True)
class SpecCategory:
    """A grouping within a :class:`Spec` (e.g. NTIA Data Fields, a G7 cluster).

    Renders as a SARIF taxon in the spec's *category taxonomy* and as an
    OSCAL ``group`` in a future OSCAL exporter.
    """

    id: str
    """Lowercase kebab-case category id (SARIF taxon id / OSCAL group id).
    Example: ``"data-fields"`` for NTIA §IV Data Fields.  Referenced by
    :attr:`SpecRule.spec_category`."""

    code: str
    """Uppercase short, hyphen-free token used as the ``CATEGORY`` segment of
    a rule id.  Example: ``"DF"`` -> ``BOM-NTIA2021-DF-001``."""

    title: str
    """Human-readable category title.  Example: ``"Data Fields"``."""

    description: str = ""
    """Optional one-line category description for SARIF taxon
    ``shortDescription.text``."""


@dataclass(frozen=True, kw_only=True)
class SpecKind:
    """Which components a :class:`Spec` reads as a kind, in SPDX 3 terms.

    Only the kind ``system`` can be defined; it is always a package that is a
    root of the SBOM.
    """

    name: str
    """The kind, e.g. ``"system"``."""

    root: bool = False
    """Whether a component of the kind is a root of the SBOM, and not any
    element of :attr:`types`.  Always true for ``system``."""

    types: tuple[str, ...]
    """SPDX 3 JSON type names of packages, e.g. ``"software_Package"``; a
    component of the kind is of one of these classes or of a subclass."""

    not_types: tuple[str, ...] = ()
    """Subclasses of :attr:`types` that are not of the kind, e.g.
    ``"dataset_DatasetPackage"``; their subclasses are not either.  If every
    root package is of one of them, the SBOM is not about a system, and the
    rules about it are ``not-checked``."""


# The kinds that a spec can define; the adapter says what the others are. A
# component of any kind is a package.
_DEFINABLE_KINDS = frozenset({"system"})
_PACKAGE_TYPE = "software_Package"


def check_kinds(kinds: Sequence[SpecKind], sbom_specs: Sequence[str]) -> None:
    """
    Check the kinds that a spec defines.

    Args:
        kinds: The :attr:`Spec.kinds`.
        sbom_specs: The :attr:`Spec.sbom_specs`.

    Raises:
        ValueError: If there is a kind but the spec is not about SPDX 3 only; a
            kind cannot be defined, or is defined twice; its ``root`` is not
            true; its ``types`` is empty, or has a name that is not the SPDX 3
            type of a package; or one of its ``not_types`` is not a subclass of
            one of ``types``.
    """
    if kinds and tuple(sbom_specs) != ("spdx3",):
        raise ValueError(
            "spec kinds names SPDX 3 types, so spec sbom_specs must be "
            f"['spdx3']; got {list(sbom_specs)!r}"
        )
    names = [kind.name for kind in kinds]
    unknown = [name for name in names if name not in _DEFINABLE_KINDS]
    if unknown or len(set(names)) != len(names):
        raise ValueError(
            f"spec kinds can only define {sorted(_DEFINABLE_KINDS)!r}, once, as "
            f"the adapter says what the other kinds are; got {names!r}"
        )
    for kind in kinds:
        try:
            _check_kind(kind)
        except ValueError as err:
            raise ValueError(f"spec kinds.{kind.name}: {err}") from err


def _check_kind(kind: SpecKind) -> None:
    """
    Check the definition of the kind ``system``.

    Args:
        kind: The definition.

    Raises:
        ValueError: See :func:`check_kinds`.
    """
    if kind.root is not True:
        raise ValueError(
            f"root must be true, as the {kind.name} is a root element of the "
            f"SBOM; got {kind.root!r}"
        )
    classes = get_spdx3_element_types()
    if not kind.types:
        raise ValueError("types is empty")
    unknown = [name for name in kind.types if name not in classes]
    if unknown:
        raise ValueError(f"types has unknown SPDX 3 names: {unknown!r}")
    package = classes[_PACKAGE_TYPE]
    others = [n for n in kind.types if not issubclass(classes[n], package)]
    if others:
        raise ValueError(
            f"types must be {_PACKAGE_TYPE} or subclasses of it, as a component "
            f"is a package; got {others!r}"
        )
    check_spdx3_not_types(kind.types, kind.not_types)


@dataclass(frozen=True, kw_only=True)
class SpecTaxonomies:
    """Names of a standard's two taxonomies (output-format agnostic).

    Each taxonomy groups the rules along one axis and is materialised per
    output format -- a SARIF ``ToolComponent`` (``toolComponent.name``) today,
    an OSCAL catalog/group id later.  Despite the SARIF wording these names are
    *not* SARIF-specific, hence no ``sarif_`` prefix.
    """

    category: str = ""
    """Name of the *category* taxonomy (e.g. ``"ntia-minimum-elements"``).

    Named for its **taxa**: each taxon is a :class:`SpecCategory`, and every
    rule has a ``superset`` relationship to its category taxon.  Mind the
    level mismatch -- the field names the taxonomy *by what it contains*
    (categories), but the **taxonomy as a whole is the standard's catalog**,
    so the value is the catalog/standard identifier (``"ntia-minimum-elements"``,
    not ``"ntia-categories"``) and doubles as the OSCAL **catalog** id; the
    categories within are the OSCAL **groups**."""

    clause: str = ""
    """Name of the *clause* taxonomy (e.g. ``"ntia-clauses"``).

    Also named for its **taxa**: each taxon id is a literal spec clause number
    from :attr:`SpecRule.spec_clause_number`, and every rule has an ``equal``
    relationship to its clause taxon.  Here name and taxa line up (both
    clause-flavoured), unlike :attr:`category`.  Empty disables the clause
    taxonomy and the per-rule ``equal`` relationship."""


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class SpecRule:
    """Per-element check specification, reusable across compliance checkers."""

    # -- Rule identity ----------------------------------------------------

    number: int
    """Sequence number within ``(spec, category)``, in the order the spec
    lists the attribute.  Zero-padded to three digits as ``NNN`` in the
    rule id.  A sub-rule has the number of its parent."""

    slug: str
    """Human-readable rule slug, lowercase kebab-case, **prefixed with the
    spec id** to avoid cross-spec collisions.

    Frames the *finding* (the rule's failure condition), not the attribute --
    e.g. ``"ntia-component-supplier-missing"``, ``"fsct3-component-name-missing"``.
    Most rules are "...-missing" today, but the framing generalises
    (``"fsct3-timestamp-not-iso-format"``).

    This is the single human-readable identifier for a rule: the PascalCase
    :meth:`Spec.report_name` (SARIF ``reportingDescriptor.name`` etc.) is
    *derived* from it, so the two never drift -- they differ only in casing to
    suit each output format's convention."""

    # -- Spec mapping (location in the source spec) -----------------------

    spec_category: str
    """Id of the :class:`SpecCategory` this rule belongs to (matches
    :attr:`SpecCategory.id`).  Determines the ``CATEGORY`` segment of the
    rule id (via the category's ``code``) and the category taxon the rule's
    ``relationships`` point at."""

    spec_clause_number: str = ""
    """Literal clause / section designator from the source spec (e.g. ``"IV"``
    or ``"2.2.2.7"``).  Becomes the id of the rule's clause taxon and -- when
    paired with :attr:`SpecTaxonomies.clause` -- a clause taxonomy entry."""

    spec_clause_name: str = ""
    """Human-readable clause title (e.g. ``"License"``)."""

    spec_clause_uri: str = ""
    """Deep link to the exact spec clause.  When empty, consumers fall back
    to :attr:`Spec.uri` via :meth:`Spec.rule_uri`."""

    # -- Element & meaning ------------------------------------------------

    element_id: str = ""
    """Canonical element id from
    :data:`ntia_conformance_checker.model.ELEMENT_IDS` (e.g. ``"name"``,
    ``"supplier"``, ``"timestamp"``).  Carries the semantic key that survives
    across specs -- different specs may name the same underlying concept
    differently, but the ``element_id`` matches as long as the probe queries
    the same SBOM-model field."""

    element_description: str = ""
    """Short noun phrase naming the element (e.g. ``"component supplier"``).
    Used in per-finding result messages.  For the canonical user-facing
    prose, see :attr:`warning`."""

    element_concept_uris: tuple[str, ...] = ()
    """IRIs of this element's concept in external vocabularies -- the
    external-identifier counterpart to :attr:`element_id`.
    Consumers may treat each entry as ``skos:exactMatch``."""

    competency_question: str = ""
    """The yes/no competency question the rule answers, used as the label in
    text/HTML report tables (e.g. ``"All component suppliers provided?"``)."""

    warning: str = ""
    """Canonical, single-sentence diagnostic prose for the rule, following
    the parallel pattern documented in :file:`RULES.md`:

    * component-level: ``"An SBOM component should have a {X}."``
    * document-level:  ``"An SBOM should {X}."``

    This string is the source of truth for the user-facing warning text.
    SARIF emits it as the rule's ``shortDescription.text``; CLI / HTML /
    future localisers should consume it from here rather than re-inventing
    wording in code.  Empty falls back to
    ``"{element_description.capitalize()} is missing."``."""

    # -- Maturity / provision / status ------------------------------------

    maturity: int = 0
    """Universal maturity ordinal this rule sits at -- *which* tier requires
    it.  Defaults to ``0`` (the baseline).  Must match one of the owning
    :class:`Spec`'s :attr:`SpecMaturity.level` values -- for a flat spec that
    is the substituted :data:`DEFAULT_MATURITY_LEVELS` (just level ``0``).
    Lets a spec carry several rules for the same ``element_id`` at increasing
    levels (each with its own deeper probe).  Carries **no** severity."""

    provision: Provision = "requirement"
    """ISO provision type -- *how bad* it is when missing.  Maps to severity
    (``requirement`` -> ``error``, ``recommendation`` -> ``warning``,
    ``permission`` -> ``none``) and decides whether failure blocks compliance
    (only ``requirement`` does).  Orthogonal to :attr:`maturity`."""

    status: Status = "active"
    """Whether the rule is emitted in the catalogue / as results.
    See :data:`Status` for semantics."""

    not_checked_on: tuple[str, ...] = ()
    """The SBOM specifications, e.g. ``("spdx2",)``, that have no form of the
    element that the checker can read.  An active rule is ``not-checked`` on them
    and does not affect the verdict; its probe checks it on the others."""

    # -- The check --------------------------------------------------------

    probe: ProbeRef | None = None
    """Probe to run for this rule.  ``None`` for catalogue-only and TBD
    rules (they appear in the catalogue but no probe is invoked) and for
    roll-ups (their result comes from their sub-rules)."""

    # -- Sub-rules --------------------------------------------------------

    aggregation: Aggregation = ""
    """How the rule relates to its sub-rules; see :data:`Aggregation`."""

    parent: str = ""
    """Slug of the rule that this sub-rule belongs to; empty for a top-level
    rule."""

    sub: int = 0
    """Sequence number of a sub-rule within its parent, 1 to 99, rendered as
    ``.M`` at the end of the rule id; ``0`` for a top-level rule."""

    @property
    def is_roll_up(self) -> bool:
        """True if the result of the rule comes from its sub-rules."""
        return self.aggregation in ("any-of", "all-of")

    def probe_for(self, sbom_spec: str) -> ProbeRef | None:
        """
        Get the probe that evaluates the rule on an SBOM specification.

        Args:
            sbom_spec: The SBOM specification, e.g. ``"spdx3"``.

        Returns:
            ProbeRef | None: The override of :attr:`probe` for the
                specification if it has one, else :attr:`probe`.
        """
        if self.probe is None:
            return None
        return self.probe.overrides.get(sbom_spec, self.probe)

    # -- Output mappings --------------------------------------------------

    oscal_control_id: str = ""
    """Optional override for the future OSCAL ``control-id``.  When empty,
    the OSCAL exporter is expected to lowercase the SARIF rule id."""

    json_group: str | None = None
    """JSON output group / key prefix (e.g. ``"aiPackages"``).  ``None`` means
    the rule, if emitted, lives at the top level of the JSON output."""

    json_key: str | None = None
    """JSON output key within ``json_group``.  ``None`` means the rule is
    not emitted in JSON output."""

    @property
    def component_kinds(self) -> tuple[str, ...]:
        """The kinds of component that the rule's probe is about; empty if it is
        about the document, or reads an ``attribute`` whose results are in the
        lists that every checker has. See also :meth:`Spec.component_kinds`."""
        if self.probe is None:
            return ()
        attribute = self.probe.params.get("attribute")
        if attribute and attribute not in RULE_ONLY_COMPONENT_ELEMENT_IDS:
            return ()
        return self.probe.component_kinds


@dataclass(frozen=True, kw_only=True)
class Spec:  # pylint: disable=too-many-public-methods
    """A compliance standard's full rule catalogue.

    Shared metadata at the standard level (general help URL, taxonomy
    names) lives here; per-rule overrides live on :class:`SpecRule`.
    """

    # -- Identity ---------------------------------------------------------

    id: str
    """Compliance-standard identifier, e.g. ``"ntia"`` / ``"fsct3"``.  Registry
    key, YAML filename, and the value emitted in SARIF
    ``run.properties.complianceStandard``.  Its uppercase form is used in rule
    ids when :attr:`rule_prefix` is empty, so it must be a hyphen-free,
    uppercase-safe token (lowercase ASCII letters/digits, starting with a letter)."""

    title: str
    """Human-readable standard name, e.g. ``"2021 NTIA SBOM Minimum
    Elements"``."""

    rule_prefix: str = ""
    """Prefix of every rule id, e.g. ``"BOM-NTIA2021"`` (source-spec token and
    edition year, as in the BOM requirements ontology).  Empty selects the
    default ``SBOM-<ID>`` form."""

    sbom_specs: tuple[str, ...] = ()
    """SBOM specifications (``"spdx2"``, ``"spdx3"``) the standard can be checked
    on.  Empty means any.  On another specification no rule applies."""

    uri: str = ""
    """General documentation URL for the standard.  Used as the fallback
    when a :class:`SpecRule` does not provide its own ``spec_clause_uri``."""

    advisory: str = ""
    """What a result of the standard means, e.g. that its elements are not
    mandatory.  Reports state it as an advisory, followed by the elements of
    the rules that are not checked.  Empty states neither."""

    required_kinds: tuple[str, ...] = ()
    """Kinds of component (``"ai_model"``, ``"dataset"``) that an SBOM must
    have.  A rule about one is ``missing``, not ``not-applicable``, if the SBOM
    has no component of the kind.  An SBOM always needs a ``component`` and a
    ``system``, so a rule file cannot name them, nor a kind that no active
    rule is about."""

    kinds: tuple[SpecKind, ...] = ()
    """Kinds of component that the standard defines itself; see
    :class:`SpecKind`.  A kind that is not here is what the adapter of the SBOM
    specification says it is."""

    # -- Content ----------------------------------------------------------

    categories: tuple[SpecCategory, ...] = field(default_factory=tuple)
    """The standard's categories / clusters.  Each becomes a SARIF taxon in
    the category taxonomy."""

    maturity_levels: tuple[SpecMaturity, ...] = field(
        default_factory=lambda: DEFAULT_MATURITY_LEVELS
    )
    """The standard's maturity vocabulary, keyed by universal ordinal.
    **Optional in YAML** -- a flat spec omits it and the loader substitutes
    :data:`DEFAULT_MATURITY_LEVELS` (a single ``required`` / level ``0`` /
    ``required`` baseline).  When declared it must include level ``0``."""

    rules: tuple[SpecRule, ...] = field(default_factory=tuple)
    """The standard's rule catalogue.  Rules with ``status == "tbd"`` are
    excluded from SARIF emission entirely; rules with
    ``status == "catalogue-only"`` appear in the catalogue but never as
    results."""

    # -- Taxonomies -------------------------------------------------------

    taxonomies: SpecTaxonomies = field(default_factory=SpecTaxonomies)
    """The standard's :class:`SpecTaxonomies` (category + clause names).
    Output-format agnostic; consumed by the SARIF emitter as
    ``ToolComponent.name`` and by a future OSCAL exporter."""

    # -- Lookups by key ---------------------------------------------------

    def category(self, category_id: str) -> SpecCategory:
        """Look up a :class:`SpecCategory` by id; raise KeyError if absent."""
        for cat in self.categories:
            if cat.id == category_id:
                return cat
        raise KeyError(f"Spec {self.id!r} has no category {category_id!r}")

    def maturity(self, level: int) -> SpecMaturity:
        """Look up a :class:`SpecMaturity` by its ordinal; KeyError if absent."""
        for mat in self.maturity_levels:
            if mat.level == level:
                return mat
        raise KeyError(f"Spec {self.id!r} has no maturity level {level!r}")

    # -- Per-rule derived values ------------------------------------------

    def maturity_id(self, rule: SpecRule) -> str:
        """Spec-specific slug of ``rule``'s maturity level (``""`` if none)."""
        for mat in self.maturity_levels:
            if mat.level == rule.maturity:
                return mat.id
        return ""

    def oscal_control_id(self, rule: SpecRule) -> str:
        """Return the rule's OSCAL control id (override or lowercased rule id)."""
        return rule.oscal_control_id or self.rule_id(rule).lower()

    @staticmethod
    def report_name(rule: SpecRule) -> str:
        """PascalCase reporting name for ``rule``, derived from its slug.

        Used as the SARIF ``reportingDescriptor.name`` (and any other
        output format wanting a whitespace-free, human-readable rule name).
        Derived -- never stored -- so it cannot drift from :attr:`SpecRule.slug`;
        the two differ only in casing.  E.g. ``"ntia-component-supplier-missing"``
        -> ``"NtiaComponentSupplierMissing"``.
        """
        return "".join(seg.capitalize() for seg in rule.slug.split("-"))

    def rule_id(self, rule: SpecRule) -> str:
        """Compose the rule id ``[SPEC]-[CAT]-[NNN]``, plus ``.[M]`` for a
        sub-rule.

        The ``SPEC`` segment is :attr:`rule_prefix`, or ``SBOM-`` plus
        :attr:`id` uppercased when that is empty.
        """
        cat = self.category(rule.spec_category)
        prefix = self.rule_prefix or f"SBOM-{self.id.upper()}"
        suffix = f".{rule.sub}" if rule.sub else ""
        return f"{prefix}-{cat.code}-{rule.number:03d}{suffix}"

    def rule_uri(self, rule: SpecRule) -> str:
        """Rule's source-spec clause URL if set, otherwise the standard URL."""
        return rule.spec_clause_uri or self.uri

    def severity(self, rule: SpecRule) -> Severity:
        """The rule's severity, from its provision (emitted as SARIF ``level``)."""
        return _PROVISION_TO_SEVERITY[rule.provision]

    # -- Sub-rules --------------------------------------------------------

    def sub_rules(self, rule: SpecRule) -> tuple[SpecRule, ...]:
        """
        Get the sub-rules of a rule.

        Args:
            rule: A rule of the spec.

        Returns:
            tuple[SpecRule, ...]: The rules whose parent is ``rule``, in spec
                order.
        """
        if rule.parent:
            return ()
        return tuple(r for r in self.rules if r.parent == rule.slug)

    def parent_rule(self, rule: SpecRule) -> SpecRule | None:
        """
        Get the rule that a sub-rule belongs to.

        Args:
            rule: A rule of the spec.

        Returns:
            SpecRule | None: The parent; None for a top-level rule.
        """
        if not rule.parent:
            return None
        return next((r for r in self.rules if r.slug == rule.parent), None)

    def is_rolled_up(self, rule: SpecRule) -> bool:
        """
        Check if a rule only counts through a roll-up.

        Args:
            rule: A rule of the spec.

        Returns:
            bool: True if the rule is a sub-rule of an ``any-of`` or
                ``all-of`` rule.
        """
        parent = self.parent_rule(rule)
        return parent is not None and parent.is_roll_up

    def is_checked_on(self, rule: SpecRule, sbom_spec: str) -> bool:
        """
        Check if a rule is checked on an SBOM specification that the spec covers.

        Args:
            rule: An active rule of the spec.
            sbom_spec: ``"spdx2"`` or ``"spdx3"``.

        Returns:
            bool: False if :attr:`SpecRule.not_checked_on` lists ``sbom_spec``,
                or, for a roll-up, if that of every active sub-rule does.
        """
        if rule.is_roll_up:
            subs = (r for r in self.sub_rules(rule) if r.status == "active")
            return any(sbom_spec not in r.not_checked_on for r in subs)
        return sbom_spec not in rule.not_checked_on

    def component_kinds(self, rule: SpecRule) -> tuple[str, ...]:
        """
        Get the kinds of component that a rule is about.

        Args:
            rule: A rule of the spec.

        Returns:
            tuple[str, ...]: The :attr:`ProbeRef.component_kinds` of the
                rule's probe;
                those of its active sub-rules if the rule is a roll-up. Sorted;
                empty if the rule is about the document. A roll-up that
                :meth:`check_sub_rules` accepts has at most one.
        """
        if rule.is_roll_up:
            subs = [sub for sub in self.sub_rules(rule) if sub.status == "active"]
            return tuple(sorted({k for s in subs for k in self.component_kinds(s)}))
        return tuple(sorted(rule.probe.component_kinds)) if rule.probe else ()

    def check_sub_rules(self) -> None:
        """
        Check that sub-rules and the rules they belong to fit together.

        The sub-rules of a roll-up are combined component by component, so the
        active ones are about one kind of component at most. A rule that
        requires an element of every component is about the kind ``component``.
        Rules about the document fit any kind, as what they find counts for
        every component.

        Raises:
            ValueError: If a sub-rule does not have exactly one top-level
                parent of the same category and number, a rule has an unknown
                aggregation, or one but no sub-rule, or a roll-up cannot be
                computed.
        """
        for find_problem in (self._sub_rule_problem, self._aggregation_problem):
            for rule in self.rules:
                problem = find_problem(rule)
                if problem:
                    raise ValueError(f"rule {self.rule_id(rule)}: {problem}")

    def _sub_rule_problem(self, rule: SpecRule) -> str:
        """
        Find what is wrong with a rule as a sub-rule.

        Args:
            rule: A rule of the spec.

        Returns:
            str: The problem; empty if there is none.
        """
        is_number = isinstance(rule.sub, int) and not isinstance(rule.sub, bool)
        if (
            not is_number
            or bool(rule.parent) != bool(rule.sub)
            or not 0 <= rule.sub <= 99
        ):
            return (
                f"a sub-rule needs both a parent and a sub of 1..99; "
                f"got parent {rule.parent!r}, sub {rule.sub!r}"
            )
        if not rule.parent:
            return ""
        parents = [r for r in self.rules if r.slug == rule.parent]
        if len(parents) != 1 or parents[0].parent or not parents[0].aggregation:
            return (
                f"parent {rule.parent!r} must be the slug of one top-level rule "
                f"with an aggregation"
            )
        if parents[0].spec_category != rule.spec_category or (
            parents[0].number != rule.number
        ):
            return "a sub-rule must have the category and number of its parent"
        return ""

    def _aggregation_problem(self, rule: SpecRule) -> str:
        """
        Find what is wrong with a rule as the parent of its sub-rules.

        Args:
            rule: A rule of the spec.

        Returns:
            str: The problem; empty if there is none. A roll-up is evaluated
                together with its sub-rules, so they are active at the same
                maturity levels, and about the same components.
        """
        subs = [r for r in self.sub_rules(rule) if r.status == "active"]
        kinds = self.component_kinds(rule)
        allowed = get_args(Aggregation)
        problem = ""
        if rule.aggregation not in allowed:
            problem = f"aggregation must be one of {allowed!r}; "
            problem += f"got {rule.aggregation!r}"
        elif rule.aggregation and not self.sub_rules(rule):
            problem = "a rule with an aggregation needs a sub-rule"
        elif not rule.is_roll_up:
            pass
        elif rule.probe is not None:
            problem = "a roll-up must not have a probe"
        elif rule.not_checked_on:
            problem = "a roll-up must not have not_checked_on; set it on its sub-rules"
        elif (rule.status == "active") != bool(subs):
            problem = "a roll-up must be active if, and only if, a sub-rule is"
        elif any(r.maturity != rule.maturity for r in subs):
            problem = "a roll-up must have the maturity of its active sub-rules"
        elif len(kinds) > 1:
            problem = f"sub-rules must share one component kind; got {list(kinds)!r}"
        return problem

    # -- Maturity levels --------------------------------------------------

    @property
    def max_maturity(self) -> int:
        """Highest declared maturity ordinal (``0`` for a flat spec)."""
        return max((m.level for m in self.maturity_levels), default=0)

    def maturity_ordinals(self) -> tuple[int, ...]:
        """Declared maturity ordinals, ascending -- the valid assessment targets."""
        return tuple(sorted(m.level for m in self.maturity_levels))

    def resolve_maturity(self, level: int | str) -> int:
        """
        Get the ordinal of a maturity level given by ordinal or id.

        Args:
            level: The ordinal, as a number or text, or the id of a level in
                :attr:`maturity_levels`. An id matches exactly.

        Returns:
            int: The ordinal of the level.

        Raises:
            ValueError: If the spec does not declare the level.
        """
        for key in ("level", "id"):  # An ordinal wins over an equal id.
            for mat in self.maturity_levels:
                if str(level) == str(getattr(mat, key)):
                    return mat.level
        levels = sorted(self.maturity_levels, key=lambda mat: mat.level)
        if len(levels) == 1:
            raise ValueError(
                f"Compliance standard {self.id!r} has only maturity level "
                f"{levels[0].level}"
            )
        choices = ", ".join(f"{mat.level} ({mat.id})" for mat in levels)
        raise ValueError(
            f"Unknown maturity level {str(level)!r} for compliance standard "
            f"{self.id!r}; choose from {choices}"
        )

    # -- Rule selection ---------------------------------------------------

    @staticmethod
    def _in_scope(rule: SpecRule, target: int | None) -> bool:
        """True if ``rule`` applies when assessing at ``target`` (``maturity <=
        target``).  ``target is None`` means no maturity filter (all tiers)."""
        return target is None or rule.maturity <= target

    def active_rules(self, target: int | None = None) -> tuple[SpecRule, ...]:
        """Active rules in scope for an assessment ``target`` maturity.

        Excludes TBD + catalogue-only.  With ``target`` set, also excludes
        rules above the target (``maturity > target``) -- they are out of scope
        and are neither evaluated nor reported.  ``target is None`` keeps every
        active rule (all tiers).
        """
        return tuple(
            r for r in self.rules if r.status == "active" and self._in_scope(r, target)
        )

    def blocking_rules(self, target: int | None = None) -> tuple[SpecRule, ...]:
        """In-scope active rules whose failure breaks compliance.

        Only ``requirement`` provisions are blocking; ``recommendation`` /
        ``permission`` rules are still evaluated (warning / none) but
        are advisory -- a present-but-implausible value, say, is reported
        without making the SBOM non-conformant.  Sub-rules of a roll-up are not
        blocking either: the roll-up counts for them.  Honours the assessment
        ``target`` the same way as :meth:`active_rules`.
        """
        return tuple(
            r
            for r in self.rules
            if r.status == "active"
            and r.provision == "requirement"
            and not self.is_rolled_up(r)
            and self._in_scope(r, target)
        )

    def covers_sbom_spec(self, sbom_spec: str) -> bool:
        """
        Check if the standard can be checked on an SBOM specification.

        Args:
            sbom_spec: The SBOM specification, e.g. ``"spdx3"``.

        Returns:
            bool: True if :attr:`sbom_specs` is empty or lists ``sbom_spec``.
        """
        return not self.sbom_specs or sbom_spec in self.sbom_specs

    def emitted_rules(self) -> tuple[SpecRule, ...]:
        """Rules that appear in the SARIF catalogue (everything except TBD).

        Not maturity-filtered: the catalogue advertises the full rule surface
        of the spec regardless of the assessment target.
        """
        return tuple(r for r in self.rules if r.status != "tbd")
