# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Checker whose requirements and verdict come from a declarative spec."""

from __future__ import annotations

import inspect
from functools import cached_property, partial
from typing import TYPE_CHECKING, Any, get_args

from spdx_tools.spdx.validation.validation_message import (
    ValidationContext,
    ValidationMessage,
)

from .acceptance import accept
from .base_checker import (
    _COMPONENT_ELEMENT_ATTRS,
    _DOCUMENT_ELEMENT_ATTRS,
    BaseChecker,
)
from .constants import DEFAULT_SBOM_SPEC
from .model import Finding, Outcome, RuleResult
from .probes import check_params, lookup
from .registry import get_spec
from .report_sarif import report_sarif
from .rule_results import (
    JSON_KEY_ELEMENTS,
    element_id_of,
    no_system_note,
    roll_up_result,
    rule_relations,
)
from .spec import Acceptance, ProbeRef, Provision, Spec, SpecRule, check_kinds
from .spec_probes import probe_problem

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

_UNPARSED = Finding(component_id="document", note="The SBOM could not be parsed.")
_NOT_EVALUATED = Finding(
    component_id="document",
    note="No component is reachable from the SBOM root, so none was evaluated.",
)

# Kinds of component that a system can be as well, as the reports name them.
_ROOT_KINDS = {"ai_model": "an AI model", "dataset": "a dataset"}


# pylint: disable=too-many-instance-attributes
class RuleBasedChecker(BaseChecker):
    """
    Checker that evaluates the rules of a :class:`~.spec.Spec`.

    Each active rule at or below the chosen maturity level is evaluated once,
    when the checker is created: by the override of its probe for the SBOM
    specification of the document if it has one, else by its probe. Only rules
    with the ``requirement`` provision affect the verdict; the others are only
    reported.
    A spec without such a rule accepts every valid, complete document.

    The text and HTML reports are made for the registered standards only;
    for another spec, use the JSON report or the attributes of the checker.
    """

    #: Element ids in the order their rules are reported; rules of other
    #: elements follow, in spec order. Empty: spec order.
    _ELEMENT_ORDER: tuple[str, ...] = ()

    #: Whether the JSON report has every key that other checkers have, also
    #: those about elements that no rule reads.
    _HAS_ALL_JSON_KEYS: bool = False

    def __init__(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        file: str,
        validate: bool = True,
        compliance: str | Spec = "",
        sbom_spec: str = DEFAULT_SBOM_SPEC,
        maturity: int | str = 0,
    ) -> None:
        """
        Initialize the rule-based checker.

        Args:
            file: The name of the file to be checked.
            validate: Whether to validate the file.
            compliance: The id of a registered spec, or a spec to use as is.
            sbom_spec: The SBOM specification to be used.
            maturity: The ordinal or the id of the highest maturity level to
                check; 0 is the baseline.

        Raises:
            ValueError: If ``compliance`` is empty or not a registered spec id,
                if ``sbom_spec`` is not supported, if two rules of the spec
                have the same id, if a sub-rule does not fit its parent, if a
                kind that the spec defines is not valid, if the
                spec does not have the maturity level, or if the checker cannot
                evaluate an active rule of the spec.
        """
        if not compliance:
            raise ValueError("No compliance standard given; use a spec id or a Spec.")
        self._spec = (
            compliance if isinstance(compliance, Spec) else get_spec(compliance)
        )
        self._check_rule_ids()
        self._check_probes()
        self._maturity = self._spec.resolve_maturity(maturity)
        for rule in self._spec.active_rules(self._maturity):
            if rule.aggregation not in ("any-of", "all-of"):  # these have no probe
                self._probe(rule, rule.probe)
                for override in rule.probe.overrides.values() if rule.probe else ():
                    self._probe(rule, override)
        # BaseChecker.__init__ reads MIN_ELEMENTS to list the components
        # that miss information; a subclass may set its own baseline list,
        # also an empty one.
        baseline = self.MIN_ELEMENTS
        if baseline is BaseChecker.MIN_ELEMENTS:
            baseline = self._min_elements(0)
        self.MIN_ELEMENTS = list(  # pylint: disable=invalid-name
            dict.fromkeys([*baseline, *self._min_elements(1)])
        )

        super().__init__(
            file=file, validate=validate, compliance=self._spec.id, sbom_spec=sbom_spec
        )
        for kind in self._spec.kinds:
            self.adapter.define_kind(kind)

        self._rule_results = self._all_results()
        self._adopt_rule_results()
        self.compliant = bool(self.doc) and self.check_compliance()
        self._report_empty_maturity_levels()
        self._report_uncovered_sbom_spec()
        self._report_inapplicable_requirements()
        self._report_advisory()
        self._report_no_system()
        self._report_roots_of_another_kind()
        self._sort_components_by_provision()
        rows = [
            rule
            for rule in self._reported_rules()
            if self._result_of(rule).outcome in ("present", "missing")
        ]
        self.table_elements = [
            (self._label(rule), self._result_of(rule).outcome == "present")
            for rule in rows
        ]
        self.sub_rule_rows.update(
            i for i, rule in enumerate(rows) if self._spec.is_rolled_up(rule)
        )
        self._advisory_rows = frozenset(
            i
            for i, rule in enumerate(rows)
            if rule.provision == "recommendation" and i not in self.sub_rule_rows
        )

    @property
    def spec(self) -> Spec:
        """The spec that the checker evaluates."""
        return self._spec

    @property
    def maturity(self) -> int:
        """The ordinal of the highest maturity level that the checker evaluates."""
        return self._maturity

    @property
    def system_judged_by_model(self) -> list[str]:
        """
        The AI models that the rules about the system were evaluated on.

        Returns:
            list[str]: The name, or else the SPDX ID, of each root of the SBOM
                that is an ``ai_model``, sorted; empty if no rule about the
                system was evaluated.
        """
        roots = self._other_kind_roots
        return [name or ident for kind, name, ident in roots if kind == "ai_model"]

    def rule_results(self) -> dict[str, RuleResult]:
        """
        Retrieve the result of every rule of the spec.

        Returns:
            dict[str, RuleResult]: Rule id to its result, in spec order. A
                ``missing`` rule has at least one finding.
        """
        return dict(self._rule_results)

    def rule_findings(self) -> dict[str, list[Finding]]:
        """
        Retrieve the findings of each evaluated rule.

        Returns:
            dict[str, list[Finding]]: Rule id to its findings, in spec order;
                an empty list if the rule passes. Rules that are
                ``not-applicable``, ``out-of-scope`` or ``not-checked`` are
                left out.
        """
        return {
            rule_id: list(result.findings)
            for rule_id, result in self._rule_results.items()
            if result.outcome in ("present", "missing")
        }

    def output_json(self) -> dict[str, Any]:
        """
        Create a JSON-serializable result dict.

        Returns:
            dict[str, Any]: The report of :class:`BaseChecker`, plus
                ``ruleResults``: the result of every rule, in spec order,
                ``maturityLevel`` if the checker evaluates a level above the
                baseline, and ``systemJudgedByModel``, the
                :attr:`system_judged_by_model`, if there is one. A sub-rule has
                the id of its rule in ``parent``, and
                that rule has its :data:`~.spec.Aggregation` in
                ``aggregation``: if it is ``any-of`` or ``all-of``, its
                sub-rules do not count for the verdict themselves. Unless
                ``_HAS_ALL_JSON_KEYS``, it has no ``isNtiaConformant`` and no key
                about an element that no rule reads, such as
                ``componentIdentifiers``, which is about SPDX identifiers.
        """
        relations = rule_relations(self._spec)
        level = {"maturityLevel": self._maturity} if self._maturity else {}
        models = self.system_judged_by_model
        report = super().output_json()
        if not self._HAS_ALL_JSON_KEYS:
            read = {element_id_of(rule) for rule in self._spec.active_rules()}
            left_out = {k for k, e in JSON_KEY_ELEMENTS.items() if e not in read}
            for key in {"isNtiaConformant", *left_out}:
                del report[key]
        return {
            **report,
            **level,
            **({"systemJudgedByModel": models} if models else {}),
            "ruleResults": [
                {
                    "id": result.rule_id,
                    **relations[result.rule_id],
                    "outcome": result.outcome,
                    "findings": [
                        {"id": f.component_id, "name": f.component_name, "note": f.note}
                        for f in result.findings
                    ],
                }
                for result in self._rule_results.values()
            ],
        }

    def output_sarif(self, embed_sbom: bool = False) -> dict[str, Any]:
        """
        Create a SARIF 2.1.0 log.

        Args:
            embed_sbom: Whether to include the contents of the SBOM file.

        Returns:
            dict[str, Any]: The log of :class:`BaseChecker`, plus the rules of
                the spec, their categories, and their results.
        """
        return report_sarif(self, self._spec, self._rule_results, embed_sbom)

    def check_compliance(self) -> bool:
        """
        Check overall compliance with the spec.

        Returns:
            bool: True if the document was parsed and is valid, every element
                it refers to is defined, the spec covers its SBOM
                specification, no blocking rule is ``missing``, and at least
                one is checked, if there are any.
        """
        outcomes = self._blocking_outcomes()
        return (
            bool(self.doc)
            and not self.validation_messages
            and self._all_referenced_elements_defined()
            and self._spec.covers_sbom_spec(self.sbom_spec)
            and "missing" not in outcomes
            and not self._no_requirement_checked()
        )

    def get_components_without_suppliers(self) -> list[tuple[str, str]]:
        """
        Retrieve components missing supplier information.

        Returns:
            list[tuple[str, str]]: (name, SPDX ID) of each component, as in
                :class:`BaseChecker`, then, if the spec covers the SBOM
                specification, of those whose supplier is an agent with the
                name ``NOASSERTION``.
        """
        missing = super().get_components_without_suppliers()
        if not self._spec.covers_sbom_spec(self.sbom_spec):
            return missing
        stated = self.adapter.get_ids_with_no_assertion_for("supplier")
        components = self.adapter.get_components_of_kind(
            "component", self.reachable_component_ids
        )
        return missing + [c for c in components if c[1] in stated and c not in missing]

    def _blocking_outcomes(self) -> set[str]:
        """
        Get the outcomes of the rules that affect the verdict.

        Returns:
            set[str]: The outcomes; empty if there is no such rule.
        """
        return {
            self._result_of(rule).outcome
            for rule in self._spec.blocking_rules(self._maturity)
        }

    def _no_requirement_checked(self) -> bool:
        """Check if the spec has rules that affect the verdict, but none was
        evaluated on this SBOM."""
        outcomes = self._blocking_outcomes()
        return bool(outcomes) and outcomes <= {"not-applicable", "not-checked"}

    def _maturity_label(self) -> str:
        """
        Get the maturity level to state in the text and HTML reports.

        Returns:
            str: The ordinal and id of the level; empty at the baseline.
        """
        if not self._maturity:
            return ""
        return f"{self._maturity} ({self._spec.maturity(self._maturity).id})"

    def _check_rule_ids(self) -> None:
        """
        Check that every rule of the spec has its own id, and sub-rules and
        the kinds that the spec defines are valid.

        Raises:
            ValueError: If a rule id cannot be composed, two rules share one,
                a sub-rule does not fit its parent, or
                :func:`~.spec.check_kinds` does not accept the kinds.
        """
        try:
            ids = [self._spec.rule_id(rule) for rule in self._spec.rules]
        except KeyError as err:
            raise ValueError(f"Spec {self._spec.id!r}: {err.args[0]}") from err
        duplicates = sorted({rule_id for rule_id in ids if ids.count(rule_id) > 1})
        if duplicates:
            raise ValueError(
                f"Spec {self._spec.id!r}: duplicate rule ids: {', '.join(duplicates)}"
            )
        try:
            self._spec.check_sub_rules()
        except ValueError as err:
            raise ValueError(f"Spec {self._spec.id!r}, {err}") from err
        try:
            check_kinds(self._spec.kinds, self._spec.sbom_specs)
        except ValueError as err:
            raise ValueError(f"Spec {self._spec.id!r}: {err}") from err

    def _check_probes(self) -> None:
        """
        Check that every probe, and every override of it, fits its rule and the
        spec.

        Raises:
            ValueError: If one does not; see :func:`.spec_probes.probe_problem`.
        """
        for rule in self._spec.rules:
            problem = probe_problem(self._spec, rule)
            if problem:
                raise ValueError(f"{self._where(rule)}: {problem}")

    def _adopt_rule_results(self) -> None:
        """
        Give the results that the reports share what the rules found.

        The list of components without an element, or the flag of a document
        element, is filled before the rules are evaluated, for every component.
        For an element that a rule read, it takes the findings of the rule, so
        that the lists of missing information and the JSON report agree with the
        rule result: a rule can have an override of its probe, be about one kind
        of component, or accept "no assertion". A finding about the document has
        its note as name and ``document`` as ID. If the rule is not checked, as
        the SBOM is not about a system, nothing is missing. The SBOM types are
        what the document states, not a flag, so they are left as they are.
        """
        adopted = False
        for rule in self._spec.active_rules(self._maturity):
            result = self._result_of(rule)
            if (
                rule.probe is None
                or self.sbom_spec in rule.not_checked_on
                or result.outcome not in ("present", "missing", "not-checked")
                or result.findings in ((_UNPARSED,), (_NOT_EVALUATED,))
            ):
                continue  # The rule found nothing about the element itself
            attribute = str(rule.probe.params.get("attribute"))
            flag = _DOCUMENT_ELEMENT_ATTRS.get(attribute, "")
            if attribute in _COMPONENT_ELEMENT_ATTRS:
                missing = [
                    (f.component_name or f.note, f.component_id)
                    for f in result.findings
                ]
                setattr(self, _COMPONENT_ELEMENT_ATTRS[attribute], missing)
                adopted = True
            elif isinstance(getattr(self, flag, None), bool):
                setattr(self, flag, not result.findings)
        if adopted:
            self.all_components_without_info = self._get_all_components_without_info()

    def _report_uncovered_sbom_spec(self) -> None:
        """
        Say why an SBOM in a specification the spec does not cover fails.

        No rule applies to it, so no missing information is listed either.
        """
        if self._spec.covers_sbom_spec(self.sbom_spec):
            return
        self.all_components_without_info = []
        self._conformance_messages.append(
            ValidationMessage(
                f"Compliance standard {self._spec.id!r} can only be checked on "
                f"{', '.join(self._spec.sbom_specs)} SBOMs; this SBOM is "
                f"{self.sbom_spec}.",
                ValidationContext(),
            )
        )

    def _report_inapplicable_requirements(self) -> None:
        """Say why an SBOM fails if no requirement applies to its components."""
        covered = self._spec.covers_sbom_spec(self.sbom_spec)
        if not covered or not self._no_requirement_checked():
            return
        rules = self._spec.blocking_rules(self._maturity)
        rules = tuple(r for r in rules if self.sbom_spec not in r.not_checked_on)
        kinds = sorted({k for rule in rules for k in self._spec.component_kinds(rule)})
        text = (
            f"No requirement of {self._spec.id!r} applies to this SBOM: it has "
            f"no component of the kinds that they are about: {', '.join(kinds)}."
        )
        if not rules:
            text = (
                f"No requirement of {self._spec.id!r} can be checked on "
                f"{self.sbom_spec} SBOMs."
            )
        self._conformance_messages.append(ValidationMessage(text, ValidationContext()))

    def _report_advisory(self) -> None:
        """
        State what a result of the spec means, and what was not checked.

        Only for a parsed SBOM, and a spec with an :attr:`~.spec.Spec.advisory`.
        The rules that are ``not-checked`` are named by their element.
        """
        if not self.doc or not self._spec.advisory:
            return
        unchecked = [
            rule.element_description or self._spec.rule_id(rule)
            for rule in self._spec.rules
            if self._result_of(rule).outcome == "not-checked"
        ]
        text = f"Advisory: {self._spec.advisory}"
        if unchecked:
            text += (
                f" Not checked ({len(unchecked)} of {len(self._spec.rules)} "
                f"rules): {', '.join(unchecked)}."
            )
        self._conformance_messages.append(ValidationMessage(text, ValidationContext()))

    @cached_property
    def _system_rules(self) -> list[SpecRule]:
        """The rules about the system that were evaluated, in spec order."""
        return [
            rule
            for rule in self._spec.rules
            if "system" in rule.component_kinds
            and self._result_of(rule).outcome in ("present", "missing")
        ]

    @cached_property
    def _other_kind_roots(self) -> list[tuple[str, str, str]]:
        """
        Find the roots that rules about the system read as another kind too.

        Returns:
            list[tuple[str, str, str]]: Kind (a key of ``_ROOT_KINDS``), name
                and SPDX ID of each system of that kind, sorted; empty if
                no rule about the system was evaluated.
        """
        if (
            self.sbom_spec != "spdx3"  # SPDX 2 has no class for these kinds
            or not self._system_rules
            or not self.components_evaluated
        ):
            return []
        reachable = self.reachable_component_ids
        systems = set(self.adapter.get_components_of_kind("system", reachable))
        return sorted(
            (kind, *entry)
            for kind in _ROOT_KINDS
            for entry in self.adapter.get_components_of_kind(kind, reachable)
            if entry in systems
        )

    def _report_no_system(self) -> None:
        """
        Add one advisory if the rules about the system found no system.

        Each of these rules is then ``missing`` with the same note, which the
        short text report does not show, or ``not-checked``, without a note.
        A rule about another kind too can be evaluated without a system. If no
        component was evaluated at all, the reports state that themselves.
        """
        covered = self._spec.covers_sbom_spec(self.sbom_spec)
        if not covered or not self.components_evaluated:
            return
        rules = [
            rule
            for rule in self._spec.active_rules(self._maturity)
            if rule.probe and "system" in rule.probe.component_kinds
        ]
        if not rules or self.has_components("system"):
            return
        unchecked = [
            rule.element_description or self._spec.rule_id(rule)
            for rule in rules
            if self._result_of(rule).outcome == "not-checked"
        ]
        if unchecked:
            effect = f"were not checked: {', '.join(unchecked)}."
        elif any(rule.component_kinds == ("system",) for rule in rules):
            effect = "could not be met."
        else:
            return
        self._conformance_messages.append(
            ValidationMessage(
                f"Advisory: {no_system_note(self._spec.kinds)} So the rules about the "
                f"system {effect}",
                ValidationContext(),
            )
        )

    def _report_roots_of_another_kind(self) -> None:
        """
        Add an advisory for each system that is a model or a dataset too.

        A root package that is the system is so whatever else it is, so the
        rules about the system were evaluated on it. That is how this tool
        reads an SBOM, which the message says: no standard is quoted for it.
        """
        elements = ", ".join(
            rule.element_description or self._spec.rule_id(rule)
            for rule in self._system_rules
        )
        for kind, name, spdx_id in self._other_kind_roots:
            self._conformance_messages.append(
                ValidationMessage(
                    f"Advisory: {name or spdx_id!r}, a root of the SBOM, is read "
                    f"as {_ROOT_KINDS[kind]}. This tool reads it as the system "
                    "as well, so the rules about the system were evaluated on it "
                    f"too: {elements}. This is the reading of this tool; it is "
                    "not taken from the standard.",
                    ValidationContext(spdx_id=spdx_id),
                )
            )

    def _sort_components_by_provision(self) -> None:
        """
        Tell components without required information from the others.

        Information is required if a rule with the ``requirement`` provision is
        about it. That of the other rules leaves ``all_components_without_info``
        for ``components_without_advisory_info`` if a rule recommends it, and is
        in neither list if the rules only permit it. What the roll-ups and the
        rules about one kind of component found is added to either list. The
        sub-rules of a roll-up are left out, as the roll-up reports for them.
        """
        names = {
            provision: set(
                self._element_names(
                    rule
                    for rule in self._counted_rules()
                    if rule.provision == provision
                )
            )
            for provision in get_args(Provision)
        }
        recommended = names["recommendation"] - names["requirement"]
        permitted = names["permission"] - names["requirement"]
        entries = self.all_components_without_info
        self.all_components_without_info = [
            *(entry for entry in entries if entry[0] not in recommended | permitted),
            *self._components_missing_by_kind("requirement"),
        ]
        self.components_without_advisory_info.extend(
            [
                *(entry for entry in entries if entry[0] in recommended),
                *self._components_missing_by_kind("recommendation"),
            ]
        )

    def _components_missing_by_kind(
        self, provision: Provision
    ) -> list[tuple[str, list[tuple[str, str]]]]:
        """
        Get what the failing roll-ups and rules about one kind of component found.

        Args:
            provision: The provision of the rules to include.

        Returns:
            list[tuple[str, list[tuple[str, str]]]]: For each such rule, its
                label and the (name, SPDX ID) of each component; the note of a
                finding, or else the ID, stands in for a missing name. A finding
                about the document without a note is about no component, so it is
                left out. Empty if no component was evaluated, which the reports
                state themselves.
        """
        if not self.components_evaluated:
            return []
        entries = [
            (
                self._label(rule),
                [
                    (f.component_name or f.note or f.component_id, f.component_id)
                    for f in self._result_of(rule).findings
                    if f.note or not f.is_document_level
                ],
            )
            for rule in self._counted_rules()
            if (rule.component_kinds or rule.is_roll_up) and rule.provision == provision
        ]
        return [(label, components) for label, components in entries if components]

    def _label(self, rule: SpecRule) -> str:
        """
        Get the label of a rule in the text and HTML reports.

        Args:
            rule: A rule of the spec.

        Returns:
            str: Its competency question, or its id if it has none.
        """
        return rule.competency_question or self._spec.rule_id(rule)

    def _info_label(self, info_name: str) -> str:
        """
        Get what the text and HTML reports call missing information.

        Args:
            info_name: The name of the information in
                ``all_components_without_info``.

        Returns:
            str: For a ``MIN_ELEMENTS`` name, what the first rule that checks
                the element calls it: its ``element_description``, without
                "component" or "primary component", as the lists are of
                components. Else, and if the rule has no description,
                ``info_name``.
        """
        for rule in self._counted_rules():
            if self._element_names([rule]) == [info_name]:
                described = rule.element_description.removeprefix("primary ")
                return described.removeprefix("component ") or info_name
        return info_name

    def _report_empty_maturity_levels(self) -> None:
        """
        Add an advisory message if the chosen level adds no rule.

        The result is then that of the highest level below it that has a rule.
        """
        levels = [rule.maturity for rule in self._spec.active_rules(self._maturity)]
        highest = max(levels, default=0)
        if highest >= self._maturity:
            return
        self._conformance_messages.append(
            ValidationMessage(
                f"Advisory: no rule of {self._spec.id!r} is checked above maturity "
                f"level {highest}, so the result at level {self._maturity} is "
                f"that of level {highest}.",
                ValidationContext(),
            )
        )

    def _min_elements(self, lowest: int) -> list[str]:
        """
        Get the ``MIN_ELEMENTS`` names of the evaluated component rules.

        Args:
            lowest: The lowest maturity level of the rules to include.

        Returns:
            list[str]: The names, in spec order.
        """
        return self._element_names(
            rule for rule in self._counted_rules() if rule.maturity >= lowest
        )

    def _element_names(self, rules: Iterable[SpecRule]) -> list[str]:
        """
        Get the ``MIN_ELEMENTS`` names of the elements that rules check.

        Args:
            rules: Rules of the spec.

        Returns:
            list[str]: Keys of ``_COMPONENTS_WITHOUT_INFO``, in rule order.
                Roll-ups and rules about one kind of component are left out, as
                these lists are about one element of every component.
        """
        names = {
            attr: name for name, (attr, _) in self._COMPONENTS_WITHOUT_INFO.items()
        }
        attrs = (
            _COMPONENT_ELEMENT_ATTRS.get(element_id_of(rule), "")
            for rule in rules
            if not rule.component_kinds and not rule.is_roll_up
        )
        return list(dict.fromkeys(names[attr] for attr in attrs if attr in names))

    def _reported_rules(self) -> list[SpecRule]:
        """
        Get the evaluated rules in the order they are reported.

        Returns:
            list[SpecRule]: The rules of ``_ELEMENT_ORDER`` elements, in that
                order, then the other rules; spec order within each. Sub-rules
                follow the rule that they belong to.
        """
        position = {element: i for i, element in enumerate(self._ELEMENT_ORDER)}
        top_level = sorted(
            (rule for rule in self._spec.rules if not rule.parent),
            key=lambda rule: position.get(element_id_of(rule), len(position)),
        )
        active = self._spec.active_rules(self._maturity)
        return [
            rule
            for top in top_level
            for rule in (top, *self._spec.sub_rules(top))
            if rule in active
        ]

    def _counted_rules(self) -> list[SpecRule]:
        """
        Get the evaluated rules that count on their own.

        Returns:
            list[SpecRule]: The reported rules, without the sub-rules that a
                roll-up reports for.
        """
        return [r for r in self._reported_rules() if not self._spec.is_rolled_up(r)]

    def _where(self, rule: SpecRule) -> str:
        """
        Name a rule in an error message.

        Args:
            rule: A rule of the spec.

        Returns:
            str: The ids of the spec and the rule.
        """
        return f"Spec {self._spec.id!r}, rule {self._spec.rule_id(rule)}"

    def _probe(
        self, rule: SpecRule, ref: ProbeRef | None
    ) -> Callable[[], Iterable[Finding]]:
        """
        Get a probe of a rule, whatever the SBOM specification.

        Args:
            rule: An active rule of the spec.
            ref: Its ``probe``, or an override of it.

        Returns:
            Callable[[], Iterable[Finding]]: The probe, given this checker and
                the rule's parameters.

        Raises:
            ValueError: If the rule has no registered probe, or the probe does
                not take the rule's parameters.
        """
        where = self._where(rule)
        if ref is None:
            raise ValueError(f"{where}: active rule has no probe")
        try:
            probe = lookup(ref.name)
            check_params(ref.name, ref.params)
        except (KeyError, ValueError) as err:  # No such probe, or bad values.
            raise ValueError(f"{where}: {err.args[0]}") from err
        try:
            inspect.signature(probe).bind(self, **ref.params)
        except TypeError as err:
            raise ValueError(
                f"{where}: probe {ref.name!r} does not take the "
                f"parameters {sorted(ref.params)}"
            ) from err
        return partial(probe, self, **ref.params)

    def _evaluate(self, rule: SpecRule) -> list[Finding]:
        """
        Run the probe of a rule for the SBOM specification of the document.

        Args:
            rule: An active rule of the spec.

        Returns:
            list[Finding]: What the probe found, without what the rule accepts
                (see ``_accept_with_advisory``); empty if nothing is missing.

        Raises:
            ValueError: If the checker does not evaluate the rule's element on
                this SBOM specification.
        """
        ref = rule.probe_for(self.sbom_spec)
        probe = self._probe(rule, ref)
        try:
            findings = list(probe())
        except ValueError as err:
            raise ValueError(f"{self._where(rule)}: {err}") from err
        if ref is None or not ref.accept_with_advisory or not self.doc:
            return findings
        return self._accept_with_advisory(rule, ref, findings)

    def _accept_with_advisory(
        self, rule: SpecRule, ref: ProbeRef, findings: list[Finding]
    ) -> list[Finding]:
        """
        Accept what a rule accepts with an advisory, and say so in one message
        for each :data:`~.spec.Acceptance`, which does not affect the verdict.

        Args:
            rule: An active rule of the spec.
            ref: Its probe that ran, which has ``accept_with_advisory``.
            findings: What the probe found.

        Returns:
            list[Finding]: The findings about what is not accepted.
        """
        findings, accepted = accept(self, ref, findings)
        texts: dict[Acceptance, str] = {
            "no_assertion": 'stated as not known ("no assertion")',
            "imported": "given only by an element that the SBOM imports, whose name "
            "is not in this document and was not verified",
        }
        for value, text in texts.items():
            self._advise(rule, text, accepted.get(value, set()))
        return findings

    def _advise(self, rule: SpecRule, text: str, ids: set[str]) -> None:
        """
        Add an advisory message about what a rule accepts, if there is any.

        Args:
            rule: The rule.
            text: What the message says about the element of the rule.
            ids: The SPDX IDs of the components, or other elements, that it is
                about, or ``document``.
        """
        if not ids:
            return
        what = rule.element_description or rule.element_id or rule.slug
        text = f"Advisory: {what} {text} ({self._spec.rule_id(rule)})"
        if ids != {"document"}:
            components = self.adapter.get_components_of_kind("component", None)
            names = self.adapter.get_element_names()
            only_components = ids <= {spdx_id for _, spdx_id in components}
            text += f", for these {'components' if only_components else 'elements'}: "
            text += ", ".join(sorted(names.get(i) or i for i in ids))
        self._conformance_messages.append(
            ValidationMessage(f"{text}.", ValidationContext())
        )

    def _no_component_finding(self, kind: str) -> Finding | None:
        """
        Explain why no component of a kind was evaluated, if that is a defect.

        Args:
            kind: A kind of component that no reachable component has.

        Returns:
            Finding | None: What is wrong, as an SBOM states a system, and
                a component must be reachable from the root to be checked. None
                if every root package is one that the spec does not read as the
                system, or if the SBOM has no component of the kind and the
                spec does not require one (:attr:`~.spec.Spec.required_kinds`).
        """
        if kind == "system" and self.adapter.has_only_excluded_roots(kind):
            return None
        if kind == "system":
            note = no_system_note(self._spec.kinds)
        elif self.adapter.get_components_of_kind(kind, reachable_ids=None):
            note = f"No component of kind {kind!r} is reachable from the SBOM root."
        elif kind in self._spec.required_kinds:
            note = f"The SBOM has no component of kind {kind!r}."
        else:
            return None
        return Finding(component_id="document", note=note)

    def _all_results(self) -> dict[str, RuleResult]:
        """
        Evaluate the rules of the spec, roll-ups after the other rules.

        Returns:
            dict[str, RuleResult]: Rule id to its result, in spec order.

        Raises:
            ValueError: If the checker cannot evaluate a rule.
        """
        rules = {self._spec.rule_id(rule): rule for rule in self._spec.rules}
        checked = {
            rule_id: self._result(rule)
            for rule_id, rule in rules.items()
            if not rule.is_roll_up
        }
        return {
            rule_id: checked.get(rule_id) or self._roll_up_result(rule, checked)
            for rule_id, rule in rules.items()
        }

    def _roll_up_result(
        self, rule: SpecRule, results: dict[str, RuleResult]
    ) -> RuleResult:
        """
        Derive the result of a roll-up from its sub-rules.

        Args:
            rule: A roll-up of the spec.
            results: Rule id to its result, for every sub-rule of ``rule``.

        Returns:
            RuleResult: See :func:`.rule_results.roll_up_result`.
        """
        subs = [results[self._spec.rule_id(sub)] for sub in self._spec.sub_rules(rule)]
        return roll_up_result(self._spec.rule_id(rule), rule.aggregation, subs)

    def _result(self, rule: SpecRule) -> RuleResult:
        """
        Evaluate a rule, if it is in scope and applies to the SBOM.

        Args:
            rule: A rule of the spec that is not a roll-up.

        Returns:
            RuleResult: The outcome of the rule, with findings if ``missing``.

        Raises:
            ValueError: If the checker cannot evaluate the rule.
        """
        rule_id = self._spec.rule_id(rule)
        kinds = rule.probe.component_kinds if rule.probe else ()
        if rule.status != "active" or self.sbom_spec in rule.not_checked_on:
            return RuleResult(rule_id=rule_id, outcome="not-checked")
        if rule.maturity > self._maturity:
            return RuleResult(rule_id=rule_id, outcome="out-of-scope")
        covered = self._spec.covers_sbom_spec(self.sbom_spec)
        findings = tuple(self._evaluate(rule)) if covered else ()
        if not self.doc:
            findings = (_UNPARSED,)
        elif not covered:
            return RuleResult(rule_id=rule_id, outcome="not-applicable")
        elif kinds and not self.components_evaluated:
            findings = (_NOT_EVALUATED,)
        elif (
            kinds
            and "component" not in kinds  # A component was evaluated
            and not any(self.has_components(kind) for kind in kinds)
        ):
            reasons = (self._no_component_finding(kind) for kind in kinds)
            finding = next((reason for reason in reasons if reason), None)
            if finding is None:
                # Without a finding, a rule about the system has none to be asked of
                unmet: Outcome = (
                    "not-checked" if "system" in kinds else "not-applicable"
                )
                return RuleResult(rule_id=rule_id, outcome=unmet)
            findings = (finding,)
        return RuleResult(
            rule_id=rule_id,
            outcome="missing" if findings else "present",
            findings=findings,
        )

    def _result_of(self, rule: SpecRule) -> RuleResult:
        """
        Look up the result of a rule.

        Args:
            rule: A rule of the spec.

        Returns:
            RuleResult: The result computed when the checker was created.
        """
        return self._rule_results[self._spec.rule_id(rule)]
