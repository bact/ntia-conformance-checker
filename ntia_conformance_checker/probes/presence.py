# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Built-in presence probes.

Together these two probes cover every active rule in the NTIA and FSCT
catalogues -- rule-id reuse is high because the question being asked is
always the same shape ("is this attribute present?").
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ..model import COMPONENT_ELEMENT_IDS, DOCUMENT_ELEMENT_IDS, Finding
from ._registry import CheckerProtocol, probe

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence


# The kinds of component that every SBOM specification tells.
_KINDS = ("component", "system")

# The types of agent that every SBOM specification tells and that can be asked for.
_AGENT_TYPES = ("Person", "Organization")


def _check_component_params(params: Mapping[str, object]) -> None:
    """
    Check the ``kind`` param of :func:`require_component_attribute`.

    Args:
        params: The params of a rule's probe.

    Raises:
        ValueError: If it is not one of ``_KINDS``.
    """
    kind = params.get("kind", "component")
    if kind not in _KINDS:
        raise ValueError(f"kind must be one of {list(_KINDS)!r}; got {kind!r}")


@probe(
    "require_component_attribute",
    attributes=COMPONENT_ELEMENT_IDS,
    validate=_check_component_params,
)
def require_component_attribute(
    checker: CheckerProtocol, *, attribute: str, kind: str = "component"
) -> Iterable[Finding]:
    """Require every component of ``kind`` to declare ``attribute``.

    Yields one :class:`Finding` per component where ``attribute`` is absent
    or empty.  The component's SPDX-style id and human name are surfaced so
    SARIF / JSON / text emitters can locate the failure precisely.

    Args:
        checker: the running checker instance.
        attribute: an element id from
            :data:`ntia_conformance_checker.model.COMPONENT_ELEMENT_IDS`,
            e.g. ``"supplier"`` / ``"concluded_license"``.
        kind: ``"component"``, for every component, or ``"system"``, for the
            ones that the SBOM is about: its primary components.
    """
    for comp_name, comp_id in checker.components_without(attribute, kind):
        yield Finding(
            component_id=comp_id or "",
            component_name=comp_name or "",
        )


def _check_document_params(params: Mapping[str, object]) -> None:
    """
    Check the ``agent_types`` param of :func:`require_document_attribute`.

    Args:
        params: The params of a rule's probe.

    Raises:
        ValueError: If it is not a list of distinct ``_AGENT_TYPES``, or the
            ``attribute`` is not ``author``.
    """
    if "agent_types" not in params:
        return
    types = params["agent_types"]
    if (
        not isinstance(types, (list, tuple))
        or not types
        or any(value not in _AGENT_TYPES for value in types)
        or len(set(types)) != len(types)
    ):
        raise ValueError(
            f"agent_types must be a list of distinct values from "
            f"{list(_AGENT_TYPES)!r}; got {types!r}"
        )
    if params.get("attribute") != "author":
        raise ValueError("agent_types needs the attribute 'author'")


@probe(
    "require_document_attribute",
    attributes=DOCUMENT_ELEMENT_IDS,
    validate=_check_document_params,
)
def require_document_attribute(
    checker: CheckerProtocol, *, attribute: str, agent_types: Sequence[str] = ()
) -> Iterable[Finding]:
    """Require the SBOM document to declare ``attribute``.

    Yields a single document-level :class:`Finding` when the attribute is
    absent; yields nothing when present.

    Args:
        checker: the running checker instance.
        attribute: an element id from
            :data:`ntia_conformance_checker.model.DOCUMENT_ELEMENT_IDS`,
            e.g. ``"author"`` / ``"dependency_relationship"``.
        agent_types: for ``"author"``, ``"Person"`` and/or ``"Organization"``:
            only an author of one of these types with a name counts.
    """
    if not checker.document_has(attribute, agent_types):
        yield Finding(component_id="document", component_name="")
