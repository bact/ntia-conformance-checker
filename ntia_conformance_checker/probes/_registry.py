# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Probe registry: name -> callable.

Probes are registered with the :func:`probe` decorator at import time and
looked up by name when the rule engine processes a YAML rule's
``probe.name``.

Probe signature (informal -- enforced by convention, not types):

    probe(checker: CheckerProtocol, **params) -> Iterable[Finding]

* ``checker`` -- the running checker instance.  Probes use the
  accessors of :class:`CheckerProtocol` rather than poking at private
  attributes.
* ``**params`` -- keyword arguments from the rule's ``probe.params`` YAML
  block.  Probes must declare every parameter explicitly (no ``**kwargs``)
  so the loader can validate parameter spelling.
* Returns -- iterable of :class:`Finding`.  Empty iterable means the rule
  passed.  Probes never decide severity, level, or rule id -- those live
  on :class:`SpecRule`.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from ..model import Finding, RelationshipPattern


class CheckerProtocol(Protocol):
    """Structural type for the probe-facing surface of a checker.

    Probes only need these accessors, so they type-hint against this
    protocol rather than importing the concrete ``BaseChecker`` -- any
    object providing this shape satisfies it.
    """

    def components_without(
        self, element_id: str, kind: str = "component"
    ) -> list[tuple[str, str]]:
        """Components of ``kind`` missing ``element_id``, as ``(name, spdx_id)``
        pairs."""
        raise NotImplementedError

    def document_has(self, element_id: str, agent_types: Sequence[str] = ()) -> bool:
        """True iff the SBOM document declares ``element_id``, as a named agent of
        one of ``agent_types`` if there are any."""
        raise NotImplementedError

    def components_without_property(
        self, kind: str, properties: Sequence[str], via: Sequence[str] = ()
    ) -> list[tuple[str, str]]:
        """See :meth:`.SbomAdapter.get_components_without_properties`."""
        raise NotImplementedError

    def components_without_relationship(
        self, kind: str, pattern: RelationshipPattern
    ) -> list[tuple[str, str]]:
        """See :meth:`.SbomAdapter.get_components_without_relationships`."""
        raise NotImplementedError

    def components_without_relationship_statement(
        self, kind: str, pattern: RelationshipPattern, has: Sequence[str] = ()
    ) -> list[tuple[str, str]]:
        """See
        :meth:`.SbomAdapter.get_components_without_relationship_statements`."""
        raise NotImplementedError

    def has_components(self, kind: str) -> bool:
        """True iff the SBOM has a reachable component of ``kind``."""
        raise NotImplementedError

    def document_declares(self, properties: Sequence[str]) -> bool:
        """See :meth:`.SbomAdapter.document_declares`."""
        raise NotImplementedError

    def get_doc_spec_version(self) -> str | None:
        """See :meth:`.SbomAdapter.get_doc_spec_version`."""
        raise NotImplementedError


ProbeFn = Callable[..., Iterable["Finding"]]
ParamsCheck = Callable[[Mapping[str, object]], None]

_PROBES: dict[str, ProbeFn] = {}
_ATTRIBUTE_SCOPES: dict[str, frozenset[str]] = {}
_PARAMS_CHECKS: dict[str, ParamsCheck] = {}
_SPDX3_ONLY: set[str] = set()


def probe(
    name: str,
    *,
    attributes: frozenset[str] | None = None,
    validate: ParamsCheck | None = None,
    spdx3_only: bool = False,
) -> Callable[[ProbeFn], ProbeFn]:
    """Register ``fn`` under ``name`` in the global probe registry.

    ``attributes`` is for a probe taking an ``attribute`` param: the element
    ids it accepts.  The loader then requires a rule's ``attribute`` to be one
    of them and to equal the rule's ``element_id``.

    ``validate`` raises ``ValueError`` if it does not accept the values of a
    rule's params; see :func:`check_params`.

    ``spdx3_only`` is for a probe that no SBOM of another specification can be
    evaluated with; see :func:`runs_on`.

    Raises ``ValueError`` on duplicate registration so accidental overrides
    fail loudly at import time, and on a probe that takes ``*args``/``**kwargs``
    (the loader validates YAML params against explicit parameters) or that is
    given ``attributes`` without an ``attribute`` parameter.
    """

    def deco(fn: ProbeFn) -> ProbeFn:
        params = inspect.signature(fn).parameters
        if any(p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD) for p in params.values()):
            raise ValueError(f"Probe {name!r} must declare its params explicitly.")
        if attributes is not None and "attribute" not in params:
            raise ValueError(f"Probe {name!r} has attributes but no 'attribute' param.")
        if name in _PROBES:
            raise ValueError(
                f"Probe {name!r} already registered as {_PROBES[name].__qualname__}; "
                f"refusing to overwrite with {fn.__qualname__}."
            )
        _PROBES[name] = fn
        if attributes is not None:
            _ATTRIBUTE_SCOPES[name] = attributes
        if validate is not None:
            _PARAMS_CHECKS[name] = validate
        if spdx3_only:
            _SPDX3_ONLY.add(name)
        return fn

    return deco


def lookup(name: str) -> ProbeFn:
    """Return the probe registered under ``name``; raise ``KeyError`` if absent."""
    try:
        return _PROBES[name]
    except KeyError as exc:
        raise KeyError(
            f"Probe {name!r} not registered.  Known probes: {sorted(_PROBES)!r}"
        ) from exc


def attribute_scope(name: str) -> frozenset[str] | None:
    """Element ids probe ``name`` accepts as ``attribute``; ``None`` if unrestricted."""
    return _ATTRIBUTE_SCOPES.get(name)


def runs_on(name: str, sbom_spec: str) -> bool:
    """False if probe ``name`` reads SPDX 3 only and ``sbom_spec`` is another
    SBOM specification."""
    return sbom_spec == "spdx3" or name not in _SPDX3_ONLY


def check_params(name: str, params: Mapping[str, object]) -> None:
    """
    Check the values of a rule's probe params, before the probe runs.

    Args:
        name: The probe name.
        params: The params of the rule.

    Raises:
        ValueError: If the probe does not accept a value, such as an unknown
            property name.
    """
    check = _PARAMS_CHECKS.get(name)
    if check is not None:
        check(params)


def registered_names() -> tuple[str, ...]:
    """All registered probe names, sorted.  For tests / introspection."""
    return tuple(sorted(_PROBES))
