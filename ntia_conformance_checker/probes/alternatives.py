# SPDX-FileContributor: Arthit Suriyawongkul
# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0

"""Probe that combines other probes, any of which is enough.

It lets a rule accept evidence that no single probe reads, such as a property
or a relationship.  To report each alternative as a rule of its own, use an
``any-of`` roll-up instead; see :data:`~ntia_conformance_checker.spec.Aggregation`.
"""

from __future__ import annotations

import inspect
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from ..spec import ProbeRef
from ._registry import CheckerProtocol, attribute_scope, check_params, lookup, probe

if TYPE_CHECKING:
    from collections.abc import Iterable

    from ..model import Finding


def _check_probe(ref: object) -> None:
    """
    Check one of the probes to combine, as the loader checks that of a rule.

    Args:
        ref: The probe, as in the rule file.

    Raises:
        ValueError: If it is not a mapping of the ``name`` and ``params`` of a
            registered probe that takes the params, or is ``require_any``.
    """
    if not isinstance(ref, Mapping) or not {"name"} <= set(ref) <= {"name", "params"}:
        raise ValueError(f"must be a mapping with a name and params; got {ref!r}")
    name, params = ref["name"], ref.get("params", {})
    if name == "require_any":
        raise ValueError("require_any cannot be nested")
    if not isinstance(name, str) or not isinstance(params, Mapping):
        raise ValueError(f"must have a name and a mapping of params; got {ref!r}")
    try:
        inspect.signature(lookup(name)).bind(None, **params)
    except KeyError as err:
        raise ValueError(err.args[0]) from err
    except TypeError as err:
        raise ValueError(f"params do not fit probe {name!r}: {err}") from err
    scope, attribute = attribute_scope(name), params.get("attribute")
    if scope is not None and (not isinstance(attribute, str) or attribute not in scope):
        raise ValueError(
            f"probe {name!r} attribute must be one of {sorted(scope)!r}; "
            f"got {attribute!r}"
        )
    check_params(name, params)


def _check_any_params(params: Mapping[str, object]) -> None:
    """
    Check the params of :func:`require_any`.

    Args:
        params: The params of a rule's probe.

    Raises:
        ValueError: If ``probes`` is not a list of at least two probes that are
            valid, and all about components or all about the document.
    """
    refs = params.get("probes")
    if not isinstance(refs, (list, tuple)) or len(refs) < 2:
        raise ValueError(f"probes must be a list of at least two probes; got {refs!r}")
    for i, ref in enumerate(refs, 1):
        try:
            _check_probe(ref)
        except ValueError as err:
            raise ValueError(f"probes, item {i}: {err}") from err
    kinds = {k for ref in refs for k in _kinds(ref) or ("document",)}
    if "document" in kinds and len(kinds) > 1:
        raise ValueError(
            f"probes must all be about components, or all about the document; "
            f"got {sorted(kinds)!r}"
        )


def _kinds(ref: Mapping[str, Any]) -> tuple[str, ...]:
    """Get the kind of component that a probe is about; empty for the document."""
    return ProbeRef(name=ref["name"], params=ref.get("params", {})).component_kinds


@probe("require_any", validate=_check_any_params)
def require_any(
    checker: CheckerProtocol, *, probes: list[dict[str, Any]]
) -> Iterable[Finding]:
    """Require every component, or the document, to pass one of ``probes``.

    Probes about several kinds of component are for a rule that any of the kinds
    can meet: it is enough that every component of one of the kinds passes one
    of the probes about that kind. A kind that the SBOM has no component of
    does not meet the rule.

    Args:
        checker: the running checker instance.
        probes: at least two probes, each with a ``name`` and ``params`` as in
            a rule; not ``require_any``. All are about components, of one
            ``kind`` or several (``component`` for a probe that reads an
            ``attribute`` of every component), or all about the document.

    Yields:
        Finding: One for each component that every probe about its kind finds, or
            for the document if every probe finds it; that of the first probe.
            None if every component of one of the kinds passes.
    """
    by_kind: dict[tuple[str, ...], list[dict[str, Finding]]] = {}
    for ref in probes:
        found = lookup(ref["name"])(checker, **ref.get("params", {}))
        by_kind.setdefault(_kinds(ref), []).append({f.component_id: f for f in found})
    if len(by_kind) > 1:
        by_kind = {k: v for k, v in by_kind.items() if checker.has_components(*k)}
    failing = [
        {key: f for key, f in first.items() if all(key in other for other in others)}
        for first, *others in by_kind.values()
    ]
    if all(failing):
        # A component can be of several kinds, such as a system that is a model.
        yield from {key: f for found in failing for key, f in found.items()}.values()
