---
SPDX-FileContributor: Arthit Suriyawongkul
SPDX-FileCopyrightText: 2026-present SPDX contributors
SPDX-FileType: DOCUMENTATION
SPDX-License-Identifier: Apache-2.0
---

# Declarative rule files

- Each `*.yaml` in this directory defines one compliance standard loaded by
  `registry.py` at import time;
  - dropping a new `<spec_id>.yaml` here is all that is needed to add
    a standard.
- Files prefixed with `_` (e.g. [`_example.yaml`](_example.yaml)) are skipped
  by the registry and not shipped.

## Probes

Probes are few and general: each is one way to obtain and evaluate information,
shared by many rules. A rule picks one in `probe`. An unknown probe or param is an
error when the file is loaded.

| Probe | Passes when |
| --- | --- |
| `require_component_attribute` | every component has the element `attribute` |
| `require_document_attribute` | the document has the element `attribute` |

### Accepting with an advisory

`accept_with_advisory`, next to the `name` of a probe, lists what passes with an
advisory message, as it says little:

```yaml
probe:
  name: require_document_attribute
  accept_with_advisory: [no_assertion]
  params: { attribute: dependency_relationship }
```

| Value | A document passes with an advisory if | Without it |
| --- | --- | --- |
| `no_assertion` | an element states "no assertion" for it | it passes, without an advisory |

- There is one message for each value and rule. It names the rule, its
  `element_description` and the elements, by name or else by ID, and does not
  affect the verdict.
- `no_assertion` fits a probe of the `attribute` `dependency_relationship`. A
  dependency relationship to `NoAssertionElement`, or `NOASSERTION` in SPDX 2,
  provides the element with or without it.
