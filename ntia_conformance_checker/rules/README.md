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
shared by many rules. A rule picks one in `probe` and gives it the names from the
SPDX model in `params`. An unknown probe, param, property or type is an error when
the file is loaded.

| Probe | Passes when |
| --- | --- |
| `require_component_attribute` | every component has the element `attribute` |
| `require_document_attribute` | the document has the element `attribute`; for `author`, `agent_types` (optional) says which authors count (see below) |
| `require_document_property` | the document or its creation information has at least one of `properties` |

`agent_types: [Person, Organization]`, or one of the two, with the `attribute`
`author`: only an author of one of these types, with a name that is not blank or
`NOASSERTION`, counts. On SPDX 2 it is a creator (SPDX 2.3.1 §6.8 "Creator
field"), and a `Tool` is not one; on SPDX 3, an agent in `createdBy` that the SBOM
defines. Without it, any creator counts.

`require_document_property` reads SPDX 3 only, so the spec must set
`sbom_specs: [spdx3]`; on SPDX 2 its rules are then `not-applicable`. A rule of
another spec can have it in an
[override for `spdx3`](#overrides-for-an-sbom-specification), or as its `probe` if
it has an override for `spdx2`. Anything else is an error when the file is loaded.
Properties are named as in SPDX 3.0.1 JSON, such as `createdBy`.

A property can be `name@Type`, to consider only the values of one type, such as
`createdBy@Organization`, which leaves out a person.

`Type` is named as in SPDX 3.0.1 JSON; a subclass counts. It must be the range of
the property (`Agent` for `createdBy`) or a subclass of it. An element must be
defined in the SBOM, as nothing else says what type it is, so one that is imported
does not count.
`name@!Type` is the opposite: it leaves out the values that the SBOM defines as
of the type or of a subclass, such as `createdBy@!SoftwareAgent`. An imported
element counts, as nothing says that it is of the type.

A name that every element or creation information has is an error, as asking for
it checks nothing: `spdxId`, `type`, `creationInfo`, `created` and `specVersion`.

What counts as a value:

- `NoneElement` does not count where an agent is asked for, as `createdBy`: it is
  not an `Agent` and names no one (SPDX 3.0.1 Core/Individuals/NoneElement).
- An agent that the SBOM defines counts as the value of a property if it has a
  name that is not blank or `NOASSERTION`.
- A reference to an element counts if the SBOM defines or imports the element,
  whichever property has it, or if it is `SpdxOrganization`, by either of its
  IRIs, which SPDX 3.0.1 defines (Core/Individuals).

### Accepting with an advisory

`accept_with_advisory`, next to the `name` of a probe or of an override, lists
what passes with an advisory message, as it says little:

```yaml
probe:
  name: require_document_attribute
  accept_with_advisory: [no_assertion]
  params: { attribute: dependency_relationship }
```

| Value | A document passes with an advisory if | Without it |
| --- | --- | --- |
| `no_assertion` | an element states "no assertion" for it | it passes, without an advisory |
| `imported` | it passes the probe only because of elements that the SBOM imports | it passes, without an advisory |

- There is one message for each value and rule. It names the rule, its
  `element_description` and the elements, by name or else by ID, and does not
  affect the verdict.
- `no_assertion` fits a probe of the `attribute` `dependency_relationship`. A
  dependency relationship to `NoAssertionElement`, or `NOASSERTION` in SPDX 2,
  provides the element with or without it.
- `imported` fits a probe of the `properties` of SPDX 3.

### Overrides for an SBOM specification

A `probe` can have, under the id of an SBOM specification (`spdx2` or `spdx3`),
a probe to run instead on SBOMs of that specification. The probe itself
evaluates the rule on any other SBOM, and stays the one that names the rule in
the reports: its element, labels and JSON keys.

```yaml
probe:
  name: require_document_attribute
  params: { attribute: author }
  spdx3:
    name: require_document_property
    params: { properties: [createdBy] }
```

- An override has a `name`, `params` and `accept_with_advisory` only, and differs
  from the probe. It does not take over the `accept_with_advisory` of the probe.
- Both are about the same thing: the document, or the components.
- The list of components without the element, or the JSON key of a document
  element, takes what the rule finds, so every report agrees with the rule
  result. Rules whose `probe` reads the same `attribute` therefore have the same
  override for a specification and the same params, and an override that runs on it
  cannot read the `attribute`. If no rule with the
  override is evaluated, as at a maturity level below theirs, the list and the
  JSON key keep what the probe itself finds, as for an element that no rule is
  about.
- The standard must be checked on the specification of the override and on
  another one: with `sbom_specs: [spdx3]`, the probe alone does the job.
