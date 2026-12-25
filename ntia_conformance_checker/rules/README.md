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
SPDX model in `params`. An unknown probe, param, kind, property or element type is
an error when the file is loaded.

| Probe | Passes when |
| --- | --- |
| `require_component_attribute` | every component has the element `attribute` |
| `require_document_attribute` | the document has the element `attribute`; for `author`, `agent_types` (optional) says which authors count (see below) |
| `require_property` | every component of `kind` has at least one of `properties`; blank and no-assertion values do not count |
| `require_document_property` | the document or its creation information has at least one of `properties` |
| `require_any` | every component, or the document, passes at least one of `probes`; if they are about several kinds, every component of one of the kinds |

`agent_types: [Person, Organization]`, or one of the two, with the `attribute`
`author`: only an author of one of these types, with a name that is not blank or
`NOASSERTION`, counts. On SPDX 2 it is a creator (SPDX 2.3.1 §6.8 "Creator
field"), and a `Tool` is not one; on SPDX 3, an agent in `createdBy` that the SBOM
defines. Without it, any creator counts.

`require_property` and `require_document_property` read
SPDX 3 only, so the spec must set `sbom_specs: [spdx3]`; on SPDX 2 its rules are
then `not-applicable`. A rule of another spec can have them in an
[override for `spdx3`](#overrides-for-an-sbom-specification), or as its `probe` if
it has an override for `spdx2`. Anything else is an error when the file is loaded.
Properties are named as in SPDX 3.0.1 JSON, such as `software_packageVersion`.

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

`require_any` takes at least two probes, but not another `require_any`:

```yaml
probe:
  name: require_any
  params:
    probes:
      - name: require_property
        params: { kind: dataset, properties: [dataset_intendedUse] }
      - name: require_property
        params: { kind: dataset, properties: [dataset_datasetSize] }
```

All of them are about components, or all about the document. A
`require_component_attribute` probe is about the kind `component`. A component
is missing something only if every probe about its kind finds
it. If the SBOM has no component of the kind, the rule is `not-applicable`, as
with a single probe.

Probes about several kinds are for a rule that any one of the kinds can meet:

```yaml
probe:
  name: require_any
  params:
    probes:
      - name: require_property
        params: { kind: system, properties: [description] }
      - name: require_property
        params: { kind: ai_model, properties: [description] }
```

- The rule passes if every component of one kind passes: here the system (every
  one, if there are several), or every model. One of several models does not
  pass for the others.
- If no kind passes, the components of every kind that lack it are listed; it is
  enough to correct those of one kind.
- A kind that the SBOM has no component of does not pass the rule; the other
  kinds are still evaluated. If it has none of any of the kinds, the rule is
  `not-applicable` or `missing`, see [Kinds](#kinds).

What counts as a value:

- `NoneElement` does not count where an agent is asked for, as `createdBy`,
  `originatedBy` or `suppliedBy`: it is not an `Agent` and names no one (SPDX
  3.0.1 Core/Individuals/NoneElement).
- An agent that the SBOM defines counts as the value of a property if it has a
  name that is not blank or `NOASSERTION`.
  `NOASSERTION` does not count as `software_copyrightText`.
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
  name: require_component_attribute
  params: { attribute: supplier }
  spdx3:
    name: require_property
    params: { kind: component, properties: [suppliedBy] }
```

- An override has a `name`, `params` and `accept_with_advisory` only, and differs
  from the probe. It does not take over the `accept_with_advisory` of the probe.
- Both are about the same thing: the document, or the same kind of component
  (`component` for a `require_component_attribute` probe), or the same kinds.
- The list of components without the element, or the JSON key of a document
  element, takes what the rule finds, so every report agrees with the rule
  result. Rules whose `probe` reads the same `attribute` therefore have the same
  override for a specification and the same params, and a `require_any`, or an
  override, that runs on it cannot read the `attribute`. If no rule with the
  override is evaluated, as at a maturity level below theirs, the list and the
  JSON key keep what the probe itself finds, as for an element that no rule is
  about.
- The standard must be checked on the specification of the override and on
  another one: with `sbom_specs: [spdx3]`, the probe alone does the job.

## Provisions

| `provision` | If something is missing |
| --- | --- |
| `requirement` | the SBOM is not conformant; text and HTML reports list the components under "Missing required information" |
| `recommendation` | the verdict does not change; text and HTML reports list the components under "Missing recommended information" |
| `permission` | the verdict does not change, and nothing is listed as missing information, as a standard that permits something does not ask for it |

Every rule has an outcome in JSON `ruleResults`, and a row in the requirement
table if it was checked. `present` and `missing` state a fact, so that tools can show
coverage; for a `permission`, `missing` is not a problem, and SARIF reports it
with `kind: informational` and `level: none`.

## Kinds

`kind` is one of:

| Kind | SPDX 3.0.1 components |
| --- | --- |
| `component` | every `Package`, including `AIPackage` and `DatasetPackage` |
| `ai_model` | every `AIPackage`, except one that is an `application` and not also a `model` |
| `dataset` | every `DatasetPackage` |
| `system` | every `Package` that is a root of the SBOM (see "Roots" in [FAQ.md](../../FAQ.md)); some standards call it the primary component |

Only components reachable from the SBOM root are checked. If there is none of
the kind, the rule is `not-applicable`, or `missing` if the kind is `system` or
the SBOM has an unreachable one.
