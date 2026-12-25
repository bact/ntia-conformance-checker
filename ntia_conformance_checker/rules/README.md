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
SPDX model in `params`. An unknown probe, param, kind, property, value, element
type or relationship type is an error when the file is loaded.

| Probe | Passes when |
| --- | --- |
| `require_component_attribute` | every component has the element `attribute`; with `kind: system`, every one that the SBOM is about (see [Kinds](#kinds)) |
| `require_document_attribute` | the document has the element `attribute`; for `author`, `agent_types` (optional) says which authors count (see below) |
| `require_property` | every component of `kind` has at least one of `properties`, itself or on an element that it has a relationship in `via` (optional) to; blank and no-assertion values do not count |
| `require_relationship` | every component of `kind` is the `from` end, or the `to` end with `direction: to`, of at least one of `relationships`, with another element that the SBOM defines or imports at the other end, or "none"; `relationship_has` and `target` (optional) say what the relationship and the other end must be |
| `require_relationship_statement` | every component of `kind` is the `from` end of at least one of `relationships`, whatever is at the other end; every one of these relationships must have one of `has` (optional) |
| `require_document_property` | the document, or every `Bom` (such as an `Sbom`) that is a root of it, has at least one of `properties`, itself or in its creation information; a root that the SBOM does not define is skipped |
| `require_spec_version` | the `specVersion` of the document is `minimum` or higher, such as `"3.0.1"`; only the three numbers are compared, so `3.1.0-dev` is higher |
| `require_any` | every component, or the document, passes at least one of `probes`; if they are about several kinds, every component of one of the kinds |

`agent_types: [Person, Organization]`, or one of the two, with the `attribute`
`author`: only an author of one of these types, with a name that is not blank or
`NOASSERTION`, counts. On SPDX 2 it is a creator (SPDX 2.3.1 §6.8 "Creator
field"), and a `Tool` is not one; on SPDX 3, an agent in `createdBy` that the SBOM
defines. Without it, any creator counts.

The `attribute` `concluded_license` or `declared_license` is one of the two
only. A rule that either can meet combines them in a `require_any`.

These read SPDX 2 only, so a rule needs an
[override for `spdx3`](#overrides-for-an-sbom-specification), or
[`not_checked_on: [spdx3]`](#not-checked-on-an-sbom-specification):

| `attribute` | Present on SPDX 2 if |
| --- | --- |
| `producer` | the package has an originator, not a `Tool`, with a name (SPDX 2.3.1 §7.6 "Package originator field") |
| `cryptographic_hash`, `hash_algorithm` | the package has a checksum, which always has both, with a value in hexadecimal or base64 and another algorithm than ADLER32 (§7.10 "Package checksum field") |
| `software_identifier` | the package has an external reference of type `cpe22Type`, `cpe23Type`, `swid`, `purl`, `maven-central`, `npm`, `nuget`, `bower`, `swh` or `gitoid` (§7.21 "External reference field", Annex F); `unique_identifier` is the SPDX identifier |
| `tool_name` | a creator is a `Tool` with a name (§6.8 "Creator field") |
| `tool_version` | the name of such a `Tool` has a hyphen followed by a version like `1.0` or `v1.0`, or, at the end, by `10` or a commit hash, as in `Tool: toolidentifier-version` |

`require_property`, `require_relationship`, `require_relationship_statement`,
`require_document_property` and `require_spec_version` read SPDX 3 only, so the
spec must set `sbom_specs: [spdx3]`; on SPDX 2 its rules are then
`not-applicable`. A rule of another spec can have them in an
[override for `spdx3`](#overrides-for-an-sbom-specification), or as its `probe` if
it has an override for `spdx2` or [`not_checked_on: [spdx2]`](#not-checked-on-an-sbom-specification).
Anything else is an error when the file is loaded. Properties and relationship types
are named as in SPDX 3.0.1 JSON, such as `ai_typeOfModel` and `trainedOn`.

A property can be `name/value`, to ask for one value of a vocabulary:

- `software_primaryPurpose/container`: the property has this entry of its
  vocabulary.
- `externalRef/securityPolicy`, `externalIdentifier/packageUrl`: one of the
  external references or identifiers has this type, and a locator or an
  identifier. `externalIdentifier` alone leaves out the types that do not
  identify a component (`cve`, `email`, `securityOther`, `urlScheme`); each of
  them counts if the rule asks for it.
- A no-assertion value cannot be asked for, as it does not count.

It can be `name=text`, to ask for one text, such as `comment=reviewed`: a value of
the property is exactly this text. The property must have strings as values, not
objects or entries of a vocabulary, and the text cannot be blank or `NOASSERTION`.

It can also be a path, `a.b`, to ask for a property of the value of another. A
path can have any length and end in `/value` or `=text`:

- `originatedBy.externalIdentifier/email`, `suppliedBy.name`: a property of the
  agent. `createdBy.name` and `createdUsing.name` do this for the document.
- `verifiedUsing@Hash.algorithm/sha512`: a `Hash` of one algorithm (see `@Type`
  below).
- `ai_energyConsumption.ai_trainingEnergyConsumption.ai_energyQuantity`.

One value that has the rest of the path is enough. An element on the path must be
defined in the SBOM, not imported; another object must count as it does without
the path, so a hash needs a value, and `externalIdentifier.identifier` leaves out
the same types as `externalIdentifier`, unless the path asks for a type
(`externalIdentifier.externalIdentifierType/cve`).

Any property, alone or in a path, can be `name@Type`, to consider only the values
of one type:

- `verifiedUsing@Hash.hashValue`, `verifiedUsing@Hash`: a `Hash`, and not a
  `PackageVerificationCode`, which has the same properties (SPDX 3.0.1
  Core/Classes/Hash and Core/Classes/PackageVerificationCode).
- `originatedBy@Organization.name`: the name of an organization, and not of a
  person.

`Type` is named as in `types` below; a subclass counts. It must be the range of the
property (`IntegrityMethod` for `verifiedUsing`) or a subclass of it. The
properties after it are those of `Type`. An element must be defined in the SBOM,
also at the end of a path, as nothing else says what type it is: one that is
imported, or a listed license given only by its IRI, does not count.
`name@!Type` is the opposite: it leaves out the values that the SBOM defines as
of the type or of a subclass, such as `createdBy@!SoftwareAgent`. An imported
element counts, as nothing says that it is of the type.
`name@Type/value` and `name@Type=text` are errors: the entries of a vocabulary and
texts are not objects, and `externalIdentifier` and `externalRef` have values of
only one type.

`value_forms`, a param of `require_property` and `require_document_property`, says
what form the text of an external identifier or reference must have, by its type:

```yaml
probe:
  name: require_property
  params:
    kind: component
    properties:
      - originatedBy.externalIdentifier/email
      - originatedBy.externalIdentifier/urlScheme
    value_forms: { email: email, urlScheme: url }
```

| Form | The identifier, or a locator of the reference |
| --- | --- |
| `email` | has an `@` |
| `url` | starts with `http://` or `https://` |

Each type must be one that `properties` asks for, as `externalIdentifier/type` or
`externalRef/type`. Types that are not listed can have any text that counts. A type
that both have, such as `other`, has one form for both.

A name that every element, relationship or creation information has is an error,
also at the end of a path, as asking for it checks nothing: `spdxId`, `type`,
`creationInfo`, `relationshipType`, `from`, `to`, `created` and `specVersion`. So
is one with `@Type`; `kind` and `types` say what the ends of a relationship are. A
path in `relationship_has` can go through `from`, such as `from.name`, but not
through `to`, which can be several elements: `direction` and `target` are the way
to say what each end must be.

`require_relationship` takes the pattern of a relationship:

| Key | The relationship counts if |
| --- | --- |
| `relationships` | it has one of these types |
| `direction` | the component is its `from` end (default) or its `to` end |
| `relationship_has` | it has at least one of these properties itself, such as `completeness` or `scope/runtime` |
| `target` | the element at the other end matches this pattern |

The pattern of an element has at least one of these keys:

| Key | The element matches if |
| --- | --- |
| `types` | it is of one of these types, or of a subclass |
| `not_types` | it is of none of these types, nor of a subclass; each must be a subclass of one of `types`, or of `Element` without it |
| `has` | it has at least one of these properties |
| `has_all` | it has every one of these properties; one of `types`, or a subclass that is not left out, must be able to have them all |
| `relationship` | it is in a relationship of this pattern (the keys above; `direction` is that of the element), with an element that the pattern has not come through |

All the keys must hold for the same relationship and the same element. An element
must be defined in the SBOM to match, so an imported element or "none" does not. A
pattern can follow up to four relationships, and an element is not evidence for
itself: each relationship must lead to an element that is not the component or
another one that the pattern has come through. So "a model is trained on a dataset
that a model is trained on" needs a second model. It makes no difference if the
SBOM states several `to` elements in one relationship or in several. For example,
a model is trained on a dataset that contains a file with a content type:

```yaml
probe:
  name: require_relationship
  params:
    kind: ai_model
    relationships: [trainedOn]
    target:
      relationship:
        relationships: [contains]
        target: { types: [software_File], has: [contentType] }
```

`require_relationship_statement` is about what the component states, not about the
other end of the relationship, which can be anything: `NoAssertionElement`, an
element that the SBOM does not define, or the component itself.

| Key | Effect |
| --- | --- |
| `relationships` | the types that count |
| `relationship_has` (optional) | as in `require_relationship`: only a relationship with at least one of these properties counts |
| `has` (optional) | every relationship of the component that counts must have at least one of these properties, given by name only; "no assertion", such as a `completeness` of `noAssertion`, is a value here |

For example, a component states its dependencies, and how complete each statement is:

```yaml
probe:
  name: require_relationship_statement
  params: { kind: component, relationships: [contains, dependsOn], has: [completeness] }
```

`require_any` takes at least two probes, but not another `require_any`:

```yaml
probe:
  name: require_any
  params:
    probes:
      - name: require_property
        params: { kind: dataset, properties: [dataset_intendedUse] }
      - name: require_relationship
        params: { kind: dataset, relationships: [trainedOn, testedOn], direction: to }
```

All of them are about components, or all about the document. A
`require_component_attribute` probe is about the kind `component` if it has no
`kind`. A component is missing something only if every probe about its kind finds
it. If the SBOM has no component of the kind, the rule is `not-applicable`, as
with a single probe.

Probes about several kinds are for a rule that any one of the kinds can meet,
such as "the system or the models state a security policy":

```yaml
probe:
  name: require_any
  params:
    probes:
      - name: require_property
        params: { kind: system, properties: [externalRef/securityPolicy] }
      - name: require_property
        params: { kind: ai_model, properties: [externalRef/securityPolicy] }
```

- The rule passes if every component of one kind passes: here the system (every
  one, if there are several), or every model. One of several models does not
  pass for the others.
- If no kind passes, the components of every kind that lack it are listed; it is
  enough to correct those of one kind.
- A kind that the SBOM has no component of does not pass the rule; the other
  kinds are still evaluated. If it has none of any of the kinds, the rule is
  `not-applicable` or `missing`, see [Kinds](#kinds).
- Such a rule cannot be a sub-rule of a [roll-up](#sub-rules), which combines
  components of one kind, and does not count as the rule that a kind in
  `required_kinds` needs.

Use an `any-of` rule with [sub-rules](#sub-rules) instead if each alternative needs
its own outcome.

What counts as a value:

- `NoneElement` and `NoneLicense` count, as they state that there is none.
  `NoneElement` does not count where an agent or a tool is asked for, as
  `createdBy`, `createdUsing`, `originatedBy` or `suppliedBy`: it is not an `Agent`
  or a `Tool` and names none (SPDX 3.0.1 Core/Individuals/NoneElement); nor where a
  license is.
- An agent or a tool that the SBOM defines counts as the value of a property if it has a
  name that is not blank or `NOASSERTION`. As the other end of a relationship,
  any agent counts, unless `target` asks for its `name`, which then cannot be
  `NOASSERTION` either. `NOASSERTION` does not count as `software_copyrightText`.
- A reference to an element counts if the SBOM defines or imports the element,
  whichever property or relationship has it, or if it is `SpdxOrganization`, by
  either of its IRIs, which SPDX 3.0.1 defines (Core/Individuals). As the SBOM
  does not define that one, it does not match a `target`, `@Type` or path.
- A license is the `to` of a `hasDeclaredLicense` or `hasConcludedLicense`, or
  the value of a property whose values are licenses, such as `dataLicense`. It
  counts if it is one of these, and not a license expression that is blank or
  `NOASSERTION`:
  - an element that the SBOM defines as a `simplelicensing_AnyLicenseInfo`, not
    as another type, such as a `software_File`, a `Person` or a
    `simplelicensing_SimpleLicensingText`;
  - an element that the SBOM imports, whose type is unknown;
  - `NoneLicense`, but not `NoneElement` or `SpdxOrganization`;
  - the IRI of a license on the SPDX License List, such as
    `https://spdx.org/licenses/MIT`.
- The IRI of a listed license is recognized by its form,
  `https://spdx.org/licenses/<id>`. Whether the SPDX License List has the
  `<id>` is not checked; only `NONE`, `NOASSERTION`, and an `<id>` that is
  empty, has a `/`, or ends in `.html` or `.json` (pages of the list) are
  rejected. A `LicenseRef-` id is not a listed license, nor is an exception,
  which is a `LicenseAddition` and not a license (SPDX 3.0.1
  ExpandedLicensing/Classes/ListedLicense and ListedLicenseException), so
  neither should be used in this form, but the checker does not detect it if the
  SBOM does not define the element.
- A `Hash` or `PackageVerificationCode` needs a value in hexadecimal or base64 and a
  cryptographic hash algorithm: `adler32`, `crystalsDilithium`, `crystalsKyber` and `falcon` are
  none (SPDX 3.0.1 Core/Vocabularies/HashAlgorithm).
- `NOASSERTION` and `NONE` are no package URL, external identifier, content
  identifier or locator, and a package URL must have `pkg:`, a type and a name
  (ECMA-427).
- An entry of a dictionary, such as `ai_metric` or `ai_hyperparameter`, needs a
  value, except in `dataset_sensor`: its key names the sensor, and the value,
  its calibration, is optional (SPDX 3.0.1 Dataset/Properties/sensor,
  Core/Classes/DictionaryEntry).

### Accepting with an advisory

`accept_with_advisory`, next to the `name` of a probe or of an override, lists
what passes with an advisory message, as it says little:

```yaml
probe:
  name: require_relationship
  accept_with_advisory: [no_assertion, imported]
  params: { kind: component, relationships: [hasConcludedLicense] }
```

| Value | A component, or the document, passes with an advisory if | Without it |
| --- | --- | --- |
| `no_assertion` | it is a component that the probe finds, and that states "no assertion" | it is missing the information |
| `imported` | it passes the probe only because of elements that the SBOM imports | it passes, without an advisory |

- There is one message for each value and rule. It names the rule, its
  `element_description` and the components, by name or else by ID, and does not
  affect the verdict.
- `no_assertion` also fits a probe of the `attribute`
  `dependency_relationship`, on SPDX 2 too. A dependency relationship to
  `NoAssertionElement`, or `NOASSERTION` in SPDX 2, provides the element with or
  without it; the message names the elements that have one.
- `no_assertion` also fits a `require_component_attribute` probe, itself or in a
  `require_any`, of the `attribute` `supplier`, `producer`, `concluded_license`,
  `declared_license` or `copyright_notice`. On SPDX 2, a component states it with
  `NOASSERTION` in the field (SPDX 2.3.1 §7.5 "Package supplier field", §7.6
  "Package originator field", §7.13
  "Concluded license field", §7.15 "Declared license field", §7.17 "Copyright text
  field"); an absent or empty field is still missing, and `NONE` is a value.
- Elsewhere, "no assertion" is `NoAssertionElement`, `NoAssertionLicense`, a
  text or a license expression of `NOASSERTION`, but not an agent of that name, in
  one of the `properties` of the probe (the first property of a path), or at the
  `to` end of one of its `relationships`, whatever the `target` is. A blank or
  absent value is still missing.
- A property must allow the value: `suppliedBy` and `originatedBy` have agents,
  and `NoAssertionElement` is not one, so on SPDX 3 no value of theirs, or of the
  `attribute` `supplier`, is "no assertion".
- Any other probe, and any with `imported`, must read SPDX 3 properties, or the relationships from a
  component, itself or in a `require_any`; for `no_assertion`, those of a component.
- It belongs to the rule's probe or an override, not to one of the `probes` of a
  `require_any`.
- If these are about [several kinds](#probes), the rule passes if every component
  of one kind passes or is accepted. The messages are then about that kind only:
  about none if a kind passes by itself, and otherwise about one that needs no
  `no_assertion`, if there is one.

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
  (`component` for a `require_component_attribute` probe without a `kind`), or the
  same kinds. On SPDX 2 only `component` and `system` can be told, so a probe that
  runs on both specifications can be about these two only.
- A spec with `kinds` is for SPDX 3 alone, so its rules have no overrides.
- The list of components without the element, or the JSON key of a document
  element, takes what the rule finds, so every report agrees with the rule
  result. Rules whose `probe` reads the same `attribute` therefore have the same
  override for a specification, the same params and, for a component, the same
  `accept_with_advisory`, and a `require_any`, or an
  override, that runs on it cannot read the `attribute`. If no rule with the
  override is evaluated, as at a maturity level below theirs, the list and the
  JSON key keep what the probe itself finds, as for an element that no rule is
  about.
- The standard must be checked on the specification of the override and on
  another one: with `sbom_specs: [spdx3]`, the probe alone does the job.

### Not checked on an SBOM specification

`not_checked_on`, a key of a rule, lists the SBOM specifications that have no form
of the element that can be checked:

```yaml
- number: 5
  slug: demo-generation-context-missing
  not_checked_on: [spdx2]
  probe:
    name: require_document_attribute
    params: { attribute: sbom_type }
```

On these the rule is `not-checked` and does not affect the verdict. A rule that is
checked on none has `status: catalogue-only` and no probe instead. A
[roll-up](#sub-rules) cannot have the key: its sub-rules do, and it is `not-checked`
if none of them is checked. An element that no rule checks on the specification is
not listed as missing information.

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

| Kind | SPDX 3.0.1 components | Defined in |
| --- | --- | --- |
| `component` | every `Package`, including `AIPackage` and `DatasetPackage` | the adapter |
| `ai_model` | every `AIPackage`, except one that is an `application` and not also a `model` | the adapter |
| `dataset` | every `DatasetPackage` | the adapter |
| `system` | every `Package` that is a root of the SBOM (see "Roots" in [FAQ.md](../../FAQ.md)); some standards call it the primary component | the adapter, or `kinds` of the spec |
| any other name | the packages that the spec says (see [Kinds of a spec](#kinds-of-a-spec)) | `kinds` of the spec |

On SPDX 2, `require_component_attribute` can ask for `component`, every package,
or `system`, every package that the document describes.

A spec can say which root packages are the system, for all its rules:

```yaml
spec:
  sbom_specs: [spdx3]
  kinds:
    system:
      root: true
      types: [software_Package]
      not_types: [dataset_DatasetPackage]
```

- `types`: type names as in SPDX 3.0.1 JSON, each `software_Package` or a
  subclass of it. A root of one of them, or of a subclass, is the system.
- `not_types` (optional): subclasses of `types`. A root of one of them, or of a
  subclass, is not the system.
- `root`: `true`, as the system is a root element of the SBOM. It tells a kind
  that is a root from one that is any element of the types.
- `component`, `ai_model` and `dataset` cannot be defined, and `system` must have
  `root: true`. `kinds` is only for a
  spec for SPDX 3 alone, as the names are those of SPDX 3.
  Anything else is an error when the file is loaded.
- Without `kinds`, every root package is the system.
- If no root is the system, the rules about it are `missing`, and the finding says
  what a system is. So does one advisory in every report, unless the only such
  rules have a `require_component_attribute` probe of an attribute that every checker
  lists, so not `producer`, `software_identifier`, `cryptographic_hash` or
  `hash_algorithm`. If no component at all is
  reachable from the root, such as when the root is an organization, the reports
  say that instead.
- But if the SBOM has root packages and every one is of `not_types`, it is about
  something else than a system. The rules about the system are then
  `not-checked`: they give no finding and do not count for the verdict, and the
  advisory names their elements and says why. A rule about
  [several kinds](#probes) is still evaluated on the others. An SBOM on which no
  requirement is checked is not conformant.
- The property names of a probe with `kind: system` are checked against every
  package class, not against this definition. So a property that only a class
  in `not_types` has is no error, and its rule is always `missing`.

Only components reachable from the SBOM root are checked. If there is none of
the kind, the rule is `not-applicable`, or `missing` if the kind is `system` (but
see `not_types` above) or one of the `required_kinds` of the spec, or the SBOM has
an unreachable one (but see [Kinds of a spec](#kinds-of-a-spec)). An element that a
component is related to, by `via` or a `target`, counts as evidence whether or not it
is reachable itself.

A system can be an `ai_model` or a `dataset` as well. If rules about the system
were evaluated, other than those with such a `require_component_attribute` probe,
every report then has an advisory that names such a root and the elements of these rules, and says that this is the reading of the tool.
The JSON report and the SARIF run properties list the names of such models in
`systemJudgedByModel`; the key is absent if there is none.

### Kinds of a spec

A spec can also define kinds of its own, for rules that it asks only of some
components:

```yaml
spec:
  sbom_specs: [spdx3]
  kinds:
    file_component:
      types: [software_Package]
      any_of:
        - linked: [hasDistributionArtifact]
        - has: [software_primaryPurpose/executable, software_primaryPurpose/archive]
      others_advisory: no file is linked, so the filename is not checked
```

The name is in lowercase letters, digits and `_`, and is not `component`,
`ai_model`, `dataset` or `document`. `types`, `not_types` and `root` (default
`false`) are as for `system`, and these two are for the other kinds only:

- `any_of` (optional): a list of conditions. A component of the kind meets at least
  one of them, with all the keys that it has.

  | Key | The component meets it if |
  | --- | --- |
  | `linked` | it is the `from` end of a relationship of one of these types, to anything but `NoneElement`, also to `NoAssertionElement` or an element that the SBOM does not define |
  | `has` | it has at least one of these properties, as in a `target` |
  | `relationship` | it is in a relationship of this pattern, as in a `target` |

- `others_advisory` (optional): a text, not blank. If a component that is checked is
  not of the kind, every report has an advisory with the text and the names of these
  components: `Advisory: <text>: <names>`. It needs an active rule
  about the kind, also if that rule is `not-applicable`.

A probe that reads SPDX 3 properties or relationships takes the name as its `kind`;
`require_component_attribute` does not. As for `system`, its property names are
checked against every package class. If no reachable component is of the kind, the
rules about it are `not-applicable`, also if an unreachable one is: the conditions tell
some components from the others, and an SBOM need not have any. So the kind cannot be
in `required_kinds`.

## Spec options

| Key of `spec` | Effect |
| --- | --- |
| `kinds` | which root packages are the `system`, and kinds of component of the spec's own; see [Kinds](#kinds) |
| `required_kinds` | kinds, such as `[ai_model, dataset]`, that an SBOM must have a component of: a rule about one is `missing` if there is none. An active rule must be about each kind alone. `component` and `system` are errors: their rules are `missing` without one anyway |
| `advisory` | a text, not blank, on what a result means, such as that the elements are not mandatory; every report of an SBOM that can be parsed states it as an advisory, followed by the elements of the rules that are not checked |

## Sub-rules

A rule with an `aggregation` has sub-rules. A sub-rule names it by slug in
`parent`, has the same category and number, and adds its own number `sub`
(1 to 99) to the rule id, such as `BOM-G7AI2026-MDL-006.1`. A sub-rule cannot
have sub-rules.

| `aggregation` | A component, or the document, passes the rule when |
| --- | --- |
| `any-of` | it passes at least one of the sub-rules |
| `all-of` | it passes every sub-rule |
| `self-only` | it passes the rule's own `probe`; the sub-rules are separate rules that count on their own |

An `any-of` or `all-of` rule is a roll-up:

- It has no `probe`. If it is active, at least one sub-rule must be; if it is
  not, no sub-rule may be.
- Its active sub-rules have its maturity level.
- Its active sub-rules are about one component kind at most, as they are
  combined component by component. A `require_component_attribute` rule is about
  the kind `component` if it has no `kind`. Rules about the document fit any
  kind, as what they find counts for every component.
- Only the roll-up affects the verdict. The provision of a sub-rule does not.
- Sub-rules that are `not-applicable`, `out-of-scope` or `not-checked` do not
  count. If none counts, the roll-up takes the first of these that a sub-rule
  has.
- Tables and JSON reports show each sub-rule with its own outcome; in tables its
  label starts with `-`. Lists of missing information and SARIF results are
  about the roll-up only.
