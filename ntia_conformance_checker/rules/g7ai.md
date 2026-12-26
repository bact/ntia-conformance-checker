---
SPDX-FileContributor: Arthit Suriyawongkul
SPDX-FileCopyrightText: 2026-present SPDX contributors
SPDX-FileType: DOCUMENTATION
SPDX-License-Identifier: Apache-2.0
---

# G7 SBOM for AI: what is checked

`--comply g7ai` checks an SPDX 3 SBOM against
[Software Bill of Materials for AI: Minimum Elements][g7ai] (G7 Cybersecurity
Working Group, 2026). The rules are in [`g7ai.yaml`](g7ai.yaml). Their ids,
slugs, provisions and sub-rules are those of the [BOM vocabulary][ontology]
0.9.0, but for
[four sub-rules](#sub-rules-of-the-vocabulary-that-are-not-here-yet). The probes
are this checker's own: each accepts evidence that, alone, shows what the text of
the element asks for, by the SPDX 3.0.1 definition of the property or
relationship. The SPDX 3.0.1 rows of the [rule catalogue][catalogue] of the
vocabulary are a second opinion.

## Verdict

The source sets no requirement. Its Executive summary says:

> These minimum elements are not mandatory; do not create requirements,
> standards, or legislation; and are open to further refinements to keep pace
> with technological development and evolution of legal or policy frameworks
> within G7 members.

and §1 "Introduction":

> it is suggested that an SBOM for AI includes these minimum elements. In this
> regard, the purpose of this document is to offer useful guidance, without
> creating new requirements, standards, legislation, or implementation details
> of an SBOM for AI

So the verdict is the reading of this tool, not a statement of the source:

- "Conformant" means that every *checked* minimum element that the rule file
  marks as a requirement was found. It is not legal or regulatory conformance,
  and it does not mean that the SBOM has all minimum elements: 13 of the 50
  elements are not checked.
- How the strength was decided: the source has no requirement keywords, so the
  provision of each rule is that of the vocabulary. An element is a
  `requirement`; a part of an element (a sub-rule, `.1`, `.2`, ...) is a
  `recommendation`, as examples are "illustrative and not exhaustive" (§2);
  `INF-002` ("If existing", §2.5) and `SP-002` ("if obtained by the producer",
  §2.6) are conditional requirements of the vocabulary, written as a
  `recommendation`.
- Every report states this as an advisory, with the rules that are not checked.
- An SBOM needs a system (a package as a root, but not a dataset package), a
  model and a dataset: without one, the checked rules about it are missing, as
  its elements are not found. The exception is an SBOM whose only root packages
  are datasets: the rules about the system are then not checked.
- The general SBOM minimum elements, which the source adds to (§1), are not
  checked; use another standard for them.
- An SPDX 2 SBOM is not conformant, as no rule applies to it.

## Rules

The source has 50 elements, and the rule file 33 sub-rules for their parts: 83
rules. 54 are checked (37 elements, 17 sub-rules) and 29 are not (13 elements, 16
sub-rules).

Except for the [differences](#differences-from-the-rows-of-the-catalogue) below, a
rule passes on what the catalogue states for SPDX 3.0.1: a row with an exact or
close match, any row with a narrow match, or a narrower kind of the vocabulary.
Rows with a broad or related match, or that belong to a sub-rule, are context
only, so free text such as `ai_informationAboutApplication` or `summary` passes
no rule.

"Checked":

- `yes`: the rule has a probe. `yes: roll-up`: it passes if any checked
  sub-rule does. `MDL-006`, `MDL-011`, `MDL-012` and `DP-002` have a probe of
  their own, and their sub-rules count on their own.
- `no: gap`, `no: informative`: not verifiable in the catalogue. SPDX 3.0.1 has
  no property for the element (gap), or only something broader or related
  (informative).
- `no: absence is no finding`: the element exists only if there is something to
  state (`presenceProbe` is false in the catalogue).
- `no: no probe`: no probe reads the row.
- `no: no checked sub-rule`: a roll-up whose sub-rules are all not checked.

What is read: `MD` rules from the document, or from every `Bom` (such as an `Sbom`)
that is a root of it, and `MD-010` from the system; `SLP`
rules from the system, each `software_Package` that is a root of the SBOM and not
a `dataset_DatasetPackage` (`kinds` of the rule file); `MDL`
rules from each model, an `ai_AIPackage` except one whose purposes include
`application` and not `model`; `DP` rules from each `dataset_DatasetPackage`;
`INF` rules from the system, as the software is "required to deliver and run an AI
system" and the hardware is that "on which the AI system is deployed" (§2.5);
`SP-003` and `SP-004` from the system and the models. A tool or the far end of a
relationship with a class or property must be defined in the SBOM.

An SBOM author, or a producer of a system, model or dataset, is an agent that the
SBOM defines, with a `name` that is not blank or `NOASSERTION`, or one that it
imports; `SpdxOrganization`, which SPDX 3.0.1 defines, counts too.
If the agent is only imported, an advisory says that its name was not verified:
the elements are "The name of the entity" (§2.1 "SBOM author") and an "Identifier
used for the name of the entity" (§2.2 "System producer", §2.3 "Model producer"),
and the name is then in another document. An IRI that the SBOM neither
defines nor imports, `NoneElement` and "no assertion" do not count.

A `SoftwareAgent` is not an SBOM author, as this is "the entity operating the tool
to generate the SBOM, not the tool itself" (§2.1 "SBOM author"). The text on the
producers (§2.2 to §2.4) has no such words, so there it counts as any agent does.

So a system that is an `ai_AIPackage` is also read as a model, and the `MDL`
rules ask for the properties of a model on it, unless its
`software_primaryPurpose` is `application`. `SLP-009` asks for an
`ai_AIPackage`, as its row does: state the system as one, with the purpose
`application`.

`SP-003` and `SP-004` are about "the AI model/system" (§2.6): the system or the
models can state the item, and one of the two is enough. "The models" are all of
them: one of several models does not state it for the others, but a system does
without its models. If neither states it, the system and each model without it
are listed. An SBOM without a system is checked on its models.

A root that is a model is read as the system too, also with other roots beside
it: the `SLP` rules, `MD-010`, `INF-001`, `INF-002`, `SP-003` and `SP-004` are
evaluated on it, and `SLP-002`, for one, is missing on a model that states no
component. Every report then has an "Advisory:" message that names the root and
the elements of these rules, and the JSON report and the SARIF run properties list
such models in `systemJudgedByModel`. If the root is an AI system, state the
purpose `application`.

A root that is a `dataset_DatasetPackage` is not read as the system. Beside
another root, it is a dataset only. If every root package is a dataset, the SBOM
has no AI system that the `SLP` rules, `MD-010`, `INF-001` and `INF-002` can be
asked of: they are not checked, give no finding and do not count for the verdict,
and an "Advisory:" message says so and names their elements. The other rules
count: without a model, the `MDL` rules, `SP-003` and `SP-004` are missing, and
the SBOM is not conformant. An SBOM without any root package does not state its
system, so there the rules about the system are missing.

These are the reading of this tool, and so is that an `ai_AIPackage` with the
purpose `application`, and not `model`, is a system and no model: SPDX 3.0.1 has
no class for a model only, as an `AIPackage` can be either. The source does not say
which SPDX class an AI system is, nor how an SBOM of a model or a dataset alone is
judged: §2.2 is about "the AI system as a whole", §2.3 about "the models used by
the AI system" and §2.4 about "datasets used during the whole life cycle of the model".

<!-- markdownlint-disable MD013 -->

| Rule | Element | Provision | Checked | SPDX 3.0.1 evidence |
| --- | --- | --- | --- | --- |
| `MD-001` | SBOM author | requirement | yes | an agent with a `name`, not a `SoftwareAgent`, or an imported one, in `createdBy` of the document, or of every root `Bom` |
| `MD-002` | SBOM version | requirement | no: informative | no property for the version of an SBOM |
| `MD-003` | SBOM data format name | requirement | no: informative | no property for the name of the format |
| `MD-004` | SBOM data format version | requirement | yes | `specVersion` of the document, or of every root `Bom` |
| `MD-005` | SBOM author signature | requirement | no: gap | no property for a signature |
| `MD-006` | SBOM tool name | requirement | yes | `name` of a tool in `createdUsing` of the document, or of every root `Bom` |
| `MD-007` | SBOM tool version | requirement | no: no probe | `software_packageVersion` of a package that the tool in `createdUsing` is `packagedBy` |
| `MD-008` | SBOM generation context | requirement | yes | `software_sbomType` of each `software_Sbom` root |
| `MD-009` | SBOM timestamp | requirement | yes | `created` of the document, or of every root `Bom` |
| `MD-010` | SBOM dependency relationship | requirement | yes | the system `dependsOn` or is `descendantOf` an element, or `contains` a package |
| `SLP-001` | System name | requirement | yes | `name` |
| `SLP-002` | System components | requirement | yes | the system `contains` a package, or `hasOptionalComponent` |
| `SLP-003` | System producer | requirement | yes | an agent with a `name`, or an imported one, in `originatedBy` |
| `SLP-004` | System version | requirement | yes | `software_packageVersion` |
| `SLP-005` | System timestamp | requirement | yes | `releaseTime` or `builtTime` |
| `SLP-006` | System data flow | requirement | no: gap | no property for a data flow |
| `SLP-007` | System data usage | requirement | no: gap | no property for how data is processed and consumed |
| `SLP-008` | System input/output properties | requirement | no: no checked sub-rule | none of its sub-rules is checked |
| `SLP-008.1` | System input modality | recommendation | no: gap | no property for an input modality |
| `SLP-008.2` | System output modality | recommendation | no: gap | no property for an output modality |
| `SLP-008.3` | System input preprocessing | recommendation | no: gap | no property for input preprocessing |
| `SLP-009` | Intended application area | requirement | yes | `ai_domain`, which only an `ai_AIPackage` has |
| `MDL-001` | Model name | requirement | yes | `name` |
| `MDL-002` | Model identifier | requirement | yes | `software_packageUrl`, `software_contentIdentifier`, an `externalIdentifier` of a type other than `cve`, `email`, `securityOther` and `urlScheme`, or an `externalRef` of type `bower`, `mavenCentral`, `npm` or `nuget` |
| `MDL-003` | Model version | requirement | yes | `software_packageVersion` |
| `MDL-004` | Model timestamp | requirement | yes | `builtTime` or `releaseTime` |
| `MDL-005` | Model producer | requirement | yes | an agent with a `name`, or an imported one, in `originatedBy` |
| `MDL-006` | Model description | requirement | yes | `description` |
| `MDL-006.1` | Model capability | recommendation | no: informative | no property for a capability |
| `MDL-006.2` | Model limitation | recommendation | yes | `ai_limitation` |
| `MDL-006.3` | Model lineage | recommendation | yes | the model is `descendantOf` or `ancestorOf` an element, or an element is `ancestorOf` the model |
| `MDL-006.4` | Model intended application area | recommendation | yes | `ai_domain` |
| `MDL-006.5` | Model dependency | recommendation | yes | the model `dependsOn` an element, or `hasStaticLink`, `hasDynamicLink`, `hasOptionalDependency`, `hasProvidedDependency` |
| `MDL-007` | Model hash value | requirement | yes | `hashValue` of a `Hash` in `verifiedUsing`, of the model, of an element at the far end of `hasDistributionArtifact` or `hasDataFile`, or of a `software_File` that the model `contains` |
| `MDL-008` | Model hash algorithm | requirement | yes | `algorithm` of a `Hash` in `verifiedUsing`, at the same places as `MDL-007` |
| `MDL-009` | Model properties | requirement | yes: roll-up | any of its checked sub-rules |
| `MDL-009.1` | Model type | recommendation | yes | `ai_typeOfModel` |
| `MDL-009.2` | Model architecture | recommendation | no: gap | no property for the architecture |
| `MDL-009.3` | Model parameter count | recommendation | no: gap | no property for a parameter count |
| `MDL-009.4` | Model hyperparameters | recommendation | yes | `ai_hyperparameter` |
| `MDL-010` | Model input-output properties | requirement | no: no checked sub-rule | none of its sub-rules is checked |
| `MDL-010.1` | Model input modality | recommendation | no: gap | no property for an input modality |
| `MDL-010.2` | Model output modality | recommendation | no: gap | no property for an output modality |
| `MDL-010.3` | Model context length | recommendation | no: gap | no property for a context length |
| `MDL-010.4` | Model input preprocessing | recommendation | no: gap | no property for input preprocessing |
| `MDL-011` | Model training properties | requirement | yes | `ai_informationAboutTraining` |
| `MDL-011.1` | Model learning type | recommendation | yes | `ai_typeOfModel` |
| `MDL-011.2` | Model post-training technique | recommendation | no: informative | no property for a post-training technique |
| `MDL-012` | Model license | requirement | yes | an `externalRef` of type `license`, or `hasDeclaredLicense` or `hasConcludedLicense` |
| `MDL-012.1` | Model openness category | recommendation | no: gap | no property for what is open |
| `MDL-013` | Model external references | requirement | yes | `externalRef`, of any type |
| `DP-001` | Dataset name | requirement | yes | `name` |
| `DP-002` | Dataset description | requirement | yes | `description` |
| `DP-002.1` | Dataset lifecycle role | recommendation | yes | `dataset_intendedUse`, or an element is `trainedOn` or `testedOn` the dataset |
| `DP-002.2` | Dataset availability | recommendation | yes | `dataset_datasetAvailability` |
| `DP-002.3` | Dataset confidentiality level | recommendation | yes | `dataset_confidentialityLevel` |
| `DP-003` | Dataset content | requirement | yes: roll-up | any of its checked sub-rules |
| `DP-003.1` | Dataset domain | recommendation | no: gap | no property for the subject of a dataset |
| `DP-003.2` | Dataset format | recommendation | yes | `contentType` of a `software_File` that the dataset `contains` |
| `DP-003.3` | Dataset modality | recommendation | yes | `dataset_datasetType`, other than `noAssertion` |
| `DP-004` | Dataset identifier | requirement | yes | `software_packageUrl`, `software_contentIdentifier`, or an `externalIdentifier` of type `swhid`, `gitoid`, `packageUrl`, `urlScheme`, `cpe22`, `cpe23` or `swid` |
| `DP-005` | Dataset hash | requirement | yes | a `Hash` in `verifiedUsing`, of the dataset, of an element at the far end of `hasDistributionArtifact` or `hasDataFile`, or of a `software_File` that the dataset `contains` |
| `DP-006` | Dataset provenance | requirement | yes: roll-up | any of its checked sub-rules |
| `DP-006.1` | Dataset source | recommendation | yes | the dataset is `descendantOf` a `dataset_DatasetPackage`, or `dataset_sensor` |
| `DP-006.2` | Dataset collection method | recommendation | yes | `dataset_dataCollectionProcess` |
| `DP-006.3` | Dataset preprocessing | recommendation | yes | `dataset_dataPreprocessing`, or `ai_modelDataPreprocessing` of an `ai_AIPackage` that is `trainedOn` the dataset |
| `DP-006.4` | Dataset synthetic data method | recommendation | no: absence is no finding | an `ai_AIPackage` that `generates` the dataset |
| `DP-006.5` | Dataset creator | recommendation | yes | an agent with a `name`, or an imported one, in `originatedBy` |
| `DP-007` | Dataset statistical properties | requirement | no: gap | no property for statistical metrics |
| `DP-008` | Dataset sensitivity | requirement | yes: roll-up | any of its checked sub-rules |
| `DP-008.1` | Dataset personal information | recommendation | yes | `dataset_hasSensitivePersonalInformation`, other than `noAssertion` |
| `DP-008.2` | Dataset copyright status | recommendation | no: informative | no property for the copyright status of the content |
| `DP-008.3` | Dataset sensitive data category | recommendation | no: gap | no property for a category of sensitive data |
| `DP-009` | Dataset dependency relationship | requirement | yes | the dataset, or a `build_Build` that `hasOutput` the dataset, `usesTool` a software artifact or a `Tool`; or the dataset is `descendantOf` a `dataset_DatasetPackage` |
| `DP-010` | Dataset license | requirement | yes | an `externalRef` of type `license`, or `hasDeclaredLicense` or `hasConcludedLicense` |
| `INF-001` | Infrastructure software | requirement | yes | the system `dependsOn` an element with `scope` `runtime` (a `LifecycleScopedRelationship`), or `dependsOn` a software artifact whose `software_primaryPurpose` is `container`, `operatingSystem`, `framework`, `library`, `platform` or `firmware` |
| `INF-002` | Infrastructure hardware | recommendation | yes | the system `dependsOn` a software artifact whose `software_primaryPurpose` is `device` |
| `SP-001` | Security controls | requirement | no: informative | no property for security controls |
| `SP-002` | Security compliance | recommendation | no: informative | no property for a cybersecurity standard or an obtained certification |
| `SP-003` | Cybersecurity policy information | requirement | yes | an `externalRef` of type `securityPolicy`, of the system or of the models |
| `SP-004` | Vulnerability referencing | requirement | yes | an `externalRef` of type `securityAdvisory`, `vulnerabilityExploitabilityAssessment` or `vulnerabilityDisclosureReport`, or a `security_ExploitCatalogVulnAssessmentRelationship` to the component, of the system or of the models |
| `KPI-001` | Security metrics | requirement | no: informative | no property for a security metric |
| `KPI-002` | Operational performance KPIs | requirement | no: informative | no property for operational indicators |

<!-- markdownlint-enable MD013 -->

## What a check does not show

- A check looks for a property or a relationship. It does not judge the advice of
  the source on values, such as full names, approved hash algorithms or valid
  timestamps. Of the value it asks only that it can be what it should be: a hash
  has a hexadecimal or base64 value and a cryptographic algorithm (not `adler32`,
  `crystalsDilithium`, `crystalsKyber` or `falcon`; `MDL-007`, `MDL-008`, `DP-005`), a
  package URL has `pkg:`, a type and a name (`MDL-002`, `DP-004`), and `NOASSERTION`
  and `NONE` identify or locate nothing (also in every rule that reads an
  `externalRef`).
- `MD-004` and `MD-009` pass on every valid SPDX 3 document: `specVersion` and
  `created` are mandatory (SPDX 3.0.1 Core/Classes/CreationInfo).
- `ai_typeOfModel` passes both `MDL-009.1` and `MDL-011.1`.
- `SLP-009` needs a system that is an `ai_AIPackage`: no other package has
  `ai_domain`.
- A root that is a model is also read as the system; a root that is a dataset
  is not.
- "Unknown" cannot be stated for a hash (`MDL-007`), so a model without access
  to its artifact is missing the hash. For a version (`SLP-004`, `MDL-003`), any
  text counts, such as `NOASSERTION`.
- Another `IntegrityMethod` than a `Hash`, such as a
  `PackageVerificationCode`, is no hash (`MDL-007`, `MDL-008`, `DP-005`).
- An `ExternalRef` without a `locator` does not count (`MDL-013`, and the
  `license` reference of `MDL-012` and `DP-010`), nor does an entry of
  `ai_hyperparameter` without a `value` (`MDL-009.4`).
- `INF-001` and `INF-002` read the dependencies of the system only, not those of
  a model or a dataset. `INF-001` passes on one dependency: a check cannot show
  that the list is complete. `INF-002` does not test that the device is described
  in an HBOM.
- `SP-003` and `SP-004` do not test that the reference is that of the producer,
  nor that the link leads to a security.txt file or to a database.

## Differences from the rows of the catalogue

- `DP-006` does not read yet a model that `generates` the dataset, a row of the
  catalogue: "in case of synthetic data, the methods used to create it" (§2.4) is
  `DP-006.4`, which is not checked, as its absence is no finding (`presenceProbe`
  is false), and a roll-up passes on checked sub-rules only.
- `DP-006.3` also reads `ai_modelDataPreprocessing` of a model that is `trainedOn`
  the dataset, a related match in the catalogue.
- `MDL-009.1` reads `ai_typeOfModel`. In the catalogue it is a gap: the property is
  about the type of learning, which is `MDL-011.1`.
- `INF-001` accepts the purposes `library` and `framework`, a broad match in the
  catalogue.
- `NoneElement` passes `MD-010`, `MDL-006.5` and, by `hasOptionalComponent`,
  `SLP-002`; `NoneLicense` passes `MDL-012` and `DP-010`. In the catalogue no value
  that says "none" passes a G7 rule.

## Sub-rules of the vocabulary that are not here yet

- `SLP-006.1` "System service interface", of `SLP-006`: gap, so not verifiable.
- `SLP-007.1` "System user data retention", of `SLP-007`: gap, so not verifiable.
- `SLP-009.1` "System operation mode", of `SLP-009`: gap, so not verifiable.
- `SLP-009.2` "System application sector", of `SLP-009`: its row is `ai_domain`,
  which `SLP-009` reads here.

With them, `SLP-006` and `SLP-007` have the aggregation `self-only`, and `SLP-009`
is a roll-up (`any-of`).

[catalogue]: https://bact.github.io/bom/rules/g7ai2026.rules.json
[g7ai]: https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/KI/SBOM-for-AI_minimum-elements.pdf
[ontology]: https://w3id.org/bom/req/g7ai2026/
