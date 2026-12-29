---
SPDX-FileCopyrightText: 2025-present SPDX contributors
SPDX-FileType: DOCUMENTATION
SPDX-License-Identifier: Apache-2.0
---

<!-- markdownlint-disable MD024 -->

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog][keepachangelog]
and this project adheres to [Semantic Versioning][semver].

## [Unreleased]

### Added

- `BaseChecker.components_without(element_id)` and
  `BaseChecker.document_has(element_id)` give a checker's results by the
  element ids that rules use, so every checker can be read by rule probes
  (`probes.CheckerProtocol`). No check or report changes ([#520])
- `RuleBasedChecker`, a checker whose requirements and verdict come from a
  declarative spec (`rules/*.yaml` or a `Spec`), evaluated at the baseline
  maturity level by default ([#524])
- `-m`/`--mature LEVEL` in the CLI, and `maturity` in `SbomChecker`,
  `RuleBasedChecker`, `NTIAChecker` and `FSCT3Checker`, check up to a maturity
  level of the standard, given by number or id (for `fsct3`: `minimum`,
  `recommended` or `aspirational`; FSCT 3rd ed. §2.2 "Baseline Attributes").
  A level that the standard does not have is an error (exit code 2). Reports
  state the level if it is not the default, 0; JSON has it as `maturityLevel`.
  All current rules are at level 0, and a report for a higher level says so
  ([#526])
- `RuleBasedChecker.rule_results()` gives the outcome of every rule of the
  standard (`present`, `missing`, `not-applicable`, `out-of-scope` or
  `not-checked`) with its findings. JSON reports for `ntia` and `fsct3` list
  them in `ruleResults` ([#535])
- `sbom_specs` in a rule file limits a standard to some SBOM specifications,
  e.g. `[spdx3]`; on others the rules that it checks are `not-applicable`, the
  SBOM is not conformant, and the report says why ([#535])
- SARIF 2.1.0 report: `--output sarif`, or `sarif-sbom` to embed the SBOM file,
  and `BaseChecker.output_sarif()`. Every standard reports the verdict and the
  problems in the SBOM document; `ntia` and `fsct3` also report their rules and
  the result of each one. The SBOM is located by its path relative to the
  working directory, or by its file name if it is outside
- `check_limitation` of a rule in a rule file says what its check does not cover;
  the SARIF description of the rule has it. The dependency relationship rules of
  `ntia` and `fsct3` have one
- Probes of SPDX 3 properties and relationships for rule files, documented in
  `ntia_conformance_checker/rules/README.md`: `require_property`,
  `require_relationship`, `require_document_property`, and `require_any`, which
  passes if one of its probes does. A rule is about one kind of component
  (`component`, `ai_model`, `dataset` or `system`) and is `not-applicable` if the
  SBOM has none. If a `require_any` is about several kinds, any one of them can meet
  the rule: every component of that kind must pass. A rule can ask for a value of a
  vocabulary (`name/value`), a property of a value (`a.b`), a value that is or is
  not of a type (`name@Type`, `name@!Type`), and what a relationship and its other
  end must be. Unknown names, and one of the first three probes in a rule that
  would run it on SPDX 2, are errors when the file is loaded ([#NNN])
- In the `probe` of a rule in a rule file ([#NNN]):
  - an override under the id of an SBOM specification (`spdx2` or `spdx3`): a
    probe that evaluates the rule on it instead. Every report takes its result
  - `accept_with_advisory`: what passes with an advisory message, which does not
    affect the verdict: "no assertion" (`no_assertion`), or what is given only by
    an element that the SBOM imports (`imported`)
  - `agent_types` in `require_document_attribute`: the types of author that count,
    `Person` or `Organization`
  - `declared_license`, an `attribute` of `require_component_attribute`, also in
    `BaseChecker.components_without_declared_licenses`
  - `kind: system` in `require_component_attribute`: only the primary components,
    on SPDX 2 too
- Sub-rules in rule files (`parent`, `sub`), with ids like
  `BOM-G7AI2026-MDL-006.1`. `aggregation` tells how a rule relates to them: a
  roll-up (`any-of` or `all-of`) gets its result from its sub-rules, which then
  do not affect the verdict themselves; a `self-only` rule keeps its own probe.
  JSON `ruleResults` give the `parent` of a sub-rule and the `aggregation` of
  its rule, tables mark the sub-rules of a roll-up with `-` (their row
  indexes are in `sub_rule_rows`), and SARIF relates the rules
- Partial support for the G7 SBOM for AI: Minimum Elements (2026), for SPDX 3
  only: `--comply g7ai`. Of its 83 rules (50 elements and 33 parts of them, from
  the BOM vocabulary 0.9.0), 54 are checked: 37 elements and 17 parts,
  as the presence of the SPDX 3.0.1 property or relationship that states them,
  for the SBOM, the system, and each AI model and dataset; the security policy
  and the vulnerability reference can be those of the system or of the models.
  Values are not judged, but a hash, a package URL and an identifier must be able to
  be one, as for `cisa2026`. An author or producer that is only an imported agent
  passes, with an advisory message; a `SoftwareAgent` is not an author. Not
  checked: SBOM version, data format name, author signature and tool version;
  system data flow, data usage and input/output properties; model input-output
  properties; dataset statistical properties; security controls and compliance;
  key performance indicators; nor the general SBOM minimum elements. The source says that its elements "are not mandatory", so
  "conformant" means that every checked element marked as a requirement was
  found, not legal or regulatory conformance; reports say so and list what is
  not checked. An SBOM without a system, a model or a dataset is not
  conformant, but one whose only root packages are datasets needs no system. See
  `rules/g7ai.md`
- Rule files: `spec.required_kinds`, the kinds of component that an SBOM must have
- Rule files: `spec.kinds.system` (`root: true`), the SPDX 3 `types` of the
  root packages that are the system, and the `not_types` among their
  subclasses that are not; a
  `target` of `require_relationship` takes `not_types` too. `g7ai` leaves out
  `dataset_DatasetPackage`: a root that is a dataset is not the AI system, and
  if the only root packages are datasets, the rules about the system are
  `not-checked` and do not count for the verdict. Without the key, every root
  package is the system. An SBOM without any root of the `types` does
  not state its system, and these rules are `missing`. In both cases every report
  has one advisory that says so, unless no component is reachable from the root,
  which the reports state instead
- When a root of an SPDX 3 SBOM is an AI model, the rules about the system
  (`g7ai`) are evaluated on it. Reports now say so in an advisory that names the
  root and the elements of these rules, as the reading of the tool; JSON and the
  SARIF run properties list such models in `systemJudgedByModel`
- 2026 CISA SBOM Minimum Elements, for SPDX 2 and SPDX 3: `--comply cisa2026` or
  `SbomChecker(compliance="cisa2026")`. It has a rule for each of the 17 data
  fields; README lists what is checked. Not checked, as SPDX has no form for them
  that the checker can read: SBOM author signature and SBOM version; on SPDX 3,
  data format name and tool version; on SPDX 2, generation context. Every report
  names them in an advisory. `ntia` stays a
  separate standard and does not change ([#NNN])
- In rule files ([#NNN]):
  - `not_checked_on`: the SBOM specifications on which a rule is `not-checked`
  - `advisory`, in `spec`: a text on what a result means, which every report of a
    parsed SBOM states with the elements that are not checked
  - the elements `producer`, `software_identifier`, `cryptographic_hash`,
    `hash_algorithm`, `tool_name` and `tool_version`, read on SPDX 2
  - `NoneElement`, or a `Tool` with the name `NOASSERTION`, is not a value of
    `createdUsing`
  - On SPDX 3, a hash needs a value in hexadecimal or base64 and a cryptographic
    algorithm, a package URL needs `pkg:`, a type and a name, and `NOASSERTION` and `NONE` identify nothing
  - The JSON report of a rule file without a checker of its own has no
    `isNtiaConformant` and no key about components that no rule reads

### Changed

- An SPDX 3 file can state the author, time, format version and tool of its SBOMs
  in the document, as before, or in every `Bom` (such as an `Sbom`) that is a root of
  it. So an SBOM whose document does not name an author that counts, such as one
  with an undefined author or, except for `ntia`, only a `SoftwareAgent`,
  now has an author if every SBOM in it names one. This can only make an SBOM pass
  that failed before. It applies to every standard but `bsi` ([#NNN])
- **An SPDX 2 SBOM that names only a tool as its creator no longer passes `ntia`
  or `fsct3`.** Add a creator that is a `Person` or an `Organization`, with a name
  that is not blank or `NOASSERTION`, such as `Creator: Organization: Example`
  next to `Creator: Tool: example-1.0`. If you need the earlier behavior for
  `ntia`, in which the tool counts as the author, stay on version 6.1.0; its
  `fsct3-min` passes no SPDX 2 SBOM. FSCT 3rd ed. §2.2.1.1
  "Author Name" says "not the tool"; for `ntia` this is the reading of this
  checker, on SPDX 2 and SPDX 3, as NTIA 2021 says that the metadata "could come
  from [...] some third party analysis tool" (IV. Minimum Elements > Data Fields).
  An absent license or copyright field is still missing for `fsct3` ([#NNN])
- Verdicts change for `ntia` and `fsct3` on SPDX 3 ([#NNN]):
  - A supplier (`suppliedBy`) or author (`createdBy`) must be an agent that the
    SBOM defines, with a name that is not blank or `NOASSERTION`, or one that it
    imports; not an undefined IRI, `NoneElement` or
    `NoAssertionElement` (NTIA 2021 IV. Minimum Elements > Data Fields; FSCT 3rd
    ed. §2.2.2.3 "Supplier Name", §2.2.1.1 "Author Name"). If it is only an
    imported agent, an advisory message says that its name was not verified
  - An agent with a name that a component is `availableFrom` counts as its
    supplier; for `ntia`, so does `originatedBy`
  - For `fsct3`, a `SoftwareAgent` is not an author
  - For `fsct3`, a license or copyright notice stated as "no assertion" passes,
    with an advisory message (FSCT 3rd ed. §2.3.1 "Unknown Component Attributes")
  - SPDX 3.0.1 has no way to state a supplier as "no assertion", as FSCT 3rd ed.
    §2.3.1 allows: `suppliedBy` takes an `Agent`, which `NoAssertionElement` is not
    (Core/Properties/suppliedBy, Core/Individuals/NoAssertionElement), and an
    absent supplier has no default meaning; an `availableFrom` relationship to
    `NoAssertionElement` is about an additional supplier. So for `fsct3` the
    supplier is missing. This is a gap between FSCT and SPDX 3, and may change if
    SPDX gets a way to state it; until then, name the supplier
  - For `fsct3`, a declared license counts as a concluded one does. A license must
    be one that the SBOM defines or imports, one on the SPDX License List, or
    `NoneLicense`; not an undefined IRI, an element that is not a license, or the
    component itself (FSCT 3rd ed. §2.2.2.7 "License")
- Verdicts also change for `ntia` and `fsct3` on SPDX 2 ([#NNN]):
  - For `fsct3`, a declared license counts as a concluded one does (FSCT 3rd ed.
    §2.2.2.7 "License")
  - For `fsct3`, a supplier, license or copyright notice stated as `NOASSERTION`
    passes, with an advisory message (FSCT 3rd ed. §2.3.1 "Unknown Component
    Attributes"). For `ntia`, a supplier of `NOASSERTION` is still missing
  - A supplier that is a `Person` or an `Organization` with the name `NOASSERTION`
    is read as `NOASSERTION`: missing for `ntia`, and an advisory for `fsct3`
  - `doc_author`, the `components_without_*` lists and the JSON report agree with
    these results. The method `check_author()` still says only whether there is
    any creator, a tool included
- `fsct3` requires a license and a copyright notice of the primary component
  only, i.e. of each package that is a root of the SBOM, on SPDX 2 and SPDX 3. If
  no root is a package, both are missing (FSCT 3rd ed. §2.2.2.7 "License",
  §2.2.2.8 "Copyright Notice", Minimum Expected). This changes verdicts. The rows
  are now "Primary component license provided?" and "Primary component copyright
  notice provided?", and the lists of missing information name `license` and
  `copyright text`. `components_without_concluded_licenses`,
  `components_without_copyright_texts`, and JSON `componentConcludedLicenses` and
  `componentCopyrightTexts` have primary components only; the methods
  `get_components_without_concluded_licenses()` and
  `get_components_without_copyright_texts()` still give every component ([#NNN])
- For `ntia` and `fsct3`, an advisory message names the components whose
  dependencies are stated as not known, by a dependency relationship to
  `NOASSERTION` or `NoAssertionElement`. Such a relationship provides the
  dependency relationships, as before (NTIA 2021 IV. Minimum Elements > Practices
  and Processes > Known Unknowns) ([#NNN])
- `NTIAChecker` and `FSCT3Checker` take their requirements from
  `rules/ntia.yaml` and `rules/fsct3.yaml` through `RuleBasedChecker`. A wrong
  compliance id is now reported before the file is read. The rules are
  evaluated once, when the checker is
  created: changing a `components_without_*` list afterwards does not change
  what `check_compliance()` returns ([#525])
- Rule ids of rule files follow the BOM vocabulary 0.9.0
  (<https://w3id.org/bom/>), e.g.
  `BOM-NTIA2021-DF-001` and `BOM-FSCT2024-COMP-001`. A rule file sets the
  prefix with `rule_prefix`; without it the id starts with `CUSTOM-<ID>` ([#535])
- SBOM type is recommended, not required, for `fsct3` (FSCT 3rd ed. §2.2.1.3
  "Type"). This changes verdicts: an SBOM that lacks only its type, such as any
  SPDX 2 SBOM that meets the other requirements, now conforms ([#535])
- "Other Unique Identifiers" is recommended, not required, for `ntia` (NTIA 2021
  IV. Minimum Elements > Data Fields: "should be used if they exist") ([#535])
- For `ntia` and `fsct3`, the text and HTML reports show a failed
  recommendation as `False (recommended, not required)`, and list components that miss
  recommended information under "Missing recommended information in these
  components:". That list is `components_without_advisory_info`;
  `all_components_without_info` has only required information ([#535])
- The FSCT3 dependency relationship check is rule `BOM-FSCT2024-COMP-006` (FSCT
  3rd ed. §2.2.2.6 "Relationship"). `BOM-FSCT2024-META-005` is removed: §2.2.1
  "SBOM Meta-Information" has four attributes. The check, its label and its JSON
  key are the same ([#535])
- The text of the dependency relationship rules, `BOM-NTIA2021-DF-005` and
  `BOM-FSCT2024-COMP-006`, says what is checked: that the SBOM declares at least
  one dependency relationship. The check is the same ([#535])
- "Dependency relationships provided?" counts `hasOptionalComponent` (SPDX 2
  `OPTIONAL_COMPONENT_OF`) as a dependency relationship, like `contains`; see
  Q6 in `FAQ.md` ([#505])
- Rule slugs in `rules/ntia.yaml` and `rules/fsct3.yaml` follow the BOM
  vocabulary 0.9.0 (<https://w3id.org/bom/>): `<spec>-<term>-missing`,
  e.g. `fsct3-supplier-name-missing` is now `fsct3-component-supplier-missing`.
  The SARIF report names a rule by its slug, in PascalCase ([#532])
- The FSCT3 compliance standard id is `fsct3`, the id of its rule spec:
  `--comply fsct3`, `SbomChecker(compliance="fsct3")`, and
  `complianceStandard` in the JSON report, which was `fsct3-min` ([#519])
- Text and HTML reports head the conformance messages "The following advisories
  apply to this result:", not "The following conformance issues were found:",
  when every one is an advisory, and the HTML report then leaves out the
  "Validation message:" labels. This affects `ntia` and `fsct3`, whose messages
  can be advisories only, such as that no `fsct3` rule is above level 0 with `-m 1`
  or `-m 2`
- Compliance standard ids match exactly: `SbomChecker` took any id starting
  with `fsct3`, such as `fsct3x`, as FSCT3, and now raises `ValueError`;
  `--conform`, the alias of `--comply`, rejects an unknown id as a usage
  error (exit code 2), not a traceback ([#519])

### Deprecated

- The `fsct3-min` compliance standard id; use `fsct3`. It still works: the
  CLI logs a warning, and `SbomChecker` and `FSCT3Checker` give a
  `DeprecationWarning`. "Minimum Expected" is one of the maturity levels of
  FSCT 3rd ed. §2.2, not a separate standard ([#519])

### Fixed

- The text and HTML reports list links to missing elements in sorted order;
  the order could differ between runs. The JSON report already sorted them
  ([#522])
- `--comply bsi` on SPDX 2 input reports why it fails: BSI TR-03183-2
  v2.1.0 §4 "SBOM formats" requires SPDX 3.0.1 or higher. The format is the
  only requirement listed, and the other checks are skipped ([#502])
- The HTML report escapes text from the SBOM and the command line, such as
  names, IDs, file names and error messages ([#506])
- A report file that cannot be written (`--output-file`) exits with 2, not
  0 or 1; `print_output` returns False when that happens ([#506])
- README lists the exit codes ([#506])
- SPDX 3 content that is JSON but not valid SPDX 3 JSON-LD, such as an
  element without `spdxId`, an unknown or abstract type, or a `@graph` that
  is not a list, is reported as a parsing error, not raised as an exception
  ([#507])
- SPDX 3 SBOM type (FSCT3 "SBOM generation context") is read from the root
  that is an `Sbom`, not only from the first root; a document may have
  several roots ([#507])
- When an SPDX 3 document has several roots that are an `Sbom`, the SBOM type
  is checked on each of them, and "SBOM generation context (SBOM type)
  provided?" is true only when every `Sbom` has a type ([#509])
- `--comply bsi`: a source code URI must be an external reference of type
  `sourceArtifact` (BSI TR-03183-2 v2.1.0 §8.2 Table 11 "Source code URI") or
  `vcs` (a repository URL, §5.2.4 Table 5) with a locator; any other external
  reference no longer counts ([#515])
- `--output-file` is honored with `--output print` (the default): the text
  report is written to the file instead of only printing to the console
  ([#517])
- Validation message context fields that are unset are `null` in the JSON
  report instead of the string `"None"`, and `elementType` is the plain
  enum name in JSON, text and HTML reports ([#523])
- The `Licensing/None` and `Licensing/NoAssertion` IRIs, which the SPDX 3.0.1
  model says are the same as `NoneLicense` and `NoAssertionLicense`, are read
  as such, not as missing elements. A `hasConcludedLicense` to
  `Licensing/NoAssertion` was taken as a license and is now "no assertion", which
  `fsct3` accepts with an advisory message; one to `Licensing/None` still counts,
  as a statement that there is no license. `bsi` is unchanged: it accepts only a
  license expression ([#NNN])
- `https://spdx.org/`, which the SPDX 3.0.1 model says is the same as
  `SpdxOrganization`, is read as such, not as a missing element ([#NNN])

[#502]: https://github.com/spdx/ntia-conformance-checker/pull/502
[#505]: https://github.com/spdx/ntia-conformance-checker/pull/505
[#506]: https://github.com/spdx/ntia-conformance-checker/pull/506
[#507]: https://github.com/spdx/ntia-conformance-checker/pull/507
[#509]: https://github.com/spdx/ntia-conformance-checker/pull/509
[#515]: https://github.com/spdx/ntia-conformance-checker/pull/515
[#517]: https://github.com/spdx/ntia-conformance-checker/issues/517
[#519]: https://github.com/spdx/ntia-conformance-checker/pull/519
[#520]: https://github.com/spdx/ntia-conformance-checker/pull/520
[#522]: https://github.com/spdx/ntia-conformance-checker/pull/522
[#523]: https://github.com/spdx/ntia-conformance-checker/issues/523
[#524]: https://github.com/spdx/ntia-conformance-checker/pull/524
[#525]: https://github.com/spdx/ntia-conformance-checker/pull/525
[#526]: https://github.com/spdx/ntia-conformance-checker/pull/526
[#532]: https://github.com/spdx/ntia-conformance-checker/pull/532
[#535]: https://github.com/spdx/ntia-conformance-checker/pull/535

## [6.1.1] - 2026-11-27

### Fixed

- Release workflow: the jobs that attach, sign and attest release files could
  not read the SBOM file name and failed, so 6.1.0 has no release files
  ([#501])

[#501]: https://github.com/spdx/ntia-conformance-checker/pull/501

## [6.1.0] - 2026-11-26

This minor release improves relationship traversal and missing element
checks, so more components may be checked and new findings may appear.
Some SBOMs that passed 6.0.0 may now fail: a missing element makes an SBOM
non-compliant, and `SPDXRef-DOCUMENT DESCRIBES A` alone no longer counts as
a dependency relationship. Report messages now say "components" and
"elements"; update any scripts that match the old text. JSON output is
deterministic. Release files are now signed and attested.

### Added

- JSON output lists missing element IDs in
  `graphValidation.unknownPointers.missingElementIds`
- GitHub releases attach the wheel, the sdist and the wheel's SPDX 3 SBOM,
  each with a Sigstore bundle and a build provenance attestation;
  see "Verify release files" in `SECURITY.md`

### Changed

- "Dependency relationships provided?" needs a reachable element that
  declares a dependency relationship, with the same rule for SPDX 2 and
  SPDX 3; `SPDXRef-DOCUMENT DESCRIBES A` alone no longer counts, and
  `A DEPENDS_ON NONE` does; see Q6 in `FAQ.md` ([#410])
- Relationship directions follow the SPDX 2.3 to 3.0 translation table, and
  tool and provenance relationships are followed, so more components may be
  checked; see Q5 in `FAQ.md`
- Missing elements are checked at both ends of a relationship and at the
  roots, and reported as written; a missing element makes the SBOM
  non-compliant in every checker (NTIA, FSCT3, BSI), for SPDX 2 and SPDX 3,
  with or without validation; see Q7 in `FAQ.md` ([#493])
- `get_reachable_nodes` returns edges from parent to child
- Reports call floating packages "components", as in minimum elements, and
  relationship ends "elements", as in SPDX: "Found X disconnected 'floating'
  components", "Unknown elements detected!" and, in the text report, "Links
  to missing elements:"
- Pull request and release builds embed the SBOM with Pitloom 0.20.1 and fail
  on an invalid SBOM; content types are detected with magika
- Releases publish to PyPI only after the SBOM is validated; release files are
  attached, signed and attested after the publish, and can be re-run if that
  fails
- JSON output is deterministic: lists such as `floatingComponentIds` and
  the `unknownPointerEdges` targets are sorted; a JSON file written with
  `--output-file` is canonical per [RFC 8785] (JSON Canonicalization Scheme),
  and JSON printed to stdout has sorted keys; adds the `rfc8785` dependency
  ([#492])
- README lists where the FSCT3 checks are weaker or stricter than FSCT3
  "minimum expected", such as the dependency relationship check ([#493])

### Deprecated

- `VALID_SPDX2_COMPOSITION_RELATIONSHIPS` and
  `VALID_SPDX3_COMPOSITION_RELATIONSHIPS`; use `SPDX2_RELATIONSHIP_TRAVERSAL`
  and `SPDX3_RELATIONSHIP_TRAVERSAL`

### Removed

- `check_dependency_relationships` from the SBOM adapters and
  `spdx3_utils.has_package_dependency_relationship`; the graph analysis
  decides "Dependency relationships provided?" ([#410])

### Fixed

- A relationship to an SPDX 3 individual such as `NoneElement` is no longer
  reported as pointing to a missing element ([#478])
- SPDX 2 reverse relationships, such as `BUILD_DEPENDENCY_OF`, no longer leave
  components floating ([#481])
- Elements in a declared SPDX 2 `ExternalDocumentRef` or an SPDX 3 `import`
  are no longer reported as missing ([#482])
- SPDX 3 datasets linked to a model by `trainedOn` or `testedOn` are no
  longer reported as floating and skipped by the component checks ([#486])
- BSI "Dependency Completeness" checks each component (BSI TR-03183-2 v2.1.0
  clause 5.2.2): it needs a `contains` or `dependsOn` relationship, each with
  `completeness`; a component without dependencies uses `to` `NoneElement`
- `validate=False` (`--skip-validation`) now also skips validation for SPDX 3
  SBOMs, so no validation messages are reported ([#495])

[#410]: https://github.com/spdx/ntia-conformance-checker/issues/410
[#478]: https://github.com/spdx/ntia-conformance-checker/pull/478
[#481]: https://github.com/spdx/ntia-conformance-checker/issues/481
[#482]: https://github.com/spdx/ntia-conformance-checker/issues/482
[#486]: https://github.com/spdx/ntia-conformance-checker/issues/486
[#492]: https://github.com/spdx/ntia-conformance-checker/pull/492
[#493]: https://github.com/spdx/ntia-conformance-checker/pull/493
[#495]: https://github.com/spdx/ntia-conformance-checker/issues/495
[RFC 8785]: https://www.rfc-editor.org/rfc/rfc8785

## [6.0.0] - 2026-10-05

This major release adds support for BSI TR-03183-2 minimum elements,
graph-based validation for SPDX 3, and stricter handling of `NOASSERTION`
values.

Support for BSI TR-03183-2 and graph-based validation was completed during
the [Google Summer of Code (GSoC) 2026][gsoc2026] program by @InduwaraGunasena,
with mentorship and support from @bact, @jspeed-meyers, @rtgdk, @aerabi
the SPDX project, and the Linux Foundation.

This release is also the first to ship with an SBOM embedded directly into
the wheel at build time, following guidelines in [PEP 770].

Breaking changes:

- Default log level is now `WARNING`; use `-v` for the previous output
- `iter_relationships_by_type` now returns
  `Iterator[tuple[str, list[str]]]`
- `NOASSERTION` supplier, license and copyright values count as missing
- SPDX 3 components are discovered by traversing from `rootElement`;
  an SBOM with no reachable component is no longer reported as compliant

### Added

- `-v`/`-vv`/`--debug` log verbosity levels and `-q`/`--quiet` to show
  errors only; `-k` short flag for `--skip-validation` ([#406])
- Add structural graph validation to detect broken dependency linkages
  (unknown pointers) and disconnected (floating) elements ([#412])
- Add graph validation section to CLI report;
  to HTML output (`<div class="conformance-graph">`);
  and to JSON output (`graphValidation`) ([#413])
- Add support for BSI TR-03183-2 v2.1.0 minimum elements ([#428])
- Embed an SPDX 3 SBOM (PEP 770) into the wheel published to PyPI ([#457])

### Changed

- Default log level is now `WARNING` (previously `INFO`);
  use `-v` to restore the old default verbosity ([#406])
- `--output quiet` renamed to `--output none` (`quiet` still accepted;
  the name is now reserved for log verbosity) ([#406])
- Replaced flat-file element iteration with Breadth-First Search (BFS) graph
  traversal to discover reachable software components via `rootElement` and
  explicit relationships ([#412])

### Fixed

- BREAKING CHANGE:
  Fixed `iter_relationships_by_type` in `spdx3_utils.py`
  to correctly handle `1..*` cardinality for relationship targets
  and properly unbox `ListProxy` objects.
  This changes the return signature to `Iterator[tuple[str, list[str]]]`
  ([#398])
- Handle `OSError` when writing JSON output file in `print_output`
- Initialize per-component result lists as instance attributes,
  so checkers with a failed parse do not share state between instances ([#449])
- `FSCT3Checker` no longer raises `AttributeError` on an unparsable file
  ([#449])
- Treat `NOASSERTION` supplier, license and copyright values,
  including SPDX 3 NoAssertion references and license expressions,
  as missing (`NONE` counts as provided);
  report a supplier Agent without name as missing instead of
  raising `AttributeError` ([#451])
- Do not report an SBOM as compliant, or its component fields as provided,
  when no component is reachable from the SBOM root; add
  `componentsEvaluated` to JSON output and a note to text/HTML reports ([#453])
- Make SPDX 3 nonconformant component lists deterministic by sorting
  `iter_objects_with_property` output by (name, spdxId) ([#454])
- Report "File not found" for a missing input path, instead of
  "Could not determine SPDX version" ([#460])

[gsoc2026]: https://summerofcode.withgoogle.com/programs/2026/projects/Oo4W6HPR
[pep 770]: https://peps.python.org/pep-0770/
[#398]: https://github.com/spdx/ntia-conformance-checker/pull/398
[#406]: https://github.com/spdx/ntia-conformance-checker/pull/406
[#412]: https://github.com/spdx/ntia-conformance-checker/pull/412
[#413]: https://github.com/spdx/ntia-conformance-checker/pull/413
[#428]: https://github.com/spdx/ntia-conformance-checker/pull/428
[#449]: https://github.com/spdx/ntia-conformance-checker/pull/449
[#451]: https://github.com/spdx/ntia-conformance-checker/pull/451
[#453]: https://github.com/spdx/ntia-conformance-checker/pull/453
[#454]: https://github.com/spdx/ntia-conformance-checker/pull/454
[#457]: https://github.com/spdx/ntia-conformance-checker/pull/457
[#460]: https://github.com/spdx/ntia-conformance-checker/pull/460

## [5.0.3] - 2026-06-02

This patch release fixes an expectation in `rootElement` of `SpdxDocument`
during SPDX 3 validation.
It contains no new features or security updates.

### Fixed

- Aligned SpdxDocument's rootElement validation with SPDX 3 ([#388])

[#388]: https://github.com/spdx/ntia-conformance-checker/pull/388

## [5.0.2] - 2026-04-29

This patch release improves validation for SPDX 3 Elements to prevent
`AttributeError` when expected properties are missing.
It contains no new features or security updates.

### Fixed

- Guard from AttributeError ([#378])

[#378]: https://github.com/spdx/ntia-conformance-checker/pull/378

## [5.0.1] - 2026-04-06

This patch release improves type annotation accuracy for developers
using the NTIA Conformance Checker as a library.
It contains no new features or security updates.

### Added

- Windows setup instructions ([#359])
- AI usage policy and AGENTS.md ([#366])

### Removed

- pytype from CI and Makefile ([#365])

### Fixed

- Typing issues as reported by mypy strict=true ([#363])
- Set setuptools-scm to properly manage version ([#368])
- Sphinx version to support Python 3.10 ([#369])

[#359]: https://github.com/spdx/ntia-conformance-checker/pull/359
[#363]: https://github.com/spdx/ntia-conformance-checker/pull/363
[#365]: https://github.com/spdx/ntia-conformance-checker/pull/365
[#366]: https://github.com/spdx/ntia-conformance-checker/pull/366
[#368]: https://github.com/spdx/ntia-conformance-checker/pull/368
[#369]: https://github.com/spdx/ntia-conformance-checker/pull/369

## [5.0.0] - 2026-03-14

ntia-conformance-checker 5.0.0 requires Python 3.10 or newer.

### Changed

- Drop support for Python 3.9
- BREAKING CHANGE: All `get_components_without_*` functions now return a
  unified `list[tuple[str, str]]` where each tuple is
  `(component_name, spdx_id)` ([#341]).

  Consumers should extract the preferred value (name or SPDX ID) as needed.
  For example:

  ```python
  components = sbom_checker.get_components_without_versions()  # list[tuple[str, str]]
  names = [name for name, _ in components]  # list[str]
  ```

- Use type hinting generics for standard collections ([PEP 585])
  and use `X | Y` for union types ([PEP 604]) ([#339])

### Deprecated

- Deprecate `BaseChecker.parsing_error`,
  replacing it with `BaseChecker.parsing_errors` ([#357])

### Fixed

- BREAKING CHANGE: Fix validation messages that did not properly serialize
  in JSON output ([#331])

  The JSON output for validation messages now follows this structure:

  ```json
  "validationMessages": [
    {
      "message": "...",
      "spdxId": "...",
      "parentId": "...",
      "elementType": "..."
    }
  ]
  ```

[#331]: https://github.com/spdx/ntia-conformance-checker/pull/331
[#339]: https://github.com/spdx/ntia-conformance-checker/pull/339
[#341]: https://github.com/spdx/ntia-conformance-checker/pull/341
[#357]: https://github.com/spdx/ntia-conformance-checker/pull/357
[PEP 585]: https://peps.python.org/pep-0585/
[PEP 604]: https://peps.python.org/pep-0604/

## [4.1.2] - 2025-11-19

Note: Python 3.9 support will be dropped in the next major release.
This is likely the final version supporting it.

### Fixed

- Fix validation message order at command line ([#327])

[#327]: https://github.com/spdx/ntia-conformance-checker/pull/327

## [4.1.1] - 2025-11-18

This version primarily focused on improving the HTML output.

The HTML output is now organized into four distinct div blocks,
each with a specific CSS class for easy styling and targeting:

- Errors (parsing, etc.): `<div class="conformance-err">`
- Conformance results: `<div class="conformance-res">`
- Components missing required information: `<div class="conformance-mis">`
- Detailed validation information: `<div class="conformance-val">`

Note: Python 3.9 support will be dropped in the next major release.
This is likely the final version supporting it.

### Fixed

- Fix FSCT3Checker that do not report components without required information
  ([#326])

[#326]: https://github.com/spdx/ntia-conformance-checker/pull/326

## [4.1.0] - 2025-11-17

This version primarily focused on improving the HTML output.

Note: Python 3.9 support will be dropped in the next major release.
This is likely the final version supporting it.

### Added

- Use detected SPDX version if found ([#309])
- HTML output now has stylesheet classes for easier formatting ([#323])

### Changed

- Include components without required information in the HTML output ([#323])

### Fixed

- Make "--output quiet" print nothing except errors ([#308])
- Write HTML output to file with --output-file option ([#311])

[#308]: https://github.com/spdx/ntia-conformance-checker/pull/308
[#309]: https://github.com/spdx/ntia-conformance-checker/pull/309
[#311]: https://github.com/spdx/ntia-conformance-checker/pull/311
[#323]: https://github.com/spdx/ntia-conformance-checker/pull/323

## [4.0.0] - 2025-09-05

### Added

- Add support of SPDX 3.0 ([#277], [#282], [#284], [#290]).
  - Using [spdx-python-model] to parse and deserialize SPDX 3 documents.
  - The SPDX 3 support in v4.0.0 is completed during the [Google Summer of Code
    (GSoC) 2025][gsoc2025] program by @bact with the mentorship and support of
    @jspeed-meyers @goneall @jpewdev @rtgdk and the Linux Foundation.
- Add Makefile to simplify common development tasks ([#294])

[#277]: https://github.com/spdx/ntia-conformance-checker/pull/277
[#282]: https://github.com/spdx/ntia-conformance-checker/pull/282
[#284]: https://github.com/spdx/ntia-conformance-checker/pull/284
[#290]: https://github.com/spdx/ntia-conformance-checker/pull/290
[spdx-python-model]: https://github.com/spdx/spdx-python-model/
[gsoc2025]: https://summerofcode.withgoogle.com/programs/2025/projects/CeR3hQTq
[#294]: https://github.com/spdx/ntia-conformance-checker/pull/294

### Changed

- Print validation context along with validation message ([#274], [#276]).
- Drop support for Python 3.8.
  - spdx-python-model requires Python 3.9+.

[#274]: https://github.com/spdx/ntia-conformance-checker/pull/274
[#276]: https://github.com/spdx/ntia-conformance-checker/pull/276

### Fixed

- Add components without copyright texts and without concluded licenses in the
  FSCTv3 output report ([#288])
- Fix and improve type hints ([#272], [#281]). For example:
  - Fix `BaseChecker.validation_messages` type to `List[ValidationMessage]`.
  - Fix return type of `get_components_without_concluded_licenses`,
    `get_components_without_copyright_texts`, `get_components_without_suppliers`,
    and `get_components_without_versions`
    to honour the `return_tuples` parameter.
  - Note that the next major version may adopt [PEP 585] and [PEP 604]
    for less verbose type hinting, which will require Python 3.10.

[#288]: https://github.com/spdx/ntia-conformance-checker/pull/288
[#272]: https://github.com/spdx/ntia-conformance-checker/pull/272
[#281]: https://github.com/spdx/ntia-conformance-checker/pull/281

## [3.2.0] - 2025-03-12

### Added

- Add Sphinx documentation generation support ([#237]).

[#237]: https://github.com/spdx/ntia-conformance-checker/pull/237

## [3.1.0] - 2024-12-31

Refactor the `SBOMChecker` class to support multiple compliance checkers.

The internal working of the `SBOMChecker` class has been restructured and it is
now acts as a "dispatcher" or a factory that returns a subclass of
`BaseChecker` based on the given "compliance" argument during instantiation.

If no compliance argument is given, return an instance of `NTIAChecker`, which
is a conformance checker for the NTIA Minimum Elements, to maintain backward
compatibility.

See the [design documentation][new-sbomchecker] and discussion in
issue [#214][] for more details.

### Added

- Add FSCTv3 checker for Baseline Attributes in 2024 CISA Framing Software
  Component Transparency ([#224], [#226])

### Deprecated

- Deprecate `BaseChecker.ntia_minimum_elements_compliant`,
  replacing it with `BaseChecker.compliant` ([#214])

[new-sbomchecker]: https://docs.google.com/document/d/1pueRxlxoM9n1eG9g6AihjLvybEBTd77m22mRYBQltpg/edit?usp=sharing
[#214]: https://github.com/spdx/ntia-conformance-checker/issues/214
[#224]: https://github.com/spdx/ntia-conformance-checker/pull/224
[#226]: https://github.com/spdx/ntia-conformance-checker/pull/226

## [3.0.0] - 2024-08-16

### Changed

- BREAKING CHANGE: Find the DESCRIBES relationship by looking through attached
  packages ([#189])

[#189]: https://github.com/spdx/ntia-conformance-checker/pull/189

## [2.0.0] - 2024-04-29

### Changed

- BREAKING CHANGE: Fixed spelling of `ntia_mininum_elements_compliant` property
  ([#175])
- BREAKING CHANGE: Fix logic error in `get_components_without_suppliers`
  ([#176])
- BREAKING CHANGE: Revise the implementation of
  `check_dependency_relationships` ([#182])

[#175]: https://github.com/spdx/ntia-conformance-checker/pull/175
[#176]: https://github.com/spdx/ntia-conformance-checker/pull/176
[#182]: https://github.com/spdx/ntia-conformance-checker/pull/182

## [1.1.0] - 2023-12-28

### Changed

- Provide more information in `get_components_without_`* functions ([#169])

[#169]: https://github.com/spdx/ntia-conformance-checker/pull/169

## [1.0.0] - 2023-11-25

First major release, offers a promise of stability.

### Added

- Cut v1.0.0 release ([#163])

[#163]: https://github.com/spdx/ntia-conformance-checker/pull/163

## [0.2.0] - 2023-02-03

First release on PyPI.

Moving towards a production-grade release,
@jspeed-meyers rearchitects the codebase to object-oriented design,
updates command line interface to be more scripting-friendly,
and improves test coverage.
While @jspeed-meyers and @anthonyharrison setup for release to PyPI.

### Added

- Add testing coverage to PRs ([#36])
- Add functionality and tests for retrieving number of components ([#45])
- Add graceful exit when file does not exist ([#55])
- Add quiet mode ([#58])
- Add FAQ ([#60])
- Add CONTRIBUTING ([#61])
- Publish to PyPI ([#61], [#62])

## Changed

- Rearchitect to object-oriented design ([#41])

## Fixed

- Fix dependency in package metadata ([#47])
- Fix author check ([#56])

[#36]: https://github.com/spdx/ntia-conformance-checker/pull/36
[#41]: https://github.com/spdx/ntia-conformance-checker/pull/41
[#45]: https://github.com/spdx/ntia-conformance-checker/pull/45
[#47]: https://github.com/spdx/ntia-conformance-checker/pull/47
[#55]: https://github.com/spdx/ntia-conformance-checker/pull/55
[#56]: https://github.com/spdx/ntia-conformance-checker/pull/56
[#58]: https://github.com/spdx/ntia-conformance-checker/pull/58
[#60]: https://github.com/spdx/ntia-conformance-checker/pull/60
[#61]: https://github.com/spdx/ntia-conformance-checker/pull/61
[#62]: https://github.com/spdx/ntia-conformance-checker/pull/62

## [0.1.0] - 2023-01-06

First official release.

Special shoutout:

Credit to @linynjosh for bringing this project to life, implementing
an excellent test suite and comprehensive functionality related to checking
for minimum elements.
Thanks to @goneall, @licquia, and @kestewart for mentoring @linynjosh.

### Added

- Initial commit from Google Summer of Code 2022 ([#1]).

[#1]: https://github.com/spdx/ntia-conformance-checker/pull/1

[keepachangelog]: https://keepachangelog.com/en/1.1.0/
[semver]: https://semver.org/spec/v2.0.0.html

[Unreleased]: https://github.com/spdx/ntia-conformance-checker/compare/v6.1.1...HEAD
[6.1.1]: https://github.com/spdx/ntia-conformance-checker/releases/tag/v6.1.1
[6.1.0]: https://github.com/spdx/ntia-conformance-checker/releases/tag/v6.1.0
[6.0.0]: https://github.com/spdx/ntia-conformance-checker/releases/tag/v6.0.0
[5.0.3]: https://github.com/spdx/ntia-conformance-checker/releases/tag/v5.0.3
[5.0.2]: https://github.com/spdx/ntia-conformance-checker/releases/tag/v5.0.2
[5.0.1]: https://github.com/spdx/ntia-conformance-checker/releases/tag/v5.0.1
[5.0.0]: https://github.com/spdx/ntia-conformance-checker/releases/tag/v5.0.0
[4.1.2]: https://github.com/spdx/ntia-conformance-checker/releases/tag/v4.1.2
[4.1.1]: https://github.com/spdx/ntia-conformance-checker/releases/tag/v4.1.1
[4.1.0]: https://github.com/spdx/ntia-conformance-checker/releases/tag/v4.1.0
[4.0.0]: https://github.com/spdx/ntia-conformance-checker/releases/tag/v4.0.0
[3.2.0]: https://github.com/spdx/ntia-conformance-checker/releases/tag/v3.2.0
[3.1.0]: https://github.com/spdx/ntia-conformance-checker/releases/tag/v3.1.0
[3.0.0]: https://github.com/spdx/ntia-conformance-checker/releases/tag/v3.0.0
[2.0.0]: https://github.com/spdx/ntia-conformance-checker/releases/tag/v2.0.0
[1.1.0]: https://github.com/spdx/ntia-conformance-checker/releases/tag/v1.1.0
[1.0.0]: https://github.com/spdx/ntia-conformance-checker/releases/tag/v1.0.0
[0.2.0]: https://github.com/spdx/ntia-conformance-checker/releases/tag/v0.2.0
[0.1.0]: https://github.com/spdx/ntia-conformance-checker/releases/tag/v0.1.0
