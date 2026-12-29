# NTIA Conformance Checker

[![Build Status](https://github.com/spdx/ntia-conformance-checker/workflows/build/badge.svg)](https://github.com/spdx/ntia-conformance-checker/actions)
![CodeQL](https://github.com/spdx/ntia-conformance-checker/actions/workflows/codeql.yml/badge.svg)
[![PyPI version](https://img.shields.io/pypi/v/ntia-conformance-checker.svg)](https://pypi.org/project/ntia-conformance-checker/)
[![Pylint Score](https://img.shields.io/badge/pylint-10/10-green)](https://github.com/spdx/ntia-conformance-checker)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/spdx/ntia-conformance-checker/badge)](https://scorecard.dev/viewer/?uri=github.com/spdx/ntia-conformance-checker)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/10727/badge)](https://www.bestpractices.dev/projects/10727)
[![DOI](https://img.shields.io/badge/doi-10.5281%2Fzenodo.17068669-blue)](https://doi.org/10.5281/zenodo.17068669)

Validate the SPDX SBOM against NTIA, CISA, and other minimum element requirements.

This tool determines whether a [SPDX](https://spdx.dev/) software bill of
materials (SBOM) document contains informational items as required by a
certain specification.

It supports SPDX specification versions 2.2, 2.3, and 3.0.

> Note that while the SPDX 3.0 specification allows for multiple SBOMs
> within a single SPDX document, this tool currently limits support
> to one SBOM per document.

A web-based version of the tool is available (no installation needed) at:
<https://tools.spdx.org/app/ntia_checker/>

## Conformance

Currently, the supported specifications are:

- [2021 NTIA SBOM Minimum Elements][ntia]
- [2024 CISA Framing Software Component Transparency (FSCT3) (minimum expected)][fsct3]
- [2025 BSI TR-03183-2 v2.1.0 content requirements][bsi]
- [2026 CISA SBOM Minimum Elements][cisa2026]
- [2026 G7 SBOM for AI Minimum Elements][g7ai] (partial; SPDX 3 only)

The minimum elements include:

- Supplier Name
- Component Name
- Version of the Component
- Other Unique Identifiers (recommended: NTIA 2021 IV. Minimum Elements > Data
  Fields says that they "should be used if they exist")
- Dependency Relationship
- Author of SBOM Data
- Timestamp

As defined by the NTIA, the minimum elements are
"the essential pieces that support basic SBOM functionality and will serve as
the foundation for an evolving approach to software transparency."

**A tool alone is not an author.** An SPDX 2 SBOM that names only a tool as its
creator no longer passes `ntia` or `fsct3`; up to version 6.1.0, the tool counted
as the author. Add a creator that is a `Person` or an `Organization`; the tool can
stay:

```json
"creationInfo": {
  "created": "2026-01-01T00:00:00Z",
  "creators": ["Tool: example-1.0", "Organization: Example"]
}
```

If you need the earlier behavior for `ntia`, stay on version 6.1.0. That does not
help for FSCT: its `fsct3-min` passes no SPDX 2 SBOM, as it requires an SBOM type,
which SPDX 2 does not have.

FSCT 3rd ed. §2.2.1.1 "Author Name" says that the author is "not the tool". For
`ntia` this is the reading of this checker: NTIA 2021 (IV. Minimum Elements >
Data Fields) asks for "the name of the entity that creates the SBOM data", but
also says that the metadata "could come from [...] some third party analysis
tool", and SPDX 2.3.1 §6.8 "Creator field" allows a tool as the only creator.

For `fsct3`, a license or copyright field that is absent from the primary
component of an SPDX 2 SBOM is still missing. Only a `NOASSERTION` that is written
in the field is read as "no assertion".

In addition to information similar to NTIA minimum elements,
FSCT3 requires these Baseline Attributes as part of its "minimum expected":

- License
- Copyright Holder (inside Copyright Notice)

Where the FSCT3 checks differ from FSCT3 "minimum expected":

- Weaker: "Dependency relationships provided?" (rule `BOM-FSCT2024-COMP-006`)
  checks that the SBOM declares at least one dependency relationship. FSCT 3rd
  ed. §2.2.2.6 "Relationship" expects relationships and relationship
  completeness for the primary component and its direct dependencies; neither
  the relationships of each component nor completeness is checked.
- Not checked: "Cryptographic Hash" (FSCT 3rd ed. §2.2.2.5).
- Stricter: SBOM type is recommended; §2.2.1.3 "Type" calls it optional and an
  aspirational goal. An SBOM without a type can conform.

`fsct3` asks for the license and the copyright notice of the primary component
only (FSCT 3rd ed. §2.2.2.7 "License" and §2.2.2.8 "Copyright Notice", Minimum
Expected). That is each package that is a root of the SBOM: on SPDX 2, one that
the document `DESCRIBES`; on SPDX 3, a `rootElement` of the `SpdxDocument` or of
an SBOM that is its root, or the `to` of a relationship from the document. An
SBOM without such a package is missing both. The reports of `fsct3`, JSON
`componentConcludedLicenses` and `componentCopyrightTexts` included, and the
lists `components_without_concluded_licenses` and
`components_without_copyright_texts` of the checker, are about primary components
only; the methods `get_components_without_concluded_licenses()` and
`get_components_without_copyright_texts()` still give every component.

`fsct3` requires a unique identifier (FSCT 3rd ed. §2.2.2.4 "Unique
Identifier").

On an SPDX 3 SBOM, `ntia` and `fsct3` read some of these more exactly than
on SPDX 2:

- Supplier: `suppliedBy` must be an agent that the SBOM defines, with a name
  that is not blank or `NOASSERTION`, or one that it imports. A defined agent
  with such a name also counts at the other end of an `availableFrom`
  relationship from the component, "the additional supplier" (SPDX 3.0.1
  Core/Vocabularies/RelationshipType). For `ntia` only, `originatedBy` counts as
  `suppliedBy` does: "Supplier refers to the originator or manufacturer of the
  software component" (NTIA 2021 IV. Minimum Elements > Data Fields).
- The author and the timestamp are those of the document, or of every `Bom` (such as
  an `Sbom`) that is a root of it.
- Author: one `createdBy` must be an agent that the SBOM defines, with a name
  that is not blank or `NOASSERTION`, or one that it imports. A tool
  (`createdUsing`) does not count, nor, for `fsct3`, a `SoftwareAgent` (FSCT 3rd
  ed. §2.2.1.1 "Author Name": "not the tool"; for `ntia`, the reading of this
  checker).
- Neither can be `NoneElement`, `NoAssertionElement`, or an IRI that the SBOM
  neither defines nor imports. If a supplier or the author is only an imported
  agent, an advisory message says that its name is not in the document and was
  not verified.
- License (`fsct3`): a declared or a concluded license counts, as FSCT 3rd ed.
  §2.2.2.7 "License" expects "license information" at the minimum. The SBOM
  must define or import the license, unless it is a license on the SPDX
  License List, given by its IRI, or `NoneLicense`. An element of another type,
  or `NoneElement`, is no license.
- No assertion: `fsct3` accepts it for the license and the copyright notice, and
  names the components in an advisory message (FSCT 3rd ed. §2.3.1 "Unknown
  Component Attributes", Minimum Expected).
- No assertion of a supplier: FSCT 3rd ed. §2.3.1 lets an SBOM state it, but SPDX
  3.0.1 has no way to encode it. `suppliedBy` takes an `Agent`, which
  `NoAssertionElement` is not (Core/Properties/suppliedBy,
  Core/Individuals/NoAssertionElement), and an absent supplier has no default
  meaning. So `fsct3` finds no such statement, and the supplier is missing: a gap
  between FSCT and SPDX 3, which may change if SPDX gets a way to state it. Name
  the supplier, if it is known. An `availableFrom` relationship to
  `NoAssertionElement` does not state it either, as it is about "the additional
  supplier".

On an SPDX 2 SBOM, `ntia` and `fsct3` count these:

- Author: one creator must be a `Person` or an `Organization` with a name that is
  not `NOASSERTION`. An SBOM whose creators are all a `Tool` has no author, as
  explained above.
- License (`fsct3`): a declared or a concluded license of the package counts, and
  so does `NONE` (SPDX 2.3.1 §7.13 "Concluded license field", §7.15 "Declared
  license field").
- `NOASSERTION`: `fsct3` accepts it for the supplier, the license and the
  copyright notice, and names the components in an advisory message. For `ntia`,
  such a supplier is still missing. A supplier that is a `Person` or an
  `Organization` with the name `NOASSERTION` is read in the same way.
- An absent field is missing, not "no assertion". This is the reading of this
  checker: SPDX 2.3.1 says that an absent license or copyright text "implies an
  equivalent meaning to NOASSERTION".

On SPDX 2 and SPDX 3, a dependency relationship to `NOASSERTION` or
`NoAssertionElement` states that the dependencies are not known. It provides the
dependency relationships, for `ntia` and `fsct3`, and an advisory message names
the components (NTIA 2021 IV. Minimum Elements > Practices and Processes > Known
Unknowns). For `fsct3` this is the reading of this checker: it also passes a
primary component whose only dependency is stated as not known, while FSCT 3rd
ed. §2.3.3 "Unknown Dependencies" allows that for "Deeper Dependencies" and
expects the direct dependencies of the primary component to be identified.

An SBOM that lacks only recommended information conforms. For `ntia` and
`fsct3`, the text and HTML reports show a recommendation that is not met as
`False (recommended, not required)`.

The CISA 2026 minimum elements (`cisa2026`) update those of NTIA 2021, which stays
a separate standard (`ntia`). Each of their 17 data fields has a rule:

| Data field | On SPDX 2 | On SPDX 3 |
| --- | --- | --- |
| SBOM Author | a `Person` or `Organization` creator | an agent in `createdBy`, not a `SoftwareAgent` |
| SBOM Author Signature | not checked | not checked |
| SBOM Data Format Name | SPDX version | not checked |
| SBOM Data Format Version | SPDX version | `specVersion` |
| SBOM Generation Context | not checked | `software_sbomType` |
| SBOM Timestamp | created | `created` |
| SBOM Tool Name | a `Tool` creator | a tool in `createdUsing` |
| SBOM Tool Version | `Tool: name-version` | not checked |
| SBOM Version | not checked | not checked |
| Component Producer | package originator | an agent in `originatedBy` |
| Component Dependency Relationship | at least one in the SBOM | at least one in the SBOM |
| Component Hash Value, Component Hash Algorithm | package checksum | a `Hash` in `verifiedUsing`, of the package or of its distribution artifact |
| Component Identifiers | an external reference such as purl, CPE, SWID, SWHID or gitoid | `software_packageUrl`, `software_contentIdentifier`, an external identifier, or a coordinate in a package repository |
| Component License | declared or concluded license | declared or concluded license, or an external reference to a license |
| Component Name | package name | `name` |
| Component Version | package version | `software_packageVersion` |

- "Conformant" means that every element that is checked was found. An advisory in
  every report names the elements that are not checked, as SPDX has no form for
  them that the checker can read. The Practices and Processes elements are about how
  an organization works with SBOMs, so they have no rule.
- On SPDX 3, the author, timestamp, format version and tool are those of the
  document, or of every `Bom` (such as an `Sbom`) that is a root of it.
- The document uses "should" for all of its elements. That each data field is
  required follows the BOM vocabulary, <https://w3id.org/bom/req/cisa2026/>.
- The producer is who created the component. A supplier does not stand in for it.
  SPDX 2.3.1 §7.6 "Package originator field" describes the originator for a package
  that came from another party than its supplier. State it also if both are the
  same: SPDX 2.3.1 Annex L.2.2 maps the producer to it only.
- The tool version on SPDX 2 is what follows a hyphen in the name of the tool, in the
  form of SPDX 2.3.1 §6.8 "Creator field", if it is like `1.0` or `v1.0`, or, at the
  end, a whole number or a commit hash: `Tool: example-1.0`, not `Tool: example 1.0` or
  `Tool: example@1.0`.
- A hash needs a value in hexadecimal or base64 and a cryptographic algorithm, which
  ADLER32 is not. A package URL needs `pkg:`, a type and a name. `NOASSERTION` and
  `NONE` are no identifier; another text, such as `unknown` as a CPE, is not
  interpreted.
- An element stated as "no assertion" passes with an advisory message where SPDX has
  a form for it: a license, a dependency, and, on SPDX 2, a producer.
- CISA 2026 also asks authors to state that a version, a hash or a producer is
  unknown, but SPDX has no form for that (except for a producer on SPDX 2). If the
  field is left out for that reason, the element is reported as missing: a gap
  between CISA 2026 and SPDX, not a result that CISA 2026 asks for. A text in the
  version field, `unknown` and `NOASSERTION` included, is not interpreted, so it
  passes.
- The JSON report has no `isNtiaConformant`, `componentIdentifiers` (which is about
  SPDX identifiers), `componentSuppliers` or `componentCopyrightTexts`. See
  `ruleResults`.

BSI TR-03183-2 introduces stricter requirements for component files and relationships, including:
- SHA-512 Hashes for deployable components
- Structured component properties (e.g., container, firmware)
- Strict concluded licensing targets
- Explicit dependency completeness definitions

G7 SBOM for AI minimum elements describe an AI system, its models and its
datasets, in addition to the general SBOM minimum elements, which this check
does not cover. The support is partial, and for SPDX 3 only:

- The source says of its elements: "These minimum elements are not mandatory;
  do not create requirements, standards, or legislation" (Executive summary),
  and "it is suggested that an SBOM for AI includes these minimum elements"
  (§1).
- The verdict is therefore the reading of this tool. "Conformant" means that
  every checked minimum element that the rule file marks as a requirement was
  found. It is not legal or regulatory conformance. Which elements are a
  requirement follows the [BOM vocabulary][bom-g7ai].
- Checked: 37 of the 50 elements, and 17 of their 33 parts, as the presence of
  the SPDX 3.0.1 property or relationship that states the element. The values
  are not judged, except that, as for `cisa2026`, a hash needs a cryptographic
  algorithm and a value in hexadecimal or base64, a package URL needs `pkg:`, a type
  and a name, and `NOASSERTION` and `NONE` are no identifier.
- The author, timestamp, format version and tool are those of the document, or of
  every `Bom` (such as an `Sbom`) that is a root of it.
- An SBOM author or a producer must be an agent as for `ntia` above: one that the
  SBOM defines, with a name, or one that it imports, with an advisory message. For
  the author, a `SoftwareAgent` does not count.
- Not checked, as SPDX 3.0.1 has no property for them or no check reads it: SBOM
  version, data format name, author signature and tool version; system data
  flow, data usage and input/output properties; model input-output properties;
  dataset statistical properties; security controls and security compliance;
  security metrics and operational performance KPIs. Every report lists them.
- An SBOM without a system, a model or a dataset is not conformant; one whose
  only root packages are datasets needs no system.

The system is each root package of the SBOM, except a dataset package. A root
that is an AI model is also checked as the system, which the report says in an
advisory. If the only root packages are datasets, the rules about the system are
not checked, which an advisory says too. This is the reading of this tool: the
source does not say which SPDX class an AI system is, nor how an SBOM of a model
or a dataset alone is judged.

The JSON report has no `isNtiaConformant` and no lists of components without an
element. See `ruleResults`.

See [what is checked for each element](ntia_conformance_checker/rules/g7ai.md).

Mappings:

- The mapping of the NTIA elements required data fields to the SPDX 2.3
  specification can be found [here][ntia-spdx23].
- The mapping of FSCT3 Baseline Attributes to ISO/IEC 5962:2021 (SPDX 2.2.1)
  and SPDX 3.0 can be found at Section 2.5 of the FSCT3 document.
- More comparison of SBOM requirements and their mapping to SPDX can be found
  in [this slide][sbom-reqs] from Takashi Ninjouji of OpenChain Japan SBOM
  Sub-WG, presented at SPDX General Meeting 2024-12-05.

> [!NOTE]
> ### BSI TR-03183-2 Implementation Notes
> To ensure strict compatibility with the official SPDX 3.0.1 specification, this checker adapts two of the examples provided in the BSI TR-03183-2 v2.1.0 document:
> 
> * **Deployable URIs:** `binaryArtifact` is evaluated strictly as an `ExternalRefType` inside an `externalRef` array (rather than a direct property of `software_File`).
> * **Source Code URIs:** Artifacts must be defined using concrete subclasses (e.g., `software_File`, `software_Package`, `software_Snippet`) instead of the abstract `software_SoftwareArtifact` class.
> 
> For full technical details regarding these design decisions, please refer to [PR #428](https://github.com/spdx/ntia-conformance-checker/pull/428).

## Installation

This tool requires Python 3.10 or newer.
Its dependencies may require a more recent version of Python.

*Installation Method #1*:
Install from the [Python Package Index (PyPI)][pypi] with `pip`.

```bash
pip install ntia-conformance-checker
```

*Installation Method #2*: Install from local source.
Clone the repo and install dependencies using the following commands:

```bash
git clone https://github.com/spdx/ntia-conformance-checker.git
cd ntia-conformance-checker
pip install .
```

It is recommended to use a virtual environment, especially
if you work with multiple Python versions.
`virtualenv` is a tool for creating isolated Python environments;
it lets you keep a project's dependencies in a single environment
or create separate environments for testing with different Python versions.

## CLI usage

```text
usage: sbomcheck [OPTIONS] PATH

positional arguments:
  PATH                  Filepath for SBOM input

options:
  -h, --help            show this help message and exit
  -s, --sbom-spec {spdx2,spdx3}
                        SBOM specification of the input file; see below for details [default: spdx2]
  -c, --comply {bsi,cisa2026,fsct3,fsct3-min,g7ai,ntia}
                        Compliance standards to check against; see below for details [default: ntia]
  -m, --mature LEVEL    Maturity level of the compliance standard to check up to, as a number or an id; 0 is the
                        baseline [default: 0]
  -k, --skip-validation
                        Skip validation
  -r, --output TYPE     Report output type; see below for details [default: print]
  -o, --output-file PATH
                        Filepath for report output; if omitted, prints to console
  -v, --verbose         Increase log verbosity to info
  -vv, --debug          Increase log verbosity to debug
  -q, --quiet           Quiet logs: show errors only
  -V, --version         Display version of sbomcheck

choices:
  SBOM specifications (for --sbom-spec):
    spdx2       Software Package Data Exchange (SPDX) 2.x
    spdx3       System Package Data Exchange (SPDX) 3.x

  Compliance standards (for --comply):
    bsi         BSI TR-03183-2 v2.1.0 content requirements
    cisa2026    2026 CISA SBOM Minimum Elements
    fsct3       2024 CISA Framing Software Component Transparency (minimum expected)
    g7ai        2026 G7 SBOM for AI Minimum Elements (partial; SPDX 3 only)
    ntia        2021 NTIA SBOM Minimum Elements
    fsct3-min   Deprecated; use fsct3

  Report output types (for --output):
    html        Report in HTML format
    json        Report in JSON format
    none        No report
    print       Report in regular text format
    sarif       Report in SARIF 2.1.0 format
    sarif-sbom  Report in SARIF 2.1.0 format, with the SBOM embedded

Examples:
  sbomcheck sbom.spdx
  sbomcheck -s spdx3 -c fsct3 -v sbom.json
  sbomcheck sbom.yaml --output json --output-file report.json
```

The user can then analyze a particular file:

```bash
sbomcheck sbom.json
```

To generate the output in machine-readable JSON, run:

```bash
sbomcheck sbom.spdx --output json
```

With `--output-file`, the JSON is
[RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) canonical.

For `ntia`, `fsct3`, `cisa2026` and `g7ai`, `ruleResults` in the JSON lists every rule of
the standard with its outcome: `present`, `missing` (with what is missing),
`not-applicable` (the standard does not cover the SBOM's specification),
`out-of-scope` (the rule is above the maturity level) or `not-checked` (the
tool has no check for the rule, on any SBOM or on the SBOM's specification, or the rule
is about the system and every root package is a dataset). A
checked rule is `missing` if the SBOM cannot be parsed or has no component to
check.

If a rule has sub-rules, its entry has `aggregation`, and the entry of each
sub-rule has the id of the rule in `parent`:

- `any-of` or `all-of`: the outcome of the rule comes from its sub-rules. Only
  the rule counts for the verdict, so a sub-rule can be `missing` in a
  conformant SBOM.
- `self-only`: the rule and its sub-rules each count on their own.

To generate a [SARIF 2.1.0][sarif] log, run:

```bash
sbomcheck sbom.json --output sarif --output-file report.sarif
```

- The verdict is `conformant` in `runs[0].properties`.
- `ntia`, `fsct3`, `cisa2026` and `g7ai` list their rules and the result of each
  one: `fail` for each component that misses an element, `pass`, or `notApplicable`.
  The full description of a rule says so if it was not checked, and can name what
  its check leaves out.
- `bsi` lists no requirement; use another format to see why an SBOM fails.
- Every standard reports validation messages, links to missing elements, and
  components that are not connected to the SBOM root.
- An SBOM that cannot be parsed has no results: `executionSuccessful` is
  `false`, the errors are in `toolExecutionNotifications`, and every rule that
  would be checked is `missing` in `ruleOutcomes`. There is no log at all if
  the SPDX version of the file cannot be detected or is not supported.
- `sarif-sbom` also puts the contents of the SBOM file in the log.
- The SBOM is located by its path relative to the working directory, with the
  base id `%SRCROOT%`. Run `sbomcheck` from the root of the repository, so that
  other tools can match the path to the file. An SBOM outside the working
  directory is located by its file name only, with the base id `SBOMDIR`, and a
  warning is logged.
- Results have no line numbers yet, so uploading the log to GitHub code scanning
  is not supported yet.
- Element IDs are shown as the SBOM parser gives them. For an SPDX 2 RDF/XML
  file that uses relative references without `xml:base`, they can include a
  local path.
- Text from the SBOM is shown as plain text. If it has link syntax, such as
  `[text](address)`, it is escaped and a warning is logged.

To analyze an SPDX 3 JSON file, run:

```bash
sbomcheck sbom.json --sbom-spec spdx3
```

To check up to a maturity level of the compliance standard, give its number or
id with `--mature`:

```bash
sbomcheck sbom.json --comply fsct3 --mature recommended
```

`fsct3` has three levels (FSCT 3rd ed. §2.2 "Baseline Attributes"): `0`
(`minimum`, the default), `1` (`recommended`) and `2` (`aspirational`). An SBOM
conforms at a level if it meets every checked requirement up to that level. All FSCT3
checks are currently at level 0, so the higher levels give the same result.
`bsi`, `cisa2026`, `g7ai` and `ntia` have only level 0. The report states the level
when it is not the default.

Use `-h` for help:

```bash
sbomcheck -h
```

### Exit codes

- `0`: the SBOM conforms, or help or the version was shown.
- `1`: the SBOM does not conform or cannot be parsed (the report says why),
  or the file cannot be found or its SPDX version cannot be detected (an
  error is logged, with no report).
- `2`: a usage error, a maturity level that the compliance standard does not
  have (the file is not read), or a report file (`--output-file`) that cannot be
  written.

## Usage as a library

`ntia-conformance-checker` can also be imported as a library. For example:

```python
from ntia_conformance_checker import SbomChecker

sbom_checker = SbomChecker("SBOM_filepath")

print(sbom_checker.compliant)
```

See the API documentation at:
<https://spdx.github.io/ntia-conformance-checker/>

Additional properties and methods can be found in `BaseChecker` class
at [`base_checker.py`](ntia_conformance_checker/base_checker.py).
Specific properties and methods for a particular specification can be found
at the checker for that specification. For example, `NTIAChecker` class
at [`ntia_checker.py`](ntia_conformance_checker/ntia_checker.py).

## Online usage

With the SPDX Online Tool, you can check the SBOM conformance without the need
to install the Python package.

Go to this page: <https://tools.spdx.org/app/ntia_checker/>.

## HTML output

The HTML output is organized into four distinct div blocks,
each with a specific CSS class for easy styling and targeting:

- Errors (parsing, etc.): `<div class="conformance-err">`
- Conformance results: `<div class="conformance-res">`
- Components missing required or recommended information (one block for each):
  `<div class="conformance-mis">`
- Detailed validation information: `<div class="conformance-val">`
- Graph structural issues: `<div class="conformance-graph">`

Text taken from the SBOM or the command line, such as names, IDs, file names
and error messages, is HTML-escaped.

## History

- The project is the result of an initial [Google Summer of Code (GSoC)][gsoc]
  [contribution in 2022][gsoc2022] by [@linynjosh][].
- SPDX 3 support and improved FSCT3 checker, available in [v4.0.0][],
  are [GSoC 2025 contribution][gsoc2025] by [@bact][].
- BSI TR-03183-2 conformance checker and structural graph validation architecture
  are [GSoC 2026 contribution][gsoc2026] by [@InduwaraGunasena][].
- The project is maintained by a community of SPDX adopters and enthusiasts.
- See SPDX's participation in Google Summer of Code (GSoC):
  <https://github.com/spdx/GSoC>.

[gsoc]: https://summerofcode.withgoogle.com/
[gsoc2022]: https://github.com/spdx/ntia-conformance-checker/wiki/Project-Origin
[@linynjosh]: https://github.com/linynjosh
[v4.0.0]: https://github.com/spdx/ntia-conformance-checker/blob/main/CHANGELOG.md#400---2025-09-05
[gsoc2025]: https://github.com/spdx/ntia-conformance-checker/wiki/Adding-SPDX-3.0-Support
[gsoc2026]: https://github.com/spdx/ntia-conformance-checker/wiki/BSI-TR%E2%80%9003183%E2%80%902-Conformance-and-Structural-Graph-Validation-for-SPDX-SBOMs
[@bact]: https://github.com/bact
[@InduwaraGunasena]: https://github.com/InduwaraGunasena

## License

[Apache-2.0](./LICENSE)

## Dependencies

- [spdx-tools](https://pypi.org/project/spdx-tools/)
  used for parsing the SPDX 2 SBOM.
- [spdx-python-model](https://pypi.org/project/spdx-python-model/)
  used for parsing the SPDX 3 SBOM.
- [rfc8785](https://pypi.org/project/rfc8785/)
  used for canonical JSON output (RFC 8785).

## Support

- Submit issues, questions or feedback at
  <https://github.com/spdx/ntia-conformance-checker/issues>
- Join the discussion on <https://lists.spdx.org/g/spdx-tech> and
  <https://spdx.dev/participate/tech/>

## Contributing

Contributions are very welcome! See [CONTRIBUTING.md](./CONTRIBUTING.md)
for instructions on how to contribute to the codebase.

## Further help

Check out the [frequently asked questions](./FAQ.md) document.

[bsi]: https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03183/BSI-TR-03183-2_v2_1_0.html
[ntia]: https://www.ntia.gov/report/2021/minimum-elements-software-bill-materials-sbom
[ntia-spdx23]: https://spdx.github.io/spdx-spec/v2.3/how-to-use/#k22-mapping-ntia-minimum-elements-to-spdx-fields
[cisa2026]: https://www.cisa.gov/resources-tools/resources/2026-minimum-elements-software-bill-materials-sbom
[fsct3]: https://www.cisa.gov/resources-tools/resources/framing-software-component-transparency-2024
[bsi]: https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03183/BSI-TR-03183-2_v2_1_0.html
[bom-g7ai]: https://w3id.org/bom/req/g7ai2026/
[g7ai]: https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/KI/SBOM-for-AI_minimum-elements.pdf
[sarif]: https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html
[sbom-reqs]: https://drive.google.com/file/d/14HZGYD7pSSWEmtaHZzWrzPhxCXaCnloJ/view
[pypi]: https://pypi.org/project/ntia-conformance-checker/
