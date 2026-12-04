# SBOM Aggregator Maven Plugin

The SBOM Aggregator Maven Plugin is built for Software Composition Analysis (SCA) in large multi-repository
projects. It merges the CycloneDX Software Bills of Materials (SBOMs) published by your dependencies into one
aggregated SBOM for your application. The merge happens in memory, the dependency hierarchy is kept, and the
plugin reports every dependency that does not ship an SBOM.

## Features

* **In-memory merging:** built on `cyclonedx-core-java`, so build runners need no external CLI binaries.
* **Hierarchical traceability:** builds a dependency tree rooted at your application component.
* **Missing SBOM detection:** finds dependencies without an attached SBOM, logs a warning and adds a placeholder
  component, so the aggregated SBOM has no blind spots.
* **Spec versions:** writes CycloneDX `1.3`, `1.4`, `1.5`, `1.6` or `1.7`, as JSON or XML.
* **SPDX output:** can also write the aggregated SBOM as SPDX 2.3 JSON.
* **Scanner SBOMs:** merges SBOMs from container or file-system scanners (Syft, Trivy, ...).
* **SBOM diff:** compares the aggregated SBOM with a baseline, such as the previous release.

## Goals

| Goal | Description |
| ---- | ----------- |
| [`sbom-aggregator:aggregate-sboms`](aggregate-sboms-mojo.html) | Collects the SBOMs of the project's dependencies and merges them into one aggregated SBOM. |
| [`sbom-aggregator:diff-sboms`](diff-sboms-mojo.html) | Compares the current SBOM with a baseline SBOM and writes JSON and Markdown reports. |
| [`sbom-aggregator:help`](help-mojo.html) | Shows the goals and parameters of the plugin. |

The [Goals](plugin-info.html) page lists every parameter with its user property and default value, plus a
`<plugin>` snippet for the current version. The [Usage](usage.html) page explains how to add the plugin and
configure it from the command line.

## Examples

* [Basic aggregation](examples/basic-aggregation.html)
* [Transitive dependencies and filtering](examples/transitive-and-filtering.html)
* [Merging scanner SBOMs](examples/scanner-sbom-merge.html)
* [SPDX output](examples/spdx-output.html)
* [Diffing SBOMs between versions](examples/diff-between-versions.html)
* [Reproducible builds](examples/reproducible-builds.html)
* [Failure policies for CI](examples/ci-fail-policies.html)
* [Multi-module projects](examples/multi-module.html)

## Requirements

* Java 11 or higher
* Maven 3.9.x recommended (minimum 3.6.3)

## API documentation

The [API documentation](apidocs/index.html) covers the public classes of the plugin. The Javadoc of every released
version is also available on [javadoc.io](https://javadoc.io/doc/nl.patropia.maven.plugin/sbom-aggregator-maven-plugin).

## Source, issues and license

* Source code: [GitHub](https://github.com/patropia/sbom-aggregator-maven-plugin)
* Issues: [GitHub issues](https://github.com/patropia/sbom-aggregator-maven-plugin/issues)
* License: [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0.txt)
