# SBOM Aggregator Maven Plugin

[![CI](https://github.com/patropia/sbom-aggregator-maven-plugin/actions/workflows/ci.yml/badge.svg)](https://github.com/patropia/sbom-aggregator-maven-plugin/actions/workflows/ci.yml)
[![CodeQL](https://github.com/patropia/sbom-aggregator-maven-plugin/actions/workflows/codeql.yml/badge.svg)](https://github.com/patropia/sbom-aggregator-maven-plugin/actions/workflows/codeql.yml)
[![Maven Central](https://img.shields.io/maven-central/v/nl.patropia.maven.plugin/sbom-aggregator-maven-plugin.svg?label=Maven%20Central)](https://search.maven.org/search?q=g:%22nl.patropia.maven.plugin%22%20AND%20a:%22sbom-aggregator-maven-plugin%22)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0.txt)
[![Javadoc](https://javadoc.io/badge2/nl.patropia.maven.plugin/sbom-aggregator-maven-plugin/javadoc.svg)](https://javadoc.io/doc/nl.patropia.maven.plugin/sbom-aggregator-maven-plugin)
[![Docs](https://github.com/patropia/sbom-aggregator-maven-plugin/actions/workflows/docs.yml/badge.svg)](https://patropia.github.io/sbom-aggregator-maven-plugin/)

A Maven plugin designed for Software Composition Analysis (SCA) in large multi-repository software projects. It aggregates CycloneDX Software Bill of Materials (SBOMs) from dependent projects in-memory, maintains hierarchical traceability, and provides visibility into dependencies that fail to supply an SBOM.

---

## Features

* **In-Memory Merging:** Powered directly by `cyclonedx-core-java`—no external CLI binaries required on build runners.
* **Hierarchical Traceability:** Automatically builds a structured dependency tree rooted at your application component.
* **Missing SBOM Detection & Fallbacks:** Identifies dependencies lacking an attached SBOM, logs warnings, and generates placeholder components so your supply-chain visibility has no blind spots.
* **Flexible Target Spec Version:** Supports generating output matching CycloneDX spec versions `1.3`, `1.4`, `1.5`, `1.6`, and `1.7`.

---

## Documentation

The full documentation of the latest release is published at
**https://patropia.github.io/sbom-aggregator-maven-plugin/**:

* [Goals reference](https://patropia.github.io/sbom-aggregator-maven-plugin/plugin-info.html) – every goal with all parameters, defaults and user properties
* [Usage](https://patropia.github.io/sbom-aggregator-maven-plugin/usage.html) – getting started
* [Examples](https://patropia.github.io/sbom-aggregator-maven-plugin/examples/basic-aggregation.html) – basic aggregation, multi-module builds, transitive resolution and filtering, scanner SBOM merging, SPDX output, diffing versions, CI fail policies and reproducible builds
* [API documentation (Javadoc)](https://patropia.github.io/sbom-aggregator-maven-plugin/apidocs/index.html) – also available on [javadoc.io](https://javadoc.io/doc/nl.patropia.maven.plugin/sbom-aggregator-maven-plugin)

The site is generated from `src/site` with `mvn site` and published for every release tag.

---

## Prerequisites

* **Java:** 11 or higher
* **Maven:** 3.9.x recommended (minimum 3.6.3)

---

## Installation & Usage

Add the plugin to your project's `pom.xml` under the desired build lifecycle phase (e.g., `verify`):

```xml
<plugin>
    <groupId>nl.patropia.maven.plugin</groupId>
    <artifactId>sbom-aggregator-maven-plugin</artifactId>
    <version>1.6.0</version>
    <executions>
        <execution>
            <phase>verify</phase>
            <goals>
                <goal>aggregate-sboms</goal>
            </goals>
            <configuration>
                <!-- Path to your project's base SBOM generated in an earlier stage -->
                <projectSbom>${project.build.directory}/bom.json</projectSbom>
                <!-- Target spec version for the merged output -->
                <specVersion>1.7</specVersion>
                <!-- Whether to fail the build if a collected dependency (direct, plus transitive when includeTransitive=true) lacks an SBOM -->
                <failOnMissingSbom>false</failOnMissingSbom>
            </configuration>
        </execution>
    </executions>
</plugin>
```

---

## Configuration Parameters

| Parameter | User property | Type | Default Value | Description |
| :--- | :--- | :--- | :--- | :--- |
| `projectSbom` | `sbomAggregator.projectSbom` | `File` | `${project.build.directory}/bom.json` | Path to the base project's CycloneDX SBOM. |
| `outputDirectory` | `sbomAggregator.outputDirectory` | `File` | `${project.build.directory}` | Directory where the aggregated SBOM will be written. |
| `dependencyClassifiers` | `sbomAggregator.dependencyClassifiers` | `List<String>` | `["cyclonedx"]` | List of artifact classifiers to try when resolving dependent SBOMs. |
| `dependencyExtensions` | `sbomAggregator.dependencyExtensions` | `List<String>` | `["json", "xml"]` | List of file extensions to try when resolving dependent SBOMs. |
| `includeVulnerabilities` | `sbomAggregator.includeVulnerabilities` | `boolean` | `true` | Merges the `vulnerabilities` sections of the input SBOMs (spec 1.4+): duplicates (same id and source) are merged and `affects` refs are rewritten to the final component bom-refs; refs to unknown components are dropped. |
| `includeTransitive` | `sbomAggregator.includeTransitive` | `boolean` | `false` | Whether to include transitive dependencies when collecting SBOMs. |
| `includeScopes` | `sbomAggregator.includeScopes` | `List<String>` | `compile,runtime` | Comma-separated list of scopes to include when resolving transitive dependencies. |
| `excludes` | `sbomAggregator.excludes` | `List<String>` | (empty) | List of dependency coordinates to exclude, pattern `groupId:artifactId` with `*` wildcard. |
| `outputClassifier` | `sbomAggregator.outputClassifier` | `String` | `cyclonedx` | Classifier for the output aggregated SBOM artifact. |
| `outputExtension` | `sbomAggregator.outputExtension` | `String` | `json` | File format/extension for the output aggregated SBOM (`json` or `xml`). |
| `outputName` | `sbomAggregator.outputName` | `String` | `aggregated-bom` | Base filename for the aggregated SBOM output (without extension). |
| `componentNesting` | `sbomAggregator.componentNesting` | `String` | `flat` | Layout of the CycloneDX `components` list: `flat` (all components at top level) or `nested` (components reachable from only one input's primary component are written in that primary's `components[]`, like `sbomasm -m`; shared components stay top level). `dependencies` and the SPDX output are the same in both modes. |
| `attach` | `sbomAggregator.attach` | `boolean` | `true` | Whether to attach the aggregated SBOM as a project artifact. |
| `generateSpdx` | `sbomAggregator.generateSpdx` | `boolean` | `false` | Also write the aggregated SBOM as SPDX 2.3 JSON (`<outputName>.spdx.json`); attached with classifier `spdx` (type `json`) when `attach=true`. Vulnerabilities, services and compositions are not represented in SPDX. |
| `skip` | `sbomAggregator.skip` | `boolean` | `false` | Skip execution of the plugin. |
| `specVersion` | `sbomAggregator.specVersion` | `String` | `1.7` | Target CycloneDX specification version (`1.3`, `1.4`, `1.5`, `1.6`, `1.7`). |
| `outputTimestamp` | `sbomAggregator.outputTimestamp` | `String` | `${project.build.outputTimestamp}` | ISO-8601 or epoch seconds; when set the plugin will use a fixed timestamp and derive a name-based urn:uuid serialNumber for reproducible outputs. |
| `maxSbomSize` | `sbomAggregator.maxSbomSize` | `String` | `50MB` | Maximum size of each input SBOM file, in bytes or with a `KB`/`MB`/`GB` suffix; `0` means unlimited. Each file is held in memory while it is parsed. |
| `failOnInvalidSbom` | `sbomAggregator.failOnInvalidSbom` | `boolean` | `true` | Fails the build when a dependency SBOM is not a valid CycloneDX JSON/XML document or exceeds `maxSbomSize`. When `false`, the dependency is reported as missing and a placeholder component is emitted. An invalid project SBOM always fails the build. |
| `validateOutput` | `sbomAggregator.validateOutput` | `boolean` | `true` | Validates the generated SBOM against the bundled CycloneDX JSON/XML schema for `specVersion` before writing it; on failure the build fails and no file is written. Validation is offline. The error message quotes the first schema problem, which can include values from the generated SBOM; run with `-X` to log every problem. |
| `scanSboms` | `sbomAggregator.scanSboms` | `List<File>` | (empty) | CycloneDX SBOMs from scanners (Syft, Trivy, ...) for a container image, file system or jar, merged into the aggregated SBOM. Components are matched to Maven components by canonical purl; a scan never overrides the `dependsOn` a Maven SBOM gives a component, and components the scan does not connect are linked under the scan's `metadata.component` with `sbomAggregator:inferredDependency=true`. A configured file that is missing or invalid fails the build. |
| `failOnMissingSbom` | `sbomAggregator.failOnMissingSbom` | `boolean` | `false` | Fails the build if any collected dependency (direct, plus transitive when `includeTransitive=true`) fails to provide an attached SBOM. |
| `baseline` (diff-sboms) | `sbomAggregator.diff.baseline` | `File` | (none, required) | Baseline CycloneDX SBOM (e.g. the previous release) the `diff-sboms` goal compares against. |
| `current` (diff-sboms) | `sbomAggregator.diff.current` | `File` | `${project.build.directory}/<outputName>.<outputExtension>` | Current SBOM to compare; defaults to the SBOM written by `aggregate-sboms` (follows `sbomAggregator.outputName` / `sbomAggregator.outputExtension`). |
| `reportFormats` (diff-sboms) | `sbomAggregator.diff.reportFormats` | `List<String>` | `json,markdown` | Reports to write: `sbom-diff.json` and/or `sbom-diff.md`. |
| `outputDirectory` (diff-sboms) | `sbomAggregator.diff.outputDirectory` | `File` | `${project.build.directory}` | Directory for the diff reports. |
| `failOnNewVulnerabilities` (diff-sboms) | `sbomAggregator.diff.failOnNewVulnerabilities` | `boolean` | `false` | Fails the build when the current SBOM has vulnerabilities (id + source) not present in the baseline. |
| `skip` (diff-sboms) | `sbomAggregator.diff.skip` | `boolean` | `false` | Skip the `diff-sboms` goal. |

---

## Upstream Project Setup

To ensure upstream repositories publish their SBOMs correctly so this plugin can resolve them, configure the official `cyclonedx-maven-plugin` to attach the BOM as an artifact:

```xml
<plugin>
    <groupId>org.cyclonedx</groupId>
    <artifactId>cyclonedx-maven-plugin</artifactId>
    <version>2.8.0</version>
    <executions>
        <execution>
            <phase>package</phase>
            <goals>
                <goal>makeAggregateBom</goal>
            </goals>
        </execution>
    </executions>
    <configuration>
        <attach>true</attach>
        <outputFormat>json</outputFormat>
    </configuration>
</plugin>
```

---

## Quick Start Example

Here's a complete example showing how to use this plugin in a multi-module project:

```xml
<project>
    <!-- ... -->
    <build>
        <plugins>
            <!-- First, generate your project's base SBOM -->
            <plugin>
                <groupId>org.cyclonedx</groupId>
                <artifactId>cyclonedx-maven-plugin</artifactId>
                <version>2.8.0</version>
                <executions>
                    <execution>
                        <phase>package</phase>
                        <goals>
                            <goal>makeAggregateBom</goal>
                        </goals>
                    </execution>
                </executions>
                <configuration>
                    <outputFormat>json</outputFormat>
                    <outputName>bom</outputName>
                </configuration>
            </plugin>
            
            <!-- Then aggregate with dependencies' SBOMs -->
            <plugin>
                <groupId>nl.patropia.maven.plugin</groupId>
                <artifactId>sbom-aggregator-maven-plugin</artifactId>
                <version>1.6.0</version>
                <executions>
                    <execution>
                        <phase>verify</phase>
                        <goals>
                            <goal>aggregate-sboms</goal>
                        </goals>
                    </execution>
                </executions>
            </plugin>
        </plugins>
    </build>
</project>
```

After running `mvn verify`, you'll find the aggregated SBOM at `target/aggregated-bom.json`.

### Configuring Dependency Resolution

If your dependencies use different classifier or format conventions for their SBOMs, you can configure multiple options to try:

```xml
<plugin>
    <groupId>nl.patropia.maven.plugin</groupId>
    <artifactId>sbom-aggregator-maven-plugin</artifactId>
    <version>1.6.0</version>
    <executions>
        <execution>
            <phase>verify</phase>
            <goals>
                <goal>aggregate-sboms</goal>
            </goals>
            <configuration>
                <!-- Try multiple classifiers -->
                <dependencyClassifiers>
                    <classifier>cyclonedx</classifier>
                    <classifier>sbom</classifier>
                    <classifier>bom</classifier>
                </dependencyClassifiers>
                <!-- Try multiple formats -->
                <dependencyExtensions>
                    <extension>json</extension>
                    <extension>xml</extension>
                </dependencyExtensions>
            </configuration>
        </execution>
    </executions>
</plugin>
```

The plugin will try each combination of extension and classifier in order for each dependency until it finds an attached SBOM.

### Merging scanner SBOMs

Add the SBOM of a container image or file-system scan (e.g. `syft my-image -o cyclonedx-json > target/image-scan.json`)
with `scanSboms`:

```xml
<configuration>
    <scanSboms>
        <scanSbom>${project.build.directory}/image-scan.json</scanSbom>
    </scanSboms>
</configuration>
```

A jar found by the scan (`pkg:maven/...?type=jar`) is merged with the matching Maven dependency, so it appears once,
keeps its Maven parent and its Maven `dependsOn`, and also stays linked under the image. OS packages such as
`pkg:rpm/...?arch=x86_64&distro=...` are kept as separate components under the image. Links the scanner did not provide
are added under the image, marked `sbomAggregator:inferredDependency=true`, and the image is listed with
`aggregate: unknown` in `compositions` (spec 1.4+).

### Provenance properties

The aggregated SBOM keeps the dependency graph each dependency SBOM declares (`dependencies[].ref -> dependsOn[]`),
hangs every dependency SBOM's `metadata.component` under its Maven parent, and adds these CycloneDX `properties` so a
consumer can trace where a component came from:

| Property | Set on | Meaning |
|----------|--------|---------|
| `sbomAggregator:missingSbom` | Placeholder components | `true`: Maven resolved the dependency but it has no attached SBOM (only with `failOnMissingSbom=false`). A transitive placeholder that no dependency SBOM lists is linked under the nearest ancestor from its `dependencyTrail` that is in the aggregated SBOM (e.g. under `lib-b` for `app -> lib-a -> lib-b -> lib-c`), not under the root. |
| `sbomAggregator:direct` | Missing-SBOM placeholders | `true` when the project declares the dependency itself, `false` when it is transitive. |
| `sbomAggregator:dependencyTrail` | Missing-SBOM placeholders | Maven's dependency trail as `Artifact.getId()` entries (`groupId:artifactId:type[:classifier]:version`) joined by ` -> `, project first, the dependency last, e.g. `com.acme:app:pom:1.0 -> com.acme:lib-b:jar:1.0 -> com.acme:lib-c:jar:1.0`. |
| `sbomAggregator:mavenResolvedVersion` | Components listed by a dependency SBOM | The version Maven actually resolved for this `groupId:artifactId`, when it differs from the version the SBOM lists (version mediation, `dependencyManagement` or BOM imports). |
| `sbomAggregator:versionDivergence` | Same components | `true` whenever `mavenResolvedVersion` is set. The goal also logs one `Version divergence:` warning listing every such component. |
| `sbomAggregator:inferredDependency` | Links not declared by any input | See [Merging scanner SBOMs](#merging-scanner-sboms). |

Versions, bom-refs and `dependsOn` edges are never rewritten: a component the dependency SBOM lists at `1.0` stays
`1.0` with its own edges, and only gains the two divergence properties. Limits of the divergence check:

- Matching uses `groupId:artifactId` only, so artifacts that differ only by classifier share one resolved version.
- Libraries Maven never resolved (for example code shaded into a jar) are never flagged.
- The comparison is exact text, so `1.0` and `1.0.0` count as different.

The project's own SBOM (`projectSbom`) is always treated as the root's BOM. When its `metadata.component` has no
`purl` and either no complete GAV or the project's GAV (for example a hand-written SBOM with only a `name` and a local
`bom-ref`), that component is merged into the root: its local `bom-ref` becomes an alias of the root, its root
`dependencies` entry becomes the root's `dependsOn`, its metadata (description, licenses) is copied, and no extra
project component is emitted. If it declares no root dependencies, its components are linked under the root. A
`metadata.component` with a `purl` or a complete GAV of a *different* project is treated as that project's SBOM: the
component is kept and linked under the root, and the SBOM's components hang under it (for example a purl whose
groupId differs from the project's, as in the `multi-dependency-test` integration test).

Known gaps in the hierarchy:

- Without `projectSbom`, each dependency SBOM's top component is linked directly under the root.
- A transitive missing-SBOM placeholder falls back to the root only when no ancestor from its `dependencyTrail` is in
  the aggregated SBOM (the trail still records the real path). Trail entries are matched by
  `groupId:artifactId:version`, so a classifier-qualified entry such as `g:a:jar:tests:1.0` resolves to the plain
  `g:a@1.0` component as its parent.

### Standards conformance

How the merged SBOM maps onto CycloneDX and SPDX:

- **Matching across files uses the purl, not the `bom-ref`.** In CycloneDX a `bom-ref` is only unique inside one
  document, so the same jar is usually `pkg:maven/...` in the Maven SBOM and a random id in a Syft/Trivy scan.
  Components are matched by a canonical purl: type and qualifier keys are lowercased, namespace, name, version
  and qualifier values are percent-decoded, qualifiers are sorted and empty qualifiers are dropped, and
  `type=jar` is ignored for `pkg:maven` (while `classifier` is kept). Namespace and name are **not** lowercased,
  because Maven coordinates are case-sensitive. Other qualifiers are kept, so `pkg:rpm/...?arch=x86_64` and
  `?arch=aarch64` stay separate components. A component without a purl is matched by its
  `group:name:version`, then by its original `bom-ref`; both indexes cover all input files, so it can merge with
  a component from another SBOM too.
- **Who decides `dependsOn`.** The project's own SBOM and dependency SBOMs (a `pkg:maven` `metadata.component`, or a
  file the plugin resolved for a dependency) are authoritative for the `dependsOn` of every component they have a
  `dependencies` entry for. Scans (`scanSboms`) never are; their edges *into* such a component (`image -> jar`) are
  kept. A component that Maven only references as a child, without its own `dependencies` entry, keeps the scan's
  `dependsOn`, because Maven said nothing about it.
- **Hierarchy for unlinked components.** Components not reachable from the root are linked under their file's
  `metadata.component`; for a dependency SBOM without one, under the dependency it was attached to; only otherwise
  under the project root. Such links are marked `sbomAggregator:inferredDependency=true`, and from spec 1.4 the
  anchoring component is listed in `compositions` as `{"aggregate": "unknown", "dependencies": [...]}`, the
  CycloneDX way to say that its dependency list is not known to be complete.
- **Containment vs. dependency.** Scanners express "the image contains this rpm/jar" as `dependsOn`, and the
  merged CycloneDX output keeps that form (nested `components` would duplicate components already matched by
  purl, and `dependencies` is what tools traverse). In the SPDX output an edge to an inferred component is written
  as `CONTAINS` instead of `DEPENDS_ON`.
- **SPDX 2.3 mapping.** `SPDXRef-DOCUMENT DESCRIBES` the root; nested components and inferred links become
  `CONTAINS`; all other `dependencies` become `DEPENDS_ON`. CycloneDX `compositions` have no SPDX counterpart and
  are dropped.

#### Relation to sbomasm merge strategies

[Understanding sbomasm merge strategies](https://sbom-insights.dev/posts/understanding-sbomasm-merge-strategies/)
describes the flat, hierarchical (`-m`) and assembly strategies of `sbomasm`. The plugin follows the
**hierarchical** strategy for the dependency graph:

- A new root component is built from the project's `groupId:artifactId:version` and becomes
  `metadata.component` of the merged SBOM.
- The primary component (`metadata.component`) of each input SBOM becomes a direct child of the root.
- The original `dependencies` of each input are kept; each SBOM's `bom-ref`s are translated, not rewritten.
- Components that no edge reaches are hung under their own SBOM's primary component (marked
  `sbomAggregator:inferredDependency=true`, see *Hierarchy for unlinked components* above).
- SBOMs that describe the same primary component (for example a Linux and a Windows build) are merged into one
  node whose children are the union of both inputs.
- A dependency shared by several inputs is kept once and referenced by every parent that depends on it.

Deliberate differences from `sbomasm -m`:

1. **By default the hierarchy is expressed with `dependsOn`, not nested `components[]`.** All components are written
   to the top-level `components` list; see *Containment vs. dependency* above for the reason. Set
   `sbomAggregator.componentNesting=nested` to opt in to an `sbomasm -m`-like layout: a component that only one input's
   primary component can reach is written in that primary's `components[]`, while components shared by several
   inputs stay at the top level (so each component is still described once). `dependencies` is identical in both
   modes. Only use `nested` when every consumer of the SBOM reads nested components.
2. **Identity is the purl first.** `sbomasm` matches primary components by name and version; the plugin matches by
   canonical purl, then `group:name:version`, then the original `bom-ref`. An npm `web@1.0` and a Maven
   `com.example:web@1.0` therefore stay separate components.
3. **No duplicate root links.** When the project's own SBOM is an input, the root takes over its children; another
   primary component is linked under the root only when it is not already reachable from it (for example through
   its Maven parent).
4. **Maven's graph is authoritative over scans.** For components a Maven SBOM describes, a scan's `dependsOn` is
   ignored (see *Who decides `dependsOn`* above). For scan inputs this is closer to the augment-style enrichment
   than to keeping every relationship as-is.
5. **No merge-strategy switch.** The plugin always uses this hybrid of hierarchical merging and Maven-authoritative
   enrichment; there is no flat or assembly merge mode. `componentNesting` only changes the layout of the
   `components` list, not the merge.

`SbomMergerHierarchicalConformanceTest` reproduces the article's examples (four e-commerce services; Linux and
Windows builds of one service merged together with a JavaScript UI and a second service sharing `numpy`) and checks
the resulting graph.

### Customizing Output Format

You can control the format and classifier of the generated aggregated SBOM:

```xml
<configuration>
    <outputExtension>xml</outputExtension>
    <outputClassifier>aggregated-sbom</outputClassifier>
    <specVersion>1.6</specVersion>
</configuration>
```

### SPDX output

Set `generateSpdx` to also write the aggregated SBOM as an SPDX 2.3 JSON document,
`<outputDirectory>/<outputName>.spdx.json`, next to the CycloneDX SBOM:

```xml
<configuration>
    <generateSpdx>true</generateSpdx>
    <!-- optional: makes the SPDX document (created, documentNamespace) reproducible -->
    <outputTimestamp>${project.build.outputTimestamp}</outputTimestamp>
</configuration>
```

From the command line: `mvn verify -DsbomAggregator.generateSpdx=true`.

- When `attach=true` the SPDX document is attached with classifier `spdx` and type `json`, so it is installed and
  deployed as `<artifactId>-<version>-spdx.json`.
- With a fixed `outputTimestamp` the output is byte-identical between builds; without one the timestamp of the
  aggregated SBOM is used.
- Components, nesting (`CONTAINS`), dependencies (`DEPENDS_ON`), hashes, licences, purl/CPE references and download
  locations are converted. Vulnerabilities, services and compositions have no SPDX 2.3 equivalent and are not
  represented.
- `outputClassifier=spdx` combined with `outputExtension=json` would clash with the SPDX artifact and is rejected
  when `generateSpdx=true` and `attach=true`.

---

### Diffing SBOMs between versions

The `diff-sboms` goal (default phase `verify`) compares a baseline SBOM, for example the aggregated SBOM of your
previous release, with the current aggregated SBOM. It writes `target/sbom-diff.json` (deterministic, no timestamps)
and `target/sbom-diff.md` (suitable for a pull-request comment) listing added, removed and upgraded/downgraded
components and new/resolved vulnerabilities. Components are matched by their purl without version (falling back to
`group:name`); the root component is ignored.

```xml
<execution>
    <id>sbom-diff</id>
    <goals>
        <goal>diff-sboms</goal>
    </goals>
    <configuration>
        <baseline>${project.basedir}/sbom/previous-release-bom.json</baseline>
        <!-- fail CI when the new SBOM introduces vulnerabilities -->
        <failOnNewVulnerabilities>true</failOnNewVulnerabilities>
    </configuration>
</execution>
```

From the command line: `mvn verify -DsbomAggregator.diff.baseline=old-bom.json -DsbomAggregator.diff.failOnNewVulnerabilities=true`.

The current SBOM is read from `${project.build.directory}/<outputName>.<outputExtension>`, sharing
`sbomAggregator.outputName` and `sbomAggregator.outputExtension` with `aggregate-sboms`. Because the aggregated SBOM
may be written elsewhere, `diff-sboms` does **not** follow a custom `sbomAggregator.outputDirectory`: when you change
the SBOM output directory, set `sbomAggregator.diff.current` explicitly (for example
`-DsbomAggregator.diff.current=${project.build.directory}/sbom/aggregated-bom.json`).

The diff reports themselves are written to `sbomAggregator.diff.outputDirectory` (default
`${project.build.directory}`), which is independent of the directory of the aggregated SBOM.

## Building and Testing

### Prerequisites

Install Maven if not already available:

```bash
# On Debian/Ubuntu
apt-get install maven

# On macOS
brew install maven

# On Termux (Android)
pkg install maven
```

### Build Commands

To compile the plugin and run the integration tests locally:

```bash
mvn clean verify -Prun-its
```

To run quick unit tests only:

```bash
mvn test
```

To install the plugin locally for testing in other projects:

```bash
mvn clean install
```

To build the documentation site (goal reference, examples and API docs) into `target/site`:

```bash
mvn site
```

---

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

Before you start, please read [CONTRIBUTING.md](CONTRIBUTING.md) (build and test
instructions, coding conventions and commit style) and
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

**Security:** please do **not** open public issues for security problems. Report
vulnerabilities privately as described in [SECURITY.md](SECURITY.md) so a fix can
be prepared before disclosure.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add some amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

---

## Roadmap

- [x] Support for transitive dependency SBOM resolution
- [x] Enhanced vulnerability correlation across aggregated components
- [x] SBOM diff reporting between versions (`diff-sboms` goal)
- [x] Support for SPDX format in addition to CycloneDX (`generateSpdx`, SPDX 2.3 JSON)

---

## License

Distributed under the **Apache License 2.0**. See `LICENSE` for more information.

---

## Support

- **Issues**: [GitHub Issues](https://github.com/patropia/sbom-aggregator-maven-plugin/issues)
- **Discussions**: [GitHub Discussions](https://github.com/patropia/sbom-aggregator-maven-plugin/discussions)
