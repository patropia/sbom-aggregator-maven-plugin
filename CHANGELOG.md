# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.6.0] - 2026-12-04

### Added

- Documentation site (`mvn site`) with a goal reference for every goal and parameter, a usage page and examples:
  basic aggregation, multi-module builds, transitive resolution and filtering, merging scanner SBOMs, SPDX output,
  diffing SBOMs between versions, CI fail policies and reproducible builds.
- Full API documentation (Javadoc) in the site, published together with the site to GitHub Pages
  (https://patropia.github.io/sbom-aggregator-maven-plugin/) by the new `Docs` workflow for every release tag; manual
  runs republish an existing release tag only. The README links the site and javadoc.io.
- CI builds the documentation site on JDK 17 and uploads it as an artifact, so broken site pages or Javadoc fail the PR.
- README and usage page explain how the merge relates to the sbomasm hierarchical merge strategy and list the
  deliberate differences; conformance tests reproduce the examples from the sbomasm merge-strategy article.
- Opt-in `sbomAggregator.componentNesting=nested` for `aggregate-sboms`: components reachable from only one input's
  primary component are written in that primary's nested `components[]` (like `sbomasm -m`), shared components stay
  at the top level. The default `flat` output, the `dependencies` graph and the SPDX output are unchanged.

### Changed

- Javadoc is checked strictly (`doclint=all`, warnings fail the build); all public and protected API is documented and
  the generated `HelpMojo` is left out of the API documentation.
- Bumped `jackson-databind` to 2.23.0.

## [1.5.0] - 2026-11-25

### Added

- Integration tests `version-divergence-test` (a `dependencyManagement` override makes Maven resolve a different
  version than a dependency SBOM lists) and `provenance-graph-test` (multi-hop `A -> B -> C`, diamond on `B`, missing
  transitive SBOM) assert the aggregated graph: referential integrity, unique bom-refs, reachability of every
  component from `metadata.component`, and the provenance properties. README documents the provenance properties.
- Version-mediation divergence is flagged: a Maven component listed by a dependency SBOM whose `groupId:artifactId`
  Maven resolved at a different version (mediation, `dependencyManagement`/BOM overrides) gets
  `sbomAggregator:mavenResolvedVersion=<resolved version>` and `sbomAggregator:versionDivergence=true`, and the
  goal logs one warning listing them. Versions, bom-refs and `dependsOn` edges are kept as the sub-SBOM declared
  them. `SbomMerger.merge` has a new overload taking the resolved versions; existing overloads are unchanged.
- Missing-SBOM placeholders now record their Maven provenance: `sbomAggregator:direct=true|false` (whether the
  project declares the dependency itself) and `sbomAggregator:dependencyTrail` (Maven's dependency trail, project
  first, joined by ` -> `). `SbomMerger.MissingDependency` has a new constructor taking `direct` and `trail`; the
  existing three-argument constructor is kept and means "not direct, trail unknown".

### Changed

- A dependency without an SBOM (`failOnMissingSbom=false`) is now wired as a direct child of the root only when it is
  not otherwise reachable. A transitive dependency that an upstream SBOM already lists (e.g. `root -> A -> B -> C`
  with C missing) keeps its real parent instead of also becoming a direct dependency of the project, so the root's
  `dependsOn` in the output may list fewer entries than before.
- Upstream SBOM roots are wired to the root with a single reachability pass instead of one per upstream SBOM.

### Fixed

- A `projectSbom` whose `metadata.component` has no `bom-ref` or `purl` (a hand-written SBOM) is now recognised as
  the project itself: it no longer appears as an extra component, its root `dependencies` become the root's
  `dependsOn`, and its metadata is merged into the root. A project SBOM naming a different project by purl or GAV is
  treated as that project's SBOM.
- A transitive missing-SBOM placeholder that no dependency SBOM lists is now linked under the nearest ancestor from
  its Maven dependency trail that is present in the aggregated SBOM, instead of directly under the root. The root is
  only used when no trail ancestor is present.
- A missing dependency that another input already describes as a component now carries the
  `sbomAggregator:missingSbom=true` property; previously only newly created placeholders were marked.
- A dependency the project declares directly and that has no SBOM stays a direct child of the root even when another
  SBOM also lists it (`root -> [A, D]` with `A -> D`, instead of only `root -> A -> D`). As in 1.4.0, the root's
  `dependsOn` lists such declared dependencies.

## [1.4.0] - 2026-11-24

### Added

- New `scanSboms` parameter (`sbomAggregator.scanSboms`) to merge scanner SBOMs (Syft, Trivy, ...) of a container image,
  file system or jar into the aggregated SBOM. Scan inputs are never authoritative for a component's `dependsOn`, even
  when the scan's top component has a `pkg:maven` purl (e.g. a scan of a single jar). A configured scan file that is
  missing or invalid fails the build. `SbomMerger.merge(...)` has a new overload taking the scan BOMs separately.

### Changed

- **Breaking:** the default `specVersion` (`sbomAggregator.specVersion`) is now `1.7` instead of `1.5`, matching
  the default of the CycloneDX Maven plugin. Migration: set `<specVersion>1.5</specVersion>` (or
  `-DsbomAggregator.specVersion=1.5`) to keep the previous output.
- A dependency SBOM without a usable `metadata.component` is now anchored under the dependency it was attached to
  (instead of the project root) and counts as a Maven SBOM for `dependsOn`. `SbomMerger.merge(...)` has a new
  overload taking the owner purl of each input.
- SPDX output: a dependency edge to a component marked `sbomAggregator:inferredDependency=true` is now written as
  `CONTAINS` instead of `DEPENDS_ON`, since it records containment found by a scanner.
- README: new "Standards conformance" section (purl matching, `dependsOn` authority, compositions, SPDX mapping).
- Components of an input SBOM that cannot be reached from the root (typical for Syft/Trivy scans with empty or
  partial `dependencies`) are now linked under that SBOM's `metadata.component` (or under the root when the SBOM
  has none) instead of being left orphaned. Only orphans without a parent among the other orphans get a direct link,
  so existing levels (e.g. `busybox -> jar`) are kept. Each linked component carries the property
  `sbomAggregator:inferredDependency=true`, and from spec 1.4 the anchoring component is listed in the
  `aggregate: unknown` composition. The project's own SBOM is not changed this way.
- When the project's own SBOM is merged together with other SBOMs, every upstream `metadata.component` that is not
  reachable through the project's own dependencies is now also a direct dependency of the root (previously such a
  scan was unreachable).
- When a component is described both by a Maven SBOM (an input whose `metadata.component` has a `pkg:maven` purl,
  or the project's own SBOM) and by a scan, its `dependsOn` now comes from the Maven SBOM only; the scan's
  outgoing edges for that component are ignored. The scan's edges into the component and its Maven parent are
  kept. Components only reachable through an ignored edge are linked under the scan's `metadata.component` and
  flagged as inferred.

### Fixed

- Components are now matched on a canonical purl key (lowercased type, consistent percent-encoding, sorted
  qualifiers, Maven `type=jar` ignored while `classifier` is kept), so a jar found by a scanner such as Syft or
  Trivy (`pkg:maven/...?type=jar`, no `group`) merges with the Maven dependency component instead of being
  duplicated. A missing `group` is derived from the Maven purl namespace. rpm/deb arch and distro variants stay
  separate.

## [1.3.0] - 2026-11-23

### Added
- New `diff-sboms` goal (default phase `verify`): compares a baseline SBOM with the current (aggregated) SBOM and
  writes deterministic `sbom-diff.json` / `sbom-diff.md` reports of added, removed, upgraded/downgraded components
  and new/resolved vulnerabilities. `sbomAggregator.diff.failOnNewVulnerabilities=true` fails the build on new
  vulnerabilities. Markdown output escapes untrusted SBOM values.
  When `sbomAggregator.diff.current` is not set, the current SBOM defaults to
  `${project.build.directory}/<outputName>.<outputExtension>`, so custom output names and XML output work.
- Internal SPDX 2.3 JSON converter (`SpdxConverter`) mapping CycloneDX components, nesting, dependencies, hashes,
  licences, purl/CPE references and download locations to SPDX packages and relationships, with reproducible output
  for a fixed timestamp (groundwork for SPDX output of `aggregate-sboms`).
- `jackson-databind` is now a declared (direct) dependency instead of arriving transitively via cyclonedx-core-java.
- SPDX output for `aggregate-sboms`: `generateSpdx=true` (`-DsbomAggregator.generateSpdx=true`) also writes
  `<outputName>.spdx.json` (SPDX 2.3 JSON) and, when `attach=true`, attaches it with classifier `spdx`. The document
  is reproducible when `outputTimestamp` is set. `outputClassifier=spdx` with JSON output is rejected when SPDX is
  attached, because the two artifacts would clash.
- README documents that `diff-sboms` reads the current SBOM from `${project.build.directory}` and does not follow a
  custom `sbomAggregator.outputDirectory`; set `sbomAggregator.diff.current` in that case.

### Fixed
- SPDX conversion brackets compound licence expressions when a component has several licences, so
  `MIT OR Apache-2.0` plus `BSD-3-Clause` becomes `(MIT OR Apache-2.0) AND BSD-3-Clause` instead of changing meaning.
- SPDX `documentNamespace` now also hashes the generated package payload (id, name, version, supplier, checksums,
  licences) and relationships, so two documents that share a name and timestamp but differ in content get distinct
  namespaces (output stays reproducible for the same BOM).
- Distinct licence names that sanitise to the same `LicenseRef-*` id (e.g. `MIT License` / `MIT/License`) now get
  their own ids (`-2`, `-3`, …) instead of silently sharing the first name's extracted licence text.

## [1.2.0] - 2026-11-23

### Added
- Vulnerability correlation: the `vulnerabilities` sections of all input SBOMs are merged into the aggregated BOM
  (spec 1.4+). Entries with the same id and source are de-duplicated with their `affects` lists unioned, `affects`
  refs are rewritten to the final (collision-safe) component bom-refs, and refs to unknown components are dropped.
  Output is sorted for reproducible builds. Disable with `includeVulnerabilities=false`
  (`-DsbomAggregator.includeVulnerabilities=false`).

### Changed
- Minimum Java version lowered from 17 to 11: the plugin is now compiled to Java 11 bytecode
  (`maven.compiler.release=11`) and the enforcer rule requires Java `[11,)`.
- CI now builds and tests on JDK 11, 17 and 21.
- Test dependency moved from JUnit 6.1.3 back to JUnit 5.14.x, because JUnit 6 requires Java 17.
- Build dependency `maven.version` bumped from 3.9.6 to 3.9.16 (PR #30).

### Fixed
- Build no longer fails after the post-release bump to the next `-SNAPSHOT`: the release-hygiene tests now accept
  README and issue-template examples that reference the latest published release (from CHANGELOG.md) while on a
  development snapshot. Release builds still require the examples to match the version being released.

## [1.1.0] - 2026-11-22

> **Versioning note:** this release contains one breaking change (the
> `sbomAggregator.*` property prefix below) but is deliberately published as a
> minor version. 1.0.0 was tagged in git but never published to Maven Central,
> so no Central consumer can be affected. From 1.1.0 onwards, breaking changes
> will bump the major version as Semantic Versioning requires.

### Changed (BREAKING)
- Command-line user properties are now required to use the `sbomAggregator.*` prefix. Bare `-D` property names such as `-DspecVersion=...` or `-DprojectSbom=...` are no longer honoured by the plugin.
  - **Migration:** prefix every command-line property, e.g. `-DspecVersion=1.6` becomes `-DsbomAggregator.specVersion=1.6` and `-DprojectSbom=...` becomes `-DsbomAggregator.projectSbom=...`. Values configured in the plugin's `<configuration>` block are unaffected.

### Added
- New transitive-resolution options: `includeTransitive`, `includeScopes`, and `excludes`.
- Configuration parameters: `attach`, `skip`, `outputName`, and `outputTimestamp`.
- **Reproducible builds:** `outputTimestamp` accepts an ISO-8601 instant or epoch seconds (typically
  `${project.build.outputTimestamp}`). When it is set, the aggregated SBOM uses that fixed `metadata.timestamp` and a
  name-based `urn:uuid` `serialNumber`, so two builds of the same inputs produce byte-identical SBOMs.
- **Input hardening:** new `maxSbomSize` (default `50MB`, accepts `KB`/`MB`/`GB`, `0` = unlimited) rejects oversized
  input SBOMs before they are parsed, and input format is now detected from the file content instead of the file
  extension. Parse failures report only the file and the parser exception class, never the file contents.
- **Input validation:** new `failOnInvalidSbom` (default `true`). When `false`, a dependency SBOM that is not valid
  CycloneDX JSON/XML or exceeds `maxSbomSize` is reported as missing and gets a placeholder component instead of
  failing the build. An invalid project SBOM always fails the build.
- **Output validation:** new `validateOutput` (default `true`) validates the generated SBOM against the bundled
  CycloneDX JSON/XML schema of the configured `specVersion` before the file is written; on failure the build fails
  and no output file is produced. Validation is offline and can be disabled with
  `-DsbomAggregator.validateOutput=false`. Only the first schema problem is shown in the error message (the message can
  quote values from the generated SBOM); with `-X` every problem is logged at debug level.
- **Aggregated document metadata:** the aggregated SBOM now carries a `urn:uuid` `serialNumber` (deterministic when
  `outputTimestamp` is set), a `metadata.timestamp` and a `metadata.tools` entry for this plugin
  (`tools.components` for spec 1.5+, the legacy `tools[]` array for 1.3/1.4).
- **Merged content:** `services` from input SBOMs are merged (bom-ref/GAV de-duplication with collision-safe ref
  renaming); `compositions` are emitted for spec >= 1.4 (`unknown` for placeholders, `incomplete` for the root);
  the root `metadata.component` is enriched from the project's own SBOM (description, licenses, supplier, hashes,
  external references) and metadata licenses/supplier/manufacturer are carried over. Placeholder components carry
  the property `sbomAggregator:missingSbom=true`.
- Integration test `transitive-test` verifying transitive SBOM resolution, scope filtering and excludes.
- Integration test `transitive-disabled-test` verifying the default `includeTransitive=false` behaviour.
- Integration test `invalid-sbom-test` verifying that an invalid dependency SBOM fails the build without writing an
  output file and without leaking the file contents into the build log.
- Integration test `reproducible-test` verifying that two runs with the same `outputTimestamp` produce the same
  `serialNumber`, `metadata.timestamp` and component order.

### Changed
- `failOnMissingSbom` is now evaluated after the input SBOMs are parsed, so a dependency SBOM that was downgraded to
  missing by `failOnInvalidSbom=false` also fails the build when `failOnMissingSbom=true`.

### Fixed
- **Purls:** Maven purls are now built by a dedicated helper that percent-encodes namespace, name, version and
  qualifier values and orders `classifier`/`type` qualifiers alphabetically, as the purl specification requires.

### Other changes
- Publishing moved from OSSRH/Nexus staging to the Sonatype Central Portal
  (`central-publishing-maven-plugin`); release secrets are now
  `CENTRAL_TOKEN_USERNAME`/`CENTRAL_TOKEN_PASSWORD`.
- Build now requires Maven >= 3.6.3 and Java >= 17 (enforced by
  `maven-enforcer-plugin`); the compiler uses `maven.compiler.release=17`,
  so builds on older toolchains fail fast instead of half-working.
- The obsolete `org.eclipse.aether:aether-api:1.1.0` dependency was replaced by
  `org.apache.maven.resolver:maven-resolver-api` 1.9.27 (`provided` scope). The
  `org.eclipse.aether.*` package names are unchanged, so no plugin configuration
  or user-facing behaviour is affected. The 2.x resolver line is intentionally not
  used because it targets Maven 4.
- Build plugin bumps: `maven-plugin-plugin` and `maven-plugin-annotations` 3.15.2,
  `maven-invoker-plugin` 3.9.1, `central-publishing-maven-plugin` 0.8.0.
- CI now builds and runs the integration tests on Java 17 and Java 21. CodeQL
  code scanning (weekly plus on every push/PR) and Dependabot updates for Maven
  dependencies and GitHub Actions were added.
- SCM metadata moved to `scm:git:https://…` for the connection and a valid
  `scm:git:ssh://git@github.com/…` developer connection, and `<issueManagement>`
  was added so IDEs and the Central Portal can link to the issue tracker.
- Added `SECURITY.md` (private vulnerability reporting through GitHub security
  advisories) and `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1).
- Release workflow hardening: `softprops/action-gh-release@v2`, a `concurrency`
  group that never cancels an in-flight release, Maven batch mode (`-B -ntp`),
  `permissions: contents: write` only, the tag version passed to `versions:set`
  through an environment variable instead of being interpolated into the shell
  command, and exactly one build/deploy/release sequence.
- New `ReleaseHygieneTest` unit tests pin the items above (dependency scopes,
  resolver coordinates, SCM URLs, CI matrix, CodeQL/Dependabot configuration,
  community files and a single deploy/release step) so they cannot silently
  regress.

### Dependencies
- Test dependencies: JUnit Jupiter 5.10.2 → 6.1.3, JaCoCo 0.8.12 → 0.8.16.
- Build plugins: compiler 3.16.0, surefire 3.6.1, jar 3.5.1, source 3.4.0,
  javadoc 3.12.0, invoker 3.10.1, gpg 3.2.8, enforcer 3.7.0,
  plugin-tools 3.16.0 and central-publishing 0.12.0.
- Maven Resolver stays on 1.9.27 and the Maven API on 3.9.6 so that the plugin
  keeps matching the API that Maven 3.9 provides at runtime; Dependabot now
  ignores resolver major updates and Maven API minor/major updates.

## [1.0.0] - 2026-10-14

### Added
- Initial release of SBOM Aggregator Maven Plugin
- In-memory SBOM merging using CycloneDX Core Java library (v13.2.0)
- Hierarchical dependency tree construction with root component metadata
- Missing SBOM detection with fallback component generation
- Support for CycloneDX spec versions 1.3, 1.4, 1.5, 1.6, and 1.7
- Support for both JSON and XML input and output formats
- Multiple classifier support for resolving dependent SBOMs (`dependencyClassifiers`)
- Multiple extension support for resolving dependent SBOMs (`dependencyExtensions`)
- Configurable output format and classifier (`outputExtension`, `outputClassifier`)
- Configurable `failOnMissingSbom` option for strict builds
- Comprehensive integration test suite:
  - Simple aggregation scenarios
  - Multi-dependency projects with missing SBOMs
  - Multi-classifier resolution testing
  - XML format support
  - Different spec versions
  - Build failure on missing SBOMs
- Unit tests with high code coverage
- CI/CD pipeline with GitHub Actions for automated testing
- Maven Central deployment configuration with GPG signing
- Automated release workflow via GitHub Actions

### Features
- **Automatic SBOM Resolution**: Resolves and aggregates SBOMs from all Maven dependencies using configurable classifiers and extensions
- **Fallback Components**: Creates placeholder components for dependencies without SBOMs to maintain complete supply chain visibility
- **Flexible Configuration**: Supports multiple spec versions, output formats, and dependency resolution strategies
- **Build Integration**: Seamlessly integrates into Maven build lifecycle (typically `verify` phase)
- **Optimized Logging**: Clean, concise build output with debug-level details available when needed
- **Multi-Repository Support**: Designed for large multi-repository software projects with cross-repo SBOM aggregation

### Configuration Parameters
- `projectSbom`: Path to base project SBOM
- `outputDirectory`: Directory for aggregated SBOM output
- `dependencyClassifiers`: List of classifiers to try when resolving dependency SBOMs
- `dependencyExtensions`: List of extensions to try when resolving dependency SBOMs
- `outputClassifier`: Classifier for the output aggregated SBOM
- `outputExtension`: Format for the output aggregated SBOM (json/xml)
- `specVersion`: Target CycloneDX specification version
- `failOnMissingSbom`: Whether to fail build on missing dependency SBOMs

### Documentation
- Complete README with usage examples and quick start guide
- Detailed configuration parameter documentation
- Integration examples for upstream projects
- Dependency resolution configuration examples
- Output format customization examples
- Release process documentation
- Contributing guidelines
- Apache 2.0 license

### Technical Details
- Requires Java 17 or higher
- Requires Maven 3.9.x or higher
- Uses Eclipse Aether for artifact resolution
- Powered by CycloneDX Core Java library for SBOM parsing and generation

[Unreleased]: https://github.com/patropia/sbom-aggregator-maven-plugin/compare/v1.6.0...HEAD
[1.6.0]: https://github.com/patropia/sbom-aggregator-maven-plugin/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/patropia/sbom-aggregator-maven-plugin/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/patropia/sbom-aggregator-maven-plugin/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/patropia/sbom-aggregator-maven-plugin/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/patropia/sbom-aggregator-maven-plugin/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/patropia/sbom-aggregator-maven-plugin/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/patropia/sbom-aggregator-maven-plugin/releases/tag/v1.0.0
