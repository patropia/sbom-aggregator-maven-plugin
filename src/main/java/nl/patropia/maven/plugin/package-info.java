/**
 * Aggregates CycloneDX SBOMs of a project's dependencies in-memory and provides the
 * {@code aggregate-sboms} and {@code diff-sboms} goals of the SBOM Aggregator Maven Plugin.
 *
 * <p>The public entry points are the two mojos
 * ({@link nl.patropia.maven.plugin.AggregateSbomMojo} and
 * {@link nl.patropia.maven.plugin.DiffSbomMojo}) and the helpers
 * {@link nl.patropia.maven.plugin.SbomMerger}, which merges sub-SBOMs into a single
 * hierarchy, and {@link nl.patropia.maven.plugin.SpecValidation}, which checks the
 * requested CycloneDX spec version. The remaining types are package-private
 * implementation details.</p>
 *
 * @since 1.0.0
 */
package nl.patropia.maven.plugin;
