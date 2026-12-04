/*
 * Copyright 2026 Patrick Schulenberg
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package nl.patropia.maven.plugin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.maven.artifact.DefaultArtifact;
import org.apache.maven.artifact.handler.DefaultArtifactHandler;
import org.apache.maven.artifact.versioning.VersionRange;
import org.apache.maven.plugin.MojoExecutionException;
import org.apache.maven.project.MavenProject;
import org.apache.maven.project.MavenProjectHelper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Exercises {@link AggregateSbomMojo#execute()} with a stub {@link MavenProjectHelper}: the
 * configuration guards, the output file naming and the attach behaviour (including attach failures).
 */
class AggregateSbomMojoAttachTest {

    @Test
    void attachesAggregatedSbomWithClassifierAndExtension(@TempDir Path tempDir) throws Exception {
        RecordingProjectHelper helper = new RecordingProjectHelper();
        AggregateSbomMojo mojo = newMojo(tempDir, helper);

        mojo.execute();

        assertEquals(1, helper.calls.size(), "the aggregated SBOM must be attached once");
        assertEquals("json", helper.calls.get(0).type);
        assertEquals("cyclonedx", helper.calls.get(0).classifier);
        assertEquals("aggregated-bom.json", helper.files.get(0).getName());
        assertTrue(helper.files.get(0).exists(), "the attached file must exist on disk");
        assertEquals(helper.project, projectOf(mojo), "the project must be passed to the helper");
    }

    @Test
    void writesAndAttachesSpdxWhenEnabled(@TempDir Path tempDir) throws Exception {
        RecordingProjectHelper helper = new RecordingProjectHelper();
        AggregateSbomMojo mojo = newMojo(tempDir, helper);
        mojo.setGenerateSpdx(true);

        mojo.execute();

        assertEquals(2, helper.calls.size(), "CycloneDX and SPDX documents must both be attached");
        assertEquals("cyclonedx", helper.calls.get(0).classifier);
        assertEquals("json", helper.calls.get(1).type);
        assertEquals("spdx", helper.calls.get(1).classifier);
        assertEquals("aggregated-bom.spdx.json", helper.files.get(1).getName());
        Path spdx = tempDir.resolve("aggregated-bom.spdx.json");
        assertTrue(Files.exists(spdx));
        JsonNode doc = new ObjectMapper().readTree(spdx.toFile());
        assertEquals("SPDX-2.3", doc.path("spdxVersion").asText());
        assertTrue(Files.exists(tempDir.resolve("aggregated-bom.json")), "the CycloneDX output is still written");
    }

    @Test
    void writesSpdxWithoutAttachingWhenAttachIsDisabled(@TempDir Path tempDir) throws Exception {
        RecordingProjectHelper helper = new RecordingProjectHelper();
        AggregateSbomMojo mojo = newMojo(tempDir, helper);
        mojo.setGenerateSpdx(true);
        mojo.setAttach(false);

        mojo.execute();

        assertTrue(helper.calls.isEmpty());
        assertTrue(Files.exists(tempDir.resolve("aggregated-bom.spdx.json")));
    }

    @Test
    void doesNotWriteSpdxByDefault(@TempDir Path tempDir) throws Exception {
        RecordingProjectHelper helper = new RecordingProjectHelper();
        AggregateSbomMojo mojo = newMojo(tempDir, helper);

        mojo.execute();

        assertEquals(1, helper.calls.size());
        try (java.util.stream.Stream<Path> files = Files.list(tempDir)) {
            assertTrue(files.noneMatch(p -> p.getFileName().toString().endsWith(".spdx.json")),
                    "no SPDX document must be written unless generateSpdx=true");
        }
    }

    @Test
    void spdxFileFollowsOutputName(@TempDir Path tempDir) throws Exception {
        RecordingProjectHelper helper = new RecordingProjectHelper();
        AggregateSbomMojo mojo = newMojo(tempDir, helper);
        mojo.setGenerateSpdx(true);
        mojo.setOutputName("my-sbom");

        mojo.execute();

        assertTrue(Files.exists(tempDir.resolve("my-sbom.spdx.json")));
        assertEquals("my-sbom.spdx.json", helper.files.get(1).getName());
    }

    @Test
    void spdxIsReproducibleWithFixedOutputTimestamp(@TempDir Path tempDir) throws Exception {
        Path a = Files.createDirectories(tempDir.resolve("a"));
        Path b = Files.createDirectories(tempDir.resolve("b"));
        for (Path dir : List.of(a, b)) {
            AggregateSbomMojo mojo = newMojo(dir, new RecordingProjectHelper());
            mojo.setGenerateSpdx(true);
            mojo.setOutputTimestamp("2024-01-01T00:00:00Z");
            mojo.execute();
        }
        byte[] first = Files.readAllBytes(a.resolve("aggregated-bom.spdx.json"));
        byte[] second = Files.readAllBytes(b.resolve("aggregated-bom.spdx.json"));
        assertArrayEquals(first, second, "SPDX output must be byte-identical for a fixed outputTimestamp");
        JsonNode doc = new ObjectMapper().readTree(first);
        assertTrue(doc.path("creationInfo").path("created").asText().startsWith("2024-01-01T00:00:00"),
                "created must come from outputTimestamp: " + doc.path("creationInfo"));
    }

    @Test
    void failsWithoutProjectHelperWhenAttachingSpdx(@TempDir Path tempDir) throws Exception {
        AggregateSbomMojo mojo = newMojo(tempDir, null);
        mojo.setGenerateSpdx(true);

        MojoExecutionException error = assertThrows(MojoExecutionException.class, mojo::execute);
        assertTrue(error.getMessage().contains("projectHelper"), error.getMessage());
    }

    @Test
    void rejectsOutputClassifierClashingWithSpdx(@TempDir Path tempDir) throws Exception {
        RecordingProjectHelper helper = new RecordingProjectHelper();
        AggregateSbomMojo mojo = newMojo(tempDir, helper);
        mojo.setGenerateSpdx(true);
        mojo.setOutputClassifier(" spdx ");

        MojoExecutionException error = assertThrows(MojoExecutionException.class, mojo::execute);
        assertTrue(error.getMessage().contains("outputClassifier"), error.getMessage());
        assertTrue(error.getMessage().contains("generateSpdx"), error.getMessage());
        assertTrue(helper.calls.isEmpty());
        assertFalse(Files.exists(tempDir.resolve("aggregated-bom.json")),
                "an invalid configuration must fail before anything is written");
    }

    @Test
    void allowsSpdxClassifierForXmlOutput(@TempDir Path tempDir) throws Exception {
        RecordingProjectHelper helper = new RecordingProjectHelper();
        AggregateSbomMojo mojo = newMojo(tempDir, helper);
        mojo.setGenerateSpdx(true);
        mojo.setOutputExtension("xml");
        mojo.setOutputClassifier("spdx");

        mojo.execute();

        assertEquals(2, helper.calls.size());
        assertEquals("xml", helper.calls.get(0).type);
        assertEquals("json", helper.calls.get(1).type);
    }

    @Test
    void doesNotAttachWhenAttachIsDisabled(@TempDir Path tempDir) throws Exception {
        RecordingProjectHelper helper = new RecordingProjectHelper();
        AggregateSbomMojo mojo = newMojo(tempDir, helper);
        mojo.setAttach(false);

        mojo.execute();

        assertTrue(helper.calls.isEmpty(), "nothing must be attached when attach=false");
        assertTrue(Files.exists(tempDir.resolve("aggregated-bom.json")),
                "the SBOM file is still written when attaching is disabled");
    }

    @Test
    void rejectsBlankOutputClassifierWhenAttaching(@TempDir Path tempDir) throws Exception {
        RecordingProjectHelper helper = new RecordingProjectHelper();
        AggregateSbomMojo mojo = newMojo(tempDir, helper);
        mojo.setOutputClassifier("   ");

        MojoExecutionException error = assertThrows(MojoExecutionException.class, mojo::execute);
        assertTrue(error.getMessage().contains("outputClassifier"),
                "message should name the setting: " + error.getMessage());
        assertTrue(helper.calls.isEmpty());
        assertFalse(Files.exists(tempDir.resolve("aggregated-bom.json")),
                "an invalid configuration must fail before anything is written");
    }

    @Test
    void rejectsNullOutputClassifierWhenAttaching(@TempDir Path tempDir) throws Exception {
        AggregateSbomMojo mojo = newMojo(tempDir, new RecordingProjectHelper());
        mojo.setOutputClassifier(null);

        assertThrows(MojoExecutionException.class, mojo::execute);
    }

    @Test
    void allowsBlankOutputClassifierWhenNotAttaching(@TempDir Path tempDir) throws Exception {
        RecordingProjectHelper helper = new RecordingProjectHelper();
        AggregateSbomMojo mojo = newMojo(tempDir, helper);
        mojo.setAttach(false);
        mojo.setOutputClassifier("  ");

        mojo.execute();

        assertTrue(helper.calls.isEmpty());
        assertTrue(Files.exists(tempDir.resolve("aggregated-bom.json")));
    }

    @Test
    void trimsOutputClassifier(@TempDir Path tempDir) throws Exception {
        RecordingProjectHelper helper = new RecordingProjectHelper();
        AggregateSbomMojo mojo = newMojo(tempDir, helper);
        mojo.setOutputClassifier("  cyclonedx-aggregated  ");

        mojo.execute();

        assertEquals("cyclonedx-aggregated", helper.calls.get(0).classifier);
    }

    @Test
    void attachFailureFailsTheBuild(@TempDir Path tempDir) throws Exception {
        RecordingProjectHelper helper = new RecordingProjectHelper();
        helper.failOnAttach = true;
        AggregateSbomMojo mojo = newMojo(tempDir, helper);

        MojoExecutionException error = assertThrows(MojoExecutionException.class, mojo::execute);
        assertTrue(error.getMessage().contains("attach"),
                "the message should explain that attaching failed: " + error.getMessage());
        assertTrue(error.getCause() instanceof IllegalStateException,
                "the original failure must be preserved as the cause");
    }

    @Test
    void warnsButStillAttachesWhenAClassifierClashExists(@TempDir Path tempDir) throws Exception {
        RecordingProjectHelper helper = new RecordingProjectHelper();
        AggregateSbomMojo mojo = newMojo(tempDir, helper);
        MavenProject project = projectOf(mojo);
        project.addAttachedArtifact(
                new DefaultArtifact(
                        "com.acme",
                        "root",
                        VersionRange.createFromVersion("1.0.0"),
                        "compile",
                        "json",
                        "cyclonedx",
                        new DefaultArtifactHandler("json")
                ));

        mojo.execute();

        assertEquals(1, helper.calls.size(), "a clash only produces a warning, it must not stop the attach");
        assertEquals("cyclonedx", helper.calls.get(0).classifier);
    }

    @Test
    void usesOutputNameForTheWrittenFile(@TempDir Path tempDir) throws Exception {
        RecordingProjectHelper helper = new RecordingProjectHelper();
        AggregateSbomMojo mojo = newMojo(tempDir, helper);
        mojo.setOutputName("my-sbom");

        mojo.execute();

        assertTrue(Files.exists(tempDir.resolve("my-sbom.json")));
        assertEquals("my-sbom.json", helper.files.get(0).getName());
    }

    @Test
    void normalisesOutputExtensionAndFileName(@TempDir Path tempDir) throws Exception {
        RecordingProjectHelper helper = new RecordingProjectHelper();
        AggregateSbomMojo mojo = newMojo(tempDir, helper);
        mojo.setOutputExtension(" XML ");

        mojo.execute();

        assertTrue(Files.exists(tempDir.resolve("aggregated-bom.xml")),
                "the extension must be lower-cased in the file name");
        assertEquals("xml", helper.calls.get(0).type);
    }

    @Test
    void rejectsOutputNameThatEscapesTheOutputDirectory(@TempDir Path tempDir) throws Exception {
        for (String invalid : new String[] {"../evil", "sub/dir/bom", "sub\\dir\\bom", "  ", "..", "a..b"}) {
            AggregateSbomMojo mojo = newMojo(tempDir, new RecordingProjectHelper());
            mojo.setOutputName(invalid);
            assertThrows(MojoExecutionException.class, mojo::execute,
                    "outputName '" + invalid + "' must be rejected");
        }
    }

    @Test
    void rejectsUnsupportedSpecVersionAndExtension(@TempDir Path tempDir) throws Exception {
        AggregateSbomMojo badSpec = newMojo(tempDir, new RecordingProjectHelper());
        badSpec.setSpecVersion("1.2");
        assertThrows(MojoExecutionException.class, badSpec::execute);

        AggregateSbomMojo badExtension = newMojo(tempDir, new RecordingProjectHelper());
        badExtension.setOutputExtension("yaml");
        assertThrows(MojoExecutionException.class, badExtension::execute);

        AggregateSbomMojo nullExtension = newMojo(tempDir, new RecordingProjectHelper());
        nullExtension.setOutputExtension(null);
        assertThrows(MojoExecutionException.class, nullExtension::execute);
    }

    @Test
    void skipsExecutionWithoutWritingOrAttaching(@TempDir Path tempDir) throws Exception {
        RecordingProjectHelper helper = new RecordingProjectHelper();
        AggregateSbomMojo mojo = newMojo(tempDir, helper);
        mojo.setSkip(true);
        mojo.setOutputName("../not-even-validated");

        mojo.execute();

        assertTrue(helper.calls.isEmpty(), "skip must short-circuit the attach step");
        try (var files = Files.list(tempDir)) {
            assertTrue(files.findAny().isEmpty(), "skip must not write any file");
        }
    }

    @Test
    void failsWhenProjectHelperIsMissing(@TempDir Path tempDir) throws Exception {
        AggregateSbomMojo mojo = newMojo(tempDir, null);

        MojoExecutionException error = assertThrows(MojoExecutionException.class, mojo::execute);
        assertTrue(error.getMessage().toLowerCase().contains("projecthelper")
                        || error.getMessage().toLowerCase().contains("project helper"),
                "the message should explain that the project helper is missing: " + error.getMessage());
    }

    @Test
    void validateConfigurationTrimsAndLowerCasesSettings(@TempDir Path tempDir) throws Exception {
        AggregateSbomMojo mojo = newMojo(tempDir, new RecordingProjectHelper());
        mojo.setSpecVersion(" 1.6 ");
        mojo.setOutputExtension(" JSON ");
        mojo.setOutputName("  my-bom  ");
        mojo.setOutputClassifier("  my-classifier  ");

        mojo.validateConfiguration();

        assertEquals("1.6", field(mojo, "specVersion"));
        assertEquals("json", field(mojo, "outputExtension"));
        assertEquals("my-bom", field(mojo, "outputName"));
        assertEquals("my-classifier", field(mojo, "outputClassifier"));
    }

    @Test
    void validateConfigurationRejectsBlankOutputName(@TempDir Path tempDir) throws Exception {
        AggregateSbomMojo mojo = newMojo(tempDir, new RecordingProjectHelper());
        mojo.setOutputName(null);
        assertThrows(MojoExecutionException.class, mojo::validateConfiguration);

        mojo.setOutputName("   ");
        assertThrows(MojoExecutionException.class, mojo::validateConfiguration);
    }

    @Test
    void validateConfigurationAcceptsDefaultClassifier(@TempDir Path tempDir) throws Exception {
        AggregateSbomMojo mojo = newMojo(tempDir, new RecordingProjectHelper());
        mojo.validateConfiguration();
        assertEquals("cyclonedx", field(mojo, "outputClassifier"));
    }

    @Test
    void rejectsMalformedMaxSbomSize(@TempDir Path tempDir) throws Exception {
        AggregateSbomMojo mojo = newMojo(tempDir, new RecordingProjectHelper());
        mojo.setMaxSbomSize("10XB");
        MojoExecutionException error = assertThrows(MojoExecutionException.class, mojo::execute);
        assertTrue(error.getMessage().contains("maxSbomSize"), error.getMessage());
    }

    @Test
    void invalidProjectSbomAlwaysFailsWithoutLeakingContent(@TempDir Path tempDir) throws Exception {
        Path bad = tempDir.resolve("bad-bom.json");
        Files.writeString(bad, "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",[SECRET-TOKEN-123");
        AggregateSbomMojo mojo = newMojo(tempDir, new RecordingProjectHelper());
        mojo.setProjectSbom(bad.toFile());
        mojo.setFailOnInvalidSbom(false);
        MojoExecutionException error = assertThrows(MojoExecutionException.class, mojo::execute);
        assertFalse(error.getMessage().contains("SECRET-TOKEN-123"), error.getMessage());
    }

    // ------------------------------------------------------------------ invalid dependency SBOM

    private static final String SECRET = "SECRET-TOKEN-123";

    /** Mojo whose project has one compile dependency com.x:dep:2.0 that resolves to a corrupt SBOM. */
    private static AggregateSbomMojo mojoWithCorruptDependencySbom(Path dir) throws Exception {
        Path corrupt = dir.resolve("dep.json");
        Files.writeString(corrupt, "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",[" + SECRET);
        AggregateSbomMojo mojo = newMojo(dir, new RecordingProjectHelper());
        org.apache.maven.model.Dependency dependency = new org.apache.maven.model.Dependency();
        dependency.setGroupId("com.x");
        dependency.setArtifactId("dep");
        dependency.setVersion("2.0");
        dependency.setScope("compile");
        projectOf(mojo).getModel().addDependency(dependency);

        org.eclipse.aether.RepositorySystem repo = (org.eclipse.aether.RepositorySystem) java.lang.reflect.Proxy
                .newProxyInstance(AggregateSbomMojoAttachTest.class.getClassLoader(),
                        new Class<?>[] {org.eclipse.aether.RepositorySystem.class}, (proxy, method, args) -> {
                            if (!"resolveArtifact".equals(method.getName())) {
                                throw new UnsupportedOperationException(method.getName());
                            }
                            org.eclipse.aether.resolution.ArtifactRequest request =
                                    (org.eclipse.aether.resolution.ArtifactRequest) args[1];
                            org.eclipse.aether.resolution.ArtifactResult result =
                                    new org.eclipse.aether.resolution.ArtifactResult(request);
                            org.eclipse.aether.artifact.Artifact artifact = request.getArtifact();
                            if ("json".equals(artifact.getExtension())) {
                                artifact = artifact.setFile(corrupt.toFile());
                            }
                            result.setArtifact(artifact);
                            return result;
                        });
        set(mojo, "repoSystem", repo);
        return mojo;
    }

    @Test
    void invalidDependencySbomFailsWhenFlagIsTrue(@TempDir Path tempDir) throws Exception {
        AggregateSbomMojo mojo = mojoWithCorruptDependencySbom(tempDir);
        mojo.setFailOnInvalidSbom(true);
        MojoExecutionException error = assertThrows(MojoExecutionException.class, mojo::execute);
        assertTrue(error.getMessage().contains("dep.json"), error.getMessage());
        for (Throwable t = error; t != null; t = t.getCause()) {
            assertFalse(String.valueOf(t.getMessage()).contains(SECRET), "leaked content: " + t.getMessage());
        }
        assertFalse(Files.exists(tempDir.resolve("aggregated-bom.json")));
    }

    @Test
    void invalidDependencySbomBecomesPlaceholderWhenFlagIsFalse(@TempDir Path tempDir) throws Exception {
        AggregateSbomMojo mojo = mojoWithCorruptDependencySbom(tempDir);
        mojo.setFailOnInvalidSbom(false);
        mojo.execute();
        String output = Files.readString(tempDir.resolve("aggregated-bom.json"));
        assertTrue(output.contains(SbomMerger.PROPERTY_MISSING_SBOM), output);
        assertTrue(output.contains("pkg:maven/com.x/dep@2.0"), output);
        assertFalse(output.contains(SECRET));
    }

    @Test
    void oversizedDependencySbomIsRejected(@TempDir Path tempDir) throws Exception {
        AggregateSbomMojo mojo = mojoWithCorruptDependencySbom(tempDir);
        Files.writeString(tempDir.resolve("dep.json"), "x".repeat(3000));
        mojo.setMaxSbomSize("1KB");
        MojoExecutionException error = assertThrows(MojoExecutionException.class, mojo::execute);
        assertTrue(error.getMessage().contains("exceeds maxSbomSize"), error.getMessage());
    }

    // ------------------------------------------------------- componentNesting

    private static List<File> scanInputs(Path dir) throws Exception {
        Path source = Path.of("src/it/nested-output-test/src/sbom");
        List<File> files = new ArrayList<>();
        for (String name : List.of("service-a.json", "service-b.json")) {
            Path target = dir.resolve(name);
            Files.copy(source.resolve(name), target);
            files.add(target.toFile());
        }
        return files;
    }

    @Test
    void rejectsUnknownComponentNesting(@TempDir Path tempDir) throws Exception {
        AggregateSbomMojo mojo = newMojo(tempDir, new RecordingProjectHelper());
        mojo.setComponentNesting("bogus");

        MojoExecutionException error = assertThrows(MojoExecutionException.class, mojo::execute);
        assertTrue(error.getMessage().contains("Invalid sbomAggregator.componentNesting"), error.getMessage());
        assertFalse(Files.exists(tempDir.resolve("aggregated-bom.json")),
                "an invalid configuration must fail before anything is written");
    }

    @Test
    void normalisesComponentNestingCaseAndWhitespace(@TempDir Path tempDir) throws Exception {
        for (String value : List.of(" NESTED ", "Nested", "nested")) {
            AggregateSbomMojo mojo = newMojo(tempDir, new RecordingProjectHelper());
            mojo.setComponentNesting(value);
            mojo.validateConfiguration();
            assertEquals("nested", field(mojo, "componentNesting"), "value '" + value + "'");
        }
        AggregateSbomMojo blank = newMojo(tempDir, new RecordingProjectHelper());
        blank.setComponentNesting("  ");
        blank.validateConfiguration();
        assertEquals("flat", field(blank, "componentNesting"));
    }

    @Test
    void defaultOutputIsByteIdenticalToExplicitFlat(@TempDir Path tempDir) throws Exception {
        Path a = Files.createDirectories(tempDir.resolve("default"));
        Path b = Files.createDirectories(tempDir.resolve("flat"));
        for (Path dir : List.of(a, b)) {
            AggregateSbomMojo mojo = newMojo(dir, new RecordingProjectHelper());
            mojo.setScanSboms(scanInputs(dir));
            mojo.setOutputTimestamp("2024-01-01T00:00:00Z");
            if (dir.equals(b)) {
                mojo.setComponentNesting("flat");
            }
            mojo.execute();
        }
        byte[] first = Files.readAllBytes(a.resolve("aggregated-bom.json"));
        byte[] second = Files.readAllBytes(b.resolve("aggregated-bom.json"));
        JsonNode doc = new ObjectMapper().readTree(first);
        assertTrue(doc.path("components").size() >= 4,
                "scan inputs must be merged so the comparison is meaningful: " + doc.path("components"));
        assertArrayEquals(first, second, "default output must be byte-identical to componentNesting=flat");
    }

    @Test
    void nestedOutputOnDiskKeepsNesting(@TempDir Path tempDir) throws Exception {
        AggregateSbomMojo mojo = newMojo(tempDir, new RecordingProjectHelper());
        mojo.setScanSboms(scanInputs(tempDir));
        mojo.setComponentNesting("nested");

        mojo.execute();

        JsonNode components = new ObjectMapper().readTree(tempDir.resolve("aggregated-bom.json").toFile())
                .path("components");
        boolean anyNested = false;
        int numpyCount = 0;
        for (JsonNode top : components) {
            if (top.path("components").size() > 0) {
                anyNested = true;
            }
            if ("numpy".equals(top.path("name").asText())) {
                numpyCount++;
            }
            for (JsonNode child : top.path("components")) {
                assertFalse("numpy".equals(child.path("name").asText()),
                        "the shared component must stay at the top level");
            }
        }
        assertTrue(anyNested, "nested mode must write at least one nested components array: " + components);
        assertEquals(1, numpyCount, "the shared component must appear exactly once at the top level");
    }

    // --------------------------------------------------------------- helpers

    private static Object field(Object target, String name) throws Exception {
        Field field = AggregateSbomMojo.class.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(target);
    }

    private static void set(Object target, String name, Object value) throws Exception {
        Field field = AggregateSbomMojo.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }

    private static MavenProject projectOf(AggregateSbomMojo mojo) throws Exception {
        return (MavenProject) field(mojo, "project");
    }

    private static AggregateSbomMojo newMojo(Path dir, MavenProjectHelper helper) throws Exception {
        AggregateSbomMojo mojo = new AggregateSbomMojo();
        mojo.setSpecVersion("1.5");
        mojo.setOutputExtension("json");
        mojo.setOutputName("aggregated-bom");
        mojo.setOutputClassifier("cyclonedx");
        mojo.setOutputDirectory(dir.toFile());
        mojo.setProjectSbom(dir.resolve("missing-base-bom.json").toFile());
        mojo.setAttach(true);
        mojo.setProjectHelper(helper);

        MavenProject project = new MavenProject();
        project.setGroupId("com.acme");
        project.setArtifactId("root");
        project.setVersion("1.0.0");
        set(mojo, "project", project);
        return mojo;
    }

    private static final class RecordingProjectHelper implements MavenProjectHelper {

        private final List<Call> calls = new ArrayList<>();
        private final List<File> files = new ArrayList<>();
        private MavenProject project;
        private boolean failOnAttach;

        @Override
        public void attachArtifact(MavenProject project, String artifactType, String artifactClassifier, File artifactFile) {
            record(project, artifactType, artifactClassifier, artifactFile);
        }

        @Override
        public void attachArtifact(MavenProject project, String artifactType, File artifactFile) {
            record(project, artifactType, null, artifactFile);
        }

        @Override
        public void attachArtifact(MavenProject project, File artifactFile, String artifactClassifier) {
            record(project, null, artifactClassifier, artifactFile);
        }

        @Override
        public void addResource(MavenProject p, String dir, List<String> includes, List<String> excludes) {
            // no-op for tests
        }

        @Override
        public void addTestResource(MavenProject p, String dir, List<String> includes, List<String> excludes) {
            // no-op for tests
        }

        private void record(MavenProject project, String artifactType, String artifactClassifier, File artifactFile) {
            if (failOnAttach) {
                throw new IllegalStateException("cannot attach " + artifactFile);
            }
            this.project = project;
            calls.add(new Call(artifactType, artifactClassifier));
            files.add(artifactFile);
        }
    }

    private static final class Call {
        private final String type;
        private final String classifier;

        private Call(String type, String classifier) {
            this.type = type;
            this.classifier = classifier;
        }
    }
}
