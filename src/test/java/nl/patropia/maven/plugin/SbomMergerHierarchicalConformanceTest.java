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

import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Conformance tests for the hierarchical merge strategy described in
 * <a href="https://sbom-insights.dev/posts/understanding-sbomasm-merge-strategies/">Understanding sbomasm
 * merge strategies</a>: every input's primary component is kept as a node below the root, its dependency
 * graph is preserved, shared components appear once, and the merged graph has no dangling references.
 */
class SbomMergerHierarchicalConformanceTest {

    private static final String ROOT_PURL = "pkg:maven/com.acme/root@1.0.0";

    private static Bom parseBom(Path dir, String fileName, String json) throws Exception {
        Path file = dir.resolve(fileName);
        Files.write(file, json.getBytes(StandardCharsets.UTF_8));
        return new JsonParser().parse(file.toFile());
    }

    private static Bom merge(List<Bom> boms) {
        return SbomMerger.merge("com.acme", "root", "1.0.0", "1.5", boms, null, null);
    }

    /** JSON for a component; {@code group} may be {@code null}. */
    private static String comp(String ref, String group, String name, String version, String purl) {
        return "{\"type\":\"library\",\"bom-ref\":\"" + ref + "\","
                + (group == null ? "" : "\"group\":\"" + group + "\",")
                + "\"name\":\"" + name + "\",\"version\":\"" + version + "\",\"purl\":\"" + purl + "\"}";
    }

    private static String dep(String ref, String... children) {
        return "{\"ref\":\"" + ref + "\",\"dependsOn\":["
                + Arrays.stream(children).map(c -> "\"" + c + "\"").collect(Collectors.joining(",")) + "]}";
    }

    private static String bom(String primary, List<String> components, List<String> dependencies) {
        return "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"version\":1,"
                + "\"metadata\":{\"component\":" + primary + "},"
                + "\"components\":[" + String.join(",", components) + "],"
                + "\"dependencies\":[" + String.join(",", dependencies) + "]}";
    }

    private static List<Component> byName(Bom bom, String name) {
        return bom.getComponents().stream().filter(c -> name.equals(c.getName())).collect(Collectors.toList());
    }

    private static Component single(Bom bom, String name) {
        List<Component> found = byName(bom, name);
        assertEquals(1, found.size(), "expected exactly one component named " + name);
        return found.get(0);
    }

    private static Set<String> childrenOf(Bom bom, String ref) {
        return bom.getDependencies().stream().filter(d -> ref.equals(d.getRef())).findFirst()
                .map(d -> d.getDependencies() == null ? new LinkedHashSet<String>()
                        : d.getDependencies().stream().map(Dependency::getRef)
                        .collect(Collectors.toCollection(LinkedHashSet::new)))
                .orElseGet(LinkedHashSet::new);
    }

    private static Set<String> refs(Component... components) {
        return Arrays.stream(components).map(Component::getBomRef).collect(Collectors.toSet());
    }

    /** (e) every scenario: no dangling references, and everything hangs below the root. */
    private static void assertNoDanglingReferences(Bom bom) {
        Set<String> known = new HashSet<>();
        known.add(bom.getMetadata().getComponent().getBomRef());
        bom.getComponents().forEach(c -> known.add(c.getBomRef()));
        for (Dependency dependency : bom.getDependencies()) {
            assertTrue(known.contains(dependency.getRef()), "unknown entry ref: " + dependency.getRef());
            if (dependency.getDependencies() != null) {
                for (Dependency child : dependency.getDependencies()) {
                    assertTrue(known.contains(child.getRef()), "dangling child reference: " + child.getRef());
                }
            }
        }
        GraphAssertions.assertReferentialIntegrity(bom);
        GraphAssertions.assertAllReachableFromRoot(bom);
    }

    @Test
    void samePrimaryFromTwoPlatformInputsMergesIntoOneNode(@TempDir Path tempDir) throws Exception {
        String appPurl = "pkg:maven/com.acme/app@1.0";
        Bom linux = parseBom(tempDir, "linux.json", bom(
                comp("linux", "com.acme", "app", "1.0", appPurl),
                Arrays.asList(comp("a", "com.acme", "libA", "1.0", "pkg:maven/com.acme/libA@1.0")),
                Arrays.asList(dep("linux", "a"), dep("a"))));
        Bom windows = parseBom(tempDir, "windows.json", bom(
                comp("windows", "com.acme", "app", "1.0", appPurl),
                Arrays.asList(comp("b", "com.acme", "libB", "1.0", "pkg:maven/com.acme/libB@1.0")),
                Arrays.asList(dep("windows", "b"), dep("b"))));

        Bom merged = merge(Arrays.asList(linux, windows));

        Component app = single(merged, "app");
        Component libA = single(merged, "libA");
        Component libB = single(merged, "libB");
        assertEquals(refs(libA, libB), childrenOf(merged, app.getBomRef()),
                "the merged primary carries the dependencies of both platform SBOMs");
        assertEquals(refs(app), childrenOf(merged, ROOT_PURL), "one primary node below the root");
        assertNoDanglingReferences(merged);
    }

    @Test
    void microservicesShareOneLibraryNode(@TempDir Path tempDir) throws Exception {
        String commonPurl = "pkg:maven/com.acme/common@2.0";
        List<Bom> inputs = new java.util.ArrayList<>();
        for (String svc : Arrays.asList("svc-a", "svc-b", "svc-c")) {
            inputs.add(parseBom(tempDir, svc + ".json", bom(
                    comp(svc, "com.acme", svc, "1.0", "pkg:maven/com.acme/" + svc + "@1.0"),
                    Arrays.asList(comp("common", "com.acme", "common", "2.0", commonPurl)),
                    Arrays.asList(dep(svc, "common"), dep("common")))));
        }

        Bom merged = merge(inputs);

        Component common = single(merged, "common");
        Component a = single(merged, "svc-a");
        Component b = single(merged, "svc-b");
        Component c = single(merged, "svc-c");
        assertEquals(refs(a, b, c), GraphAssertions.parents(merged, common.getBomRef()),
                "the shared library is referenced from every service");
        assertEquals(refs(a, b, c), childrenOf(merged, ROOT_PURL), "every service is a child of the root");
        assertNoDanglingReferences(merged);
    }

    @Test
    void primaryReachableThroughMavenParentIsNotDuplicatedAsRootChild(@TempDir Path tempDir) throws Exception {
        String childPurl = "pkg:maven/com.acme/child-svc@1.0";
        String parentPurl = "pkg:maven/com.acme/parent@1.0";
        // the project's own SBOM (as written by the plugin): root -> parent. Root pruning (steps 4/4b) is
        // based on reachability from the root's own dependencies, so this input is part of the scenario.
        Bom own = parseBom(tempDir, "own.json", bom(
                comp(ROOT_PURL, "com.acme", "root", "1.0.0", ROOT_PURL),
                Arrays.asList(comp(parentPurl, "com.acme", "parent", "1.0", parentPurl)),
                Arrays.asList(dep(ROOT_PURL, parentPurl), dep(parentPurl))));
        Bom parent = parseBom(tempDir, "parent.json", bom(
                comp("parent", "com.acme", "parent", "1.0", "pkg:maven/com.acme/parent@1.0"),
                Arrays.asList(comp("child", "com.acme", "child-svc", "1.0", childPurl)),
                Arrays.asList(dep("parent", "child"), dep("child"))));
        Bom child = parseBom(tempDir, "child.json", bom(
                comp("self", "com.acme", "child-svc", "1.0", childPurl),
                Arrays.asList(comp("x", "com.acme", "child-lib", "3.0", "pkg:maven/com.acme/child-lib@3.0")),
                Arrays.asList(dep("self", "x"), dep("x"))));

        Bom merged = merge(Arrays.asList(own, parent, child));

        Component parentC = single(merged, "parent");
        Component childC = single(merged, "child-svc");
        Component childLib = single(merged, "child-lib");
        assertFalse(childrenOf(merged, ROOT_PURL).contains(childC.getBomRef()),
                "a primary already reachable through its parent is not wired to the root again");
        assertEquals(refs(parentC), childrenOf(merged, ROOT_PURL));
        GraphAssertions.assertPath(merged, ROOT_PURL, parentC.getBomRef(), childC.getBomRef(),
                childLib.getBomRef());
        assertNoDanglingReferences(merged);
    }

    @Test
    void samePrimaryNameVersionDifferentPurlStaysSeparate(@TempDir Path tempDir) throws Exception {
        Bom npm = parseBom(tempDir, "npm.json", bom(
                comp("web", null, "web", "1.0", "pkg:npm/web@1.0"),
                Arrays.asList(comp("n", null, "left-pad", "1.3.0", "pkg:npm/left-pad@1.3.0")),
                Arrays.asList(dep("web", "n"), dep("n"))));
        Bom maven = parseBom(tempDir, "maven.json", bom(
                comp("web", "com.x", "web", "1.0", "pkg:maven/com.x/web@1.0"),
                Arrays.asList(comp("m", "com.x", "core", "1.0", "pkg:maven/com.x/core@1.0")),
                Arrays.asList(dep("web", "m"), dep("m"))));

        Bom merged = merge(Arrays.asList(npm, maven));

        List<Component> webs = byName(merged, "web");
        assertEquals(2, webs.size(), "different purls are different components");
        assertNotEquals(webs.get(0).getBomRef(), webs.get(1).getBomRef());
        Component leftPad = single(merged, "left-pad");
        Component core = single(merged, "core");
        Set<String> rootChildren = childrenOf(merged, ROOT_PURL);
        for (Component web : webs) {
            assertNotNull(web.getPurl());
            assertTrue(rootChildren.contains(web.getBomRef()), "each primary is its own root child");
            Set<String> expected = web.getPurl().startsWith("pkg:npm") ? refs(leftPad) : refs(core);
            assertEquals(expected, childrenOf(merged, web.getBomRef()), "graphs are not mixed");
        }
        assertNoDanglingReferences(merged);
    }

    /**
     * Article example 1 ("ecommerce-platform"): four microservice SBOMs, each with its own libraries,
     * become four direct children of the new root and keep only their own dependencies below them.
     */
    @Test
    void ecommercePlatformFourServices(@TempDir Path tempDir) throws Exception {
        String[][] services = {
                {"user-service", "spring-security"},
                {"payment-service", "stripe-java"},
                {"inventory-service", "hibernate-core"},
                {"notification-service", "javax-mail"}};
        List<Bom> inputs = new java.util.ArrayList<>();
        for (String[] svc : services) {
            inputs.add(parseBom(tempDir, svc[0] + ".json", bom(
                    comp(svc[0], "com.shop", svc[0], "1.0", "pkg:maven/com.shop/" + svc[0] + "@1.0"),
                    Arrays.asList(comp("lib", "com.shop.libs", svc[1], "2.0",
                            "pkg:maven/com.shop.libs/" + svc[1] + "@2.0")),
                    Arrays.asList(dep(svc[0], "lib"), dep("lib")))));
        }

        Bom merged = merge(inputs);

        Set<String> expectedRootChildren = new HashSet<>();
        for (String[] svc : services) {
            Component service = single(merged, svc[0]);
            Component lib = single(merged, svc[1]);
            expectedRootChildren.add(service.getBomRef());
            assertEquals(refs(lib), childrenOf(merged, service.getBomRef()),
                    svc[0] + " keeps only its own libraries");
            assertEquals(refs(service), GraphAssertions.parents(merged, lib.getBomRef()),
                    svc[1] + " stays under its own primary");
        }
        assertEquals(expectedRootChildren, childrenOf(merged, ROOT_PURL),
                "each input primary is a direct child of the new root");
        assertEquals(8, merged.getComponents().size(), "4 primaries + 4 libraries, nothing duplicated");
        assertNoDanglingReferences(merged);
    }

    /**
     * Article example 2: {@code cs.template} built for Linux and Windows (same primary) merges into one
     * node carrying the Windows-only {@code pywin32}; a JavaScript primary stays separate; {@code cs.foo}
     * and {@code cs.template} share a single, globally deduplicated {@code numpy} node.
     */
    @Test
    void platformBuildsWithJsAndSecondService(@TempDir Path tempDir) throws Exception {
        String templatePurl = "pkg:pypi/cs.template@1.0.0";
        String numpy = comp("numpy", null, "numpy", "1.26.0", "pkg:pypi/numpy@1.26.0");
        Bom linux = parseBom(tempDir, "template-linux.json", bom(
                comp("tpl", null, "cs.template", "1.0.0", templatePurl),
                Arrays.asList(numpy, comp("requests", null, "requests", "2.31.0", "pkg:pypi/requests@2.31.0")),
                Arrays.asList(dep("tpl", "numpy", "requests"), dep("numpy"), dep("requests"))));
        Bom windows = parseBom(tempDir, "template-win32.json", bom(
                comp("tpl", null, "cs.template", "1.0.0", templatePurl),
                Arrays.asList(numpy, comp("requests", null, "requests", "2.31.0", "pkg:pypi/requests@2.31.0"),
                        comp("pywin32", null, "pywin32", "306", "pkg:pypi/pywin32@306")),
                Arrays.asList(dep("tpl", "numpy", "requests", "pywin32"), dep("numpy"), dep("requests"),
                        dep("pywin32"))));
        Bom js = parseBom(tempDir, "web-ui.json", bom(
                comp("ui", null, "cs.web-ui", "1.0.0", "pkg:npm/cs.web-ui@1.0.0"),
                Arrays.asList(comp("react", null, "react", "18.2.0", "pkg:npm/react@18.2.0")),
                Arrays.asList(dep("ui", "react"), dep("react"))));
        Bom foo = parseBom(tempDir, "foo.json", bom(
                comp("foo", null, "cs.foo", "2.0.0", "pkg:pypi/cs.foo@2.0.0"),
                Arrays.asList(numpy),
                Arrays.asList(dep("foo", "numpy"), dep("numpy"))));

        Bom merged = merge(Arrays.asList(linux, windows, js, foo));

        Component template = single(merged, "cs.template");
        Component webUi = single(merged, "cs.web-ui");
        Component csFoo = single(merged, "cs.foo");
        Component numpyC = single(merged, "numpy");
        Component requests = single(merged, "requests");
        Component pywin32 = single(merged, "pywin32");
        Component react = single(merged, "react");

        assertEquals(refs(numpyC, requests, pywin32), childrenOf(merged, template.getBomRef()),
                "linux + win32 builds of cs.template merge into one node incl. the Windows-only dependency");
        assertEquals(refs(react), childrenOf(merged, webUi.getBomRef()), "the JS primary keeps its own graph");
        assertEquals(refs(numpyC), childrenOf(merged, csFoo.getBomRef()));
        assertEquals(refs(template, csFoo), GraphAssertions.parents(merged, numpyC.getBomRef()),
                "numpy is one shared node referenced from both Python primaries");
        assertEquals(refs(template, webUi, csFoo), childrenOf(merged, ROOT_PURL),
                "three distinct primaries below the root");
        assertEquals(7, merged.getComponents().size(), "no duplicated components");
        assertNoDanglingReferences(merged);
    }
}
