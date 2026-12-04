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
import org.cyclonedx.model.Metadata;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Tests for the opt-in {@code componentNesting=nested} layout ({@link SbomMerger#nestComponents(Bom)}). */
class SbomMergerNestedOutputTest {

    private static Component comp(String ref) {
        Component c = new Component();
        c.setType(Component.Type.LIBRARY);
        c.setBomRef(ref);
        c.setName(ref);
        c.setVersion("1.0");
        c.setPurl("pkg:generic/" + ref + "@1.0");
        return c;
    }

    private static Dependency dep(String ref, String... children) {
        Dependency d = new Dependency(ref);
        for (String child : children) {
            d.addDependency(new Dependency(child));
        }
        return d;
    }

    /** Root with two primaries (svcA, svcB); numpy is shared, libA/libB are owned, orphan is unreachable. */
    private static Bom sample() {
        Bom bom = new Bom();
        Metadata metadata = new Metadata();
        metadata.setComponent(comp("root"));
        bom.setMetadata(metadata);
        List<Component> components = new ArrayList<>();
        for (String ref : List.of("svcA", "libA", "libA2", "numpy", "svcB", "libB", "orphan")) {
            components.add(comp(ref));
        }
        bom.setComponents(components);
        List<Dependency> deps = new ArrayList<>();
        deps.add(dep("root", "svcA", "svcB"));
        deps.add(dep("svcA", "libA", "numpy"));
        deps.add(dep("libA", "libA2"));
        deps.add(dep("svcB", "libB", "numpy"));
        deps.add(dep("libA2"));
        deps.add(dep("libB"));
        deps.add(dep("numpy"));
        deps.add(dep("orphan"));
        bom.setDependencies(deps);
        return bom;
    }

    private static List<String> refs(List<Component> components) {
        return components == null ? List.of()
                : components.stream().map(Component::getBomRef).collect(Collectors.toList());
    }

    private static Component top(Bom bom, String ref) {
        return bom.getComponents().stream().filter(c -> ref.equals(c.getBomRef())).findFirst().orElse(null);
    }

    private static String depsString(Bom bom) {
        return bom.getDependencies().stream()
                .map(d -> d.getRef() + "->" + refs0(d.getDependencies()))
                .collect(Collectors.joining(";"));
    }

    private static List<String> refs0(List<Dependency> deps) {
        return deps == null ? List.of() : deps.stream().map(Dependency::getRef).collect(Collectors.toList());
    }

    @Test
    void flatAndNestedLayoutsOfTheSameBomProduceNoDiff() {
        Bom flat = sample();
        Bom nested = SbomMerger.nestComponents(sample());

        SbomDiffReport report = SbomDiff.diff(flat, nested);

        assertTrue(!report.hasChanges(), "nesting changes only the layout, not the component set");
    }

    @Test
    void ownedComponentsAreNestedUnderTheirPrimaryAndSharedOnesStayTopLevel() {
        Bom bom = SbomMerger.nestComponents(sample());

        assertEquals(List.of("svcA", "numpy", "svcB", "orphan"), refs(bom.getComponents()));
        assertEquals(List.of("libA", "libA2"), refs(top(bom, "svcA").getComponents()));
        assertEquals(List.of("libB"), refs(top(bom, "svcB").getComponents()));
        assertNull(top(bom, "numpy").getComponents());
        assertNull(top(bom, "orphan").getComponents());
    }

    @Test
    void dependenciesAreUnchangedAndEveryComponentAppearsOnce() {
        Bom flat = sample();
        String before = depsString(flat);
        Bom nested = SbomMerger.nestComponents(sample());

        assertEquals(before, depsString(nested));
        List<String> all = refs(SbomMerger.flattenComponents(nested.getComponents()));
        assertEquals(7, all.size());
        assertEquals(new HashSet<>(all).size(), all.size(), "no component may appear twice: " + all);
        Set<String> known = new HashSet<>(all);
        known.add("root");
        for (Dependency d : nested.getDependencies()) {
            assertTrue(known.contains(d.getRef()), d.getRef());
            for (String child : refs0(d.getDependencies())) {
                assertTrue(known.contains(child), child);
            }
        }
    }

    @Test
    void nestingIsIdempotent() {
        Bom once = SbomMerger.nestComponents(sample());
        String first = refs(SbomMerger.flattenComponents(once.getComponents())).toString()
                + refs(once.getComponents());
        Bom twice = SbomMerger.nestComponents(once);
        assertEquals(first, refs(SbomMerger.flattenComponents(twice.getComponents())).toString()
                + refs(twice.getComponents()));
    }

    @Test
    void flattenComponentsDoesNotDestroyNesting() {
        Bom bom = SbomMerger.nestComponents(sample());
        SbomMerger.flattenComponents(bom.getComponents());
        assertEquals(List.of("libA", "libA2"), refs(top(bom, "svcA").getComponents()));
    }

    @Test
    void unnestRestoresTheFlatLayout() {
        Bom bom = SbomMerger.unnestComponents(SbomMerger.nestComponents(sample()));
        assertEquals(new HashSet<>(refs(sample().getComponents())), new HashSet<>(refs(bom.getComponents())));
        assertEquals(7, bom.getComponents().size());
        bom.getComponents().forEach(c -> assertTrue(c.getComponents() == null || c.getComponents().isEmpty()));
    }

    @Test
    void spdxOutputIsTheSameForFlatAndUnnestedNestedBoms() {
        Instant ts = Instant.parse("2026-01-01T00:00:00Z");
        String flat = SpdxConverter.toJson(sample(), ts);
        String nested = SpdxConverter.toJson(SbomMerger.unnestComponents(SbomMerger.nestComponents(sample())), ts);
        assertEquals(flat, nested);
    }

    @Test
    void noOpWithoutRootOrPrimariesOrBom() {
        assertNull(SbomMerger.nestComponents(null));

        Bom noRoot = sample();
        noRoot.setMetadata(null);
        assertSame(noRoot, SbomMerger.nestComponents(noRoot));
        assertEquals(7, noRoot.getComponents().size());

        Bom noPrimaries = sample();
        noPrimaries.getDependencies().set(0, dep("root"));
        SbomMerger.nestComponents(noPrimaries);
        assertEquals(7, noPrimaries.getComponents().size());
    }

    @Test
    void primaryThatIsAlsoASharedDependencyStaysTopLevel() {
        Bom bom = sample();
        bom.getDependencies().set(1, dep("svcA", "libA", "numpy", "svcB"));
        SbomMerger.nestComponents(bom);
        assertTrue(refs(bom.getComponents()).contains("svcB"));
        assertTrue(refs(bom.getComponents()).contains("libB"), "libB is reachable from svcA and svcB: shared");
    }
}
