import groovy.json.JsonSlurper

File aggregatedBom = new File(basedir, "target/aggregated-bom.json")
assert aggregatedBom.exists() : "Aggregated SBOM file was not created"
def bom = new JsonSlurper().parse(aggregatedBom)

def all = []
def walk
walk = { list -> (list ?: []).each { all << it; walk(it.components) } }
walk(bom.components)

def refs = all.collect { it."bom-ref" }
assert refs.size() == (refs as Set).size() : "a component is described more than once: ${refs}"

def numpy = bom.components.findAll { it.name == "numpy" }
assert numpy.size() == 1 : "shared numpy must stay at the top level exactly once"
assert all.count { it.name == "numpy" } == 1

def serviceA = bom.components.find { it.name == "service-a" }
def serviceB = bom.components.find { it.name == "service-b" }
assert serviceA != null && serviceB != null : "primaries must be top-level components"
assert serviceA.components*.name == ["requests"] : "requests must be nested under service-a: ${serviceA.components}"
assert serviceB.components*.name == ["pywin32"] : "pywin32 must be nested under service-b: ${serviceB.components}"
assert !bom.components.any { it.name in ["requests", "pywin32"] }

Set known = (refs + [bom.metadata.component."bom-ref"]) as Set
bom.dependencies.each { d ->
    assert known.contains(d.ref) : "dangling dependency ref ${d.ref}"
    (d.dependsOn ?: []).each { assert known.contains(it) : "dangling dependsOn ${it}" }
}
return true
