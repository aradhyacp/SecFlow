import { test } from 'node:test'
import assert from 'node:assert/strict'
import { buildThreatGraph } from './buildThreatGraph.js'

test('handles absent or malformed summaries', () => {
    for (const input of [null, {}, [null, {}, { findings: 'bad' }]]) {
        assert.deepEqual(buildThreatGraph(input), { nodes: [], edges: [] })
    }
})
test('deduplicates findings and retains each reporting pass', () => {
    const graph = buildThreatGraph([
        { analyzer: 'web', pass: 1, findings: ['example.test', 'example.test'] },
        { analyzer: 'recon', pass: 2, findings: ['example.test'] },
    ])
    assert.equal(graph.nodes.filter(n => n.kind === 'finding').length, 1)
    assert.equal(graph.edges.length, 2)
    assert.ok(graph.edges.every(e => e.relationship === 'reported_by'))
})
test('preserves structured evidence as inert text', () => {
    const finding = { title: '<script>example</script>', value: '192.0.2.1' }
    const graph = buildThreatGraph([{ analyzer: 'web', findings: [finding, null] }])
    assert.equal(graph.nodes.find(n => n.kind === 'finding').label, JSON.stringify(finding))
    assert.equal(graph.edges.length, 1)
})

test('canonicalizes object key order without conflating strings and objects', () => {
    const graph = buildThreatGraph([{ findings: [{ a: 1, b: 2 }, { b: 2, a: 1 }, '{"a":1,"b":2}'] }])
    assert.equal(graph.nodes.filter(n => n.kind === 'finding').length, 2)
    assert.equal(graph.edges.length, 2)
})
test('omits analyzer nodes when no usable findings exist', () => {
    assert.deepEqual(buildThreatGraph([{ findings: [null, '', '  ', 42] }]), { nodes: [], edges: [] })
})
test('trims surrounding whitespace from string findings', () => {
    const graph = buildThreatGraph([{ findings: [' example.test ', 'example.test'] }])
    assert.equal(graph.edges.length, 1)
})
