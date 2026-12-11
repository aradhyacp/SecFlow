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
