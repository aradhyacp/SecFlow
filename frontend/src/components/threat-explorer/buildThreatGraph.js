// Build only relationships explicitly present in the pipeline response.
// Canonicalize JSON objects without changing array order.
function canonical(value) {
    if (Array.isArray(value)) return value.map(canonical)
    if (value && typeof value === 'object') {
        return Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])]))
    }
    return value
}

export function buildThreatGraph(summary) {
    const nodes = new Map()
    const edges = new Map()
    const add = (id, kind, label) => {
        if (!nodes.has(id)) nodes.set(id, { id, kind, label })
        return id
    }
    const link = (source, target) => {
        const id = JSON.stringify([source, target])
        edges.set(id, { source, target, relationship: 'reported_by' })
    }
    const entries = Array.isArray(summary) ? summary : []
    entries.forEach((entry, index) => {
        if (!entry || typeof entry !== 'object' || !Array.isArray(entry.findings)) return
        const analyzer = typeof entry.analyzer === 'string' ? entry.analyzer : 'Unknown analyzer'
        const pass = typeof entry.pass === 'number' ? entry.pass : index + 1
        const sourceId = 'pass:' + index
        entry.findings.forEach((finding) => {
            if (finding == null || !['string', 'object'].includes(typeof finding)) return
            const label = typeof finding === 'string' ? finding.trim() : JSON.stringify(canonical(finding))
            if (!label || !label.trim()) return
            const id = add('finding:' + JSON.stringify([typeof finding, label]), 'finding', label)
            const source = add(sourceId, 'analyzer', analyzer + ' / pass ' + pass)
            link(id, source)
        })
    })
    return { nodes: [...nodes.values()], edges: [...edges.values()] }
}
