// Build only relationships explicitly present in the pipeline response.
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
        const source = add('pass:' + index, 'analyzer', analyzer + ' / pass ' + pass)
        entry.findings.forEach((finding) => {
            if (finding == null || !['string', 'object'].includes(typeof finding)) return
            const label = typeof finding === 'string' ? finding : JSON.stringify(finding)
            if (!label || !label.trim()) return
            const id = add('finding:' + label, 'finding', label)
            link(id, source)
        })
    })
    return { nodes: [...nodes.values()], edges: [...edges.values()] }
}
