import { useMemo, useState } from 'react'
import { buildThreatGraph } from './buildThreatGraph.js'

export default function ThreatExplorer({ summary }) {
    const graph = useMemo(() => buildThreatGraph(summary), [summary])
    const [query, setQuery] = useState('')
    const [selected, setSelected] = useState(null)
    const findings = useMemo(() => graph.nodes.filter(n => n.kind === 'finding'), [graph])
    const nodeById = useMemo(() => new Map(graph.nodes.map(n => [n.id, n])), [graph])
    const visible = findings.filter(n => n.label.toLowerCase().includes(query.trim().toLowerCase()))
    const active = visible.find(n => n.id === selected) || visible[0]
    const sources = active ? graph.edges.filter(e => e.source === active.id)
        .map(e => nodeById.get(e.target)).filter(Boolean) : []
    function exportGraph() {
        const url = URL.createObjectURL(new Blob([JSON.stringify(graph, null, 2)], { type: 'application/json' }))
        const anchor = document.createElement('a')
        anchor.href = url
        anchor.download = 'secflow-evidence-graph.json'
        document.body.appendChild(anchor)
        anchor.click()
        anchor.remove()
        setTimeout(() => URL.revokeObjectURL(url), 1000)
    }
    return (
        <section className="bg-[#0c1120] border border-white/10 rounded-lg p-4 space-y-4 text-white">
            <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="font-bold">Threat Intelligence Explorer</h3>
                <button type="button" onClick={exportGraph} disabled={!findings.length} className="border border-cyan-400/30 rounded px-3 py-2 text-xs text-cyan-300 disabled:opacity-40">Export all evidence JSON</button>
            </div>
            <p className="text-xs text-foreground/60">{findings.length} unique reported findings. Observations are not proof of malicious activity.</p>
            <input aria-label="Filter findings" value={query} onChange={e => setQuery(e.target.value)} placeholder="Filter findings..." className="w-full bg-black/30 border border-white/10 rounded p-2 text-sm" />
            <div className="max-h-64 overflow-auto space-y-1">
                {visible.map(n => <button type="button" key={n.id} aria-pressed={active?.id === n.id} onClick={() => setSelected(n.id)} className={'block w-full text-left rounded p-2 text-xs break-all ' + (active?.id === n.id ? 'bg-cyan-500/20' : 'bg-white/5')}>{n.label}</button>)}
                {!visible.length && <p className="text-sm text-foreground/60">{findings.length ? 'No matching findings.' : 'No reported findings available.'}</p>}
            </div>
            {active && <div className="border border-white/10 rounded p-3 space-y-3">
                <h4 className="text-xs font-bold text-cyan-300">Evidence relationships</h4>
                <div className="rounded bg-cyan-500/10 p-3 text-xs break-all">{active.label}</div>
                <div className="text-center text-xs text-foreground/60">↓ reported by</div>
                <div className="flex flex-wrap justify-center gap-2">
                    {sources.map(n => <div key={n.id} className="rounded border border-amber-400/30 p-2 text-xs text-amber-300 break-all">{n.label}</div>)}
                </div>
            </div>}
        </section>
    )
}
