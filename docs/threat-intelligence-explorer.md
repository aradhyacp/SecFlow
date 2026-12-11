# Threat Intelligence Explorer

After a successful Smart Pipeline analysis, the explorer displays findings from `findings_summary`. Select a finding to see the analyzer and pass that reported it. Use the filter to search finding text, or export all evidence as JSON.

## Evidence semantics

Identical string findings (after trimming) and structurally identical JSON findings are deduplicated. Strings and objects remain distinct. Each edge means `reported_by`, not a confirmed malicious relationship. Analyzer passes are kept separate. Missing or malformed summary entries are ignored. The explorer makes no additional network requests and does not execute finding content.

Exports may contain sensitive analysis data; review them before sharing. Export includes all findings, not only filtered results.

## Development and validation

From `frontend/`, with Node.js 22:

```sh
npm ci
npm test
npm run build
```

Manual smoke test: run Smart Pipeline against an authorized test input, select a finding, verify its reporting passes, filter to a nonexistent value, export JSON, and start another analysis to confirm old results are cleared. Also verify the empty findings state.

## Scope

This initial version provides a selected-finding relationship view, not a full network graph, dedicated IOC classifier, or cross-case correlation engine.
