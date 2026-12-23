import { useState } from 'react'
import { useOutletContext } from 'react-router-dom'
import { Page, Severity } from '../components/ui.jsx'
import { CATEGORY_LABEL, SEVERITIES } from '../lib/describe.js'
const EFFORT = { 1: 'minutes', 2: 'hours', 3: 'days', 4: 'weeks', 5: 'a project' }
export default function Findings() {
 const { report } = useOutletContext()
 const [level, setLevel] = useState('all')
 const [search, setSearch] = useState('')
 const counts = report.summary.finding_counts
 const query = search.trim().toLowerCase()
 const shown = report.findings.filter(
 (item) =>
 (level === 'all' || item.severity === level) &&
 (!query || `${item.message} ${item.evidence}
${item.recommendation}`.toLowerCase().includes(query)), 
)
if (report.findings.length === 0) {
return <Page title="Findings for your team"><p className="lead">This
assessment has no findings.</p></Page>
}
return (
<Page title="Findings for your team" lead="Each finding shows what was
observed, how certain it is, and the recommended fix.">
<div className="filters">
<div role="group" aria-label="Filter by severity">
<button aria-pressed={level === 'all'} onClick={() =>
setLevel('all')}>All {report.findings.length}</button>
{SEVERITIES.filter((name) => counts[name]).map((name) => (
<button key={name} aria-pressed={level === name} onClick={() =>
setLevel(name)}>{name} {counts[name]}</button>
))}
</div>
<input type="search" placeholder="Search findings" aria-label="Search
findings" value={search} onChange={(event) => setSearch(event.target.value)}
/>
</div>
{shown.length === 0 && <p>No findings match. Clear the search or choose
another severity.</p>}
<div className="findings">
{shown.map((item, index) => (
<details key={`${item.rule_id}-${item.asset_id}-${index}`}>
<summary>
<Severity level={item.severity} />
<span>{item.message}</span>
<em>{item.confidence} confidence</em>
</summary>
<dl>
<dt>Evidence</dt><dd><code>{item.evidence}</code></dd>
<dt>Recommended fix</dt><dd>{item.recommendation}</dd>
<dt>Effort</dt><dd>{EFFORT[item.effort] || 'unknown'}</dd>
<dt>Type</dt><dd>{CATEGORY_LABEL[item.category] ||
item.category}</dd>
{item.reference && <><dt>Reference</dt><dd>{item.reference}
</dd></>}
</dl>
</details>
))} 
 </div>
 </Page>
 )
}
