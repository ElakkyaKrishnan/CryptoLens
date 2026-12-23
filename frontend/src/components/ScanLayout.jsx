// Loads one assessment and shares it with the five result pages.
import { useCallback, useEffect, useState } from 'react'
import { Link, Navigate, NavLink, Outlet, useParams } from 'react-router-dom'
import { getAssets, getReport, getRoadmap, getScan } from '../lib/api.js'
import { formatDate, kindLabel, plural, targetName } from
'../lib/describe.js'
import { ErrorBox, Loading, Page } from './ui.jsx'
export default function ScanLayout() {
 const { id } = useParams()
 return <Assessment key={id} id={id} />
}
function Assessment({ id }) {
 const [scan, setScan] = useState(null)
 const [assets, setAssets] = useState([])
 const [years, setYears] = useState(null)
 const [result, setResult] = useState(null) // { report, roadmap }
 const [error, setError] = useState(null)
 const [attempt, setAttempt] = useState(0)
 const retry = useCallback(() => {
 setError(null)
 setAttempt((n) => n + 1) 
}, [])
useEffect(() => {
let active = true
Promise.all([getScan(id), getAssets(id)])
.then(([scanData, assetData]) => {
if (!active) return
setScan(scanData)
setAssets(assetData)
setYears((current) => current ?? scanData.data_lifetime_years)
})
.catch((problem) => active && setError(problem))
return () => { active = false }
}, [id, attempt])
// The backend re-scores the saved evidence whenever the shelf life changes
const ready = scan?.status === 'done' && years !== null
useEffect(() => {
if (!ready) return undefined
const control = new AbortController()
const timer = setTimeout(() => {
Promise.all([getReport(id, years, control.signal), getRoadmap(id,
years, control.signal)])
.then(([report, { roadmap }]) => {
if (!control.signal.aborted) setResult({ report, roadmap })
})
.catch((problem) => !control.signal.aborted && setError(problem))
}, 150)
return () => {
clearTimeout(timer)
control.abort()
}
}, [id, years, ready, attempt])
if (error) return <Page title="Assessment"><ErrorBox error={error} onRetry=
{error.status === 404 ? null : retry} /></Page>
if (!scan) return <Page title="Assessment"><Loading text="Opening the
assessment" /></Page>
if (scan.status === 'queued' || scan.status === 'running') return <Navigate
to={`/assessment/${id}/live`} replace />
if (scan.status === 'failed') {
return (
<Page title="This assessment could not finish" lead=
{targetName(scan.target)}>
<div className="notice bad"><p>{scan.error || 'Every check failed.'}
</p></div>
<Link className="btn solid" to="/assess">Start again</Link>
</Page>
)
}
if (!result) return <Page title="Assessment"><Loading text="Scoring the
evidence" /></Page>
const { report, roadmap } = result
const changed = years !== scan.data_lifetime_years
return (
<div className="with-side">
<aside className="side">
<div className="subject">
<span className="label">{kindLabel[scan.scan_type] ||
scan.scan_type}</span>
<strong>{targetName(scan.target)}</strong>
<span className="dim">{formatDate(scan.created_at)}</span>
</div>
<nav aria-label="Assessment results">
<NavLink to="posture">Posture <b>{report.summary.score_estimate}%
</b></NavLink>
<NavLink to="quantum">Post-quantum <b>{years} yr</b></NavLink>
<NavLink to="plan">Remediation plan <b>
{plural(roadmap.actions.length, 'fix', 'fixes')}</b></NavLink>
<NavLink to="findings">Findings <b>{report.findings.length}</b>
</NavLink>
<NavLink to="evidence">Audit evidence</NavLink>
</nav>
</aside>
<div className="main-col">
{changed && (
<div className="whatif" role="status">
Scored as if the data must stay confidential for {plural(years,
'year')}. The saved assessment used {scan.data_lifetime_years}.
<button onClick={() =>
setYears(scan.data_lifetime_years)}>Reset</button>
</div>
)}
<Outlet context={{ scan, assets, report, roadmap, years, setYears }}
/> 
</div>
 </div>
 )
}
