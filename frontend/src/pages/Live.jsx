import { lazy, Suspense, useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { ErrorBox, Loading, Page } from '../components/ui.jsx'
import { getAssets, getScan } from '../lib/api.js'
import { describeAsset, plural, targetName, typeLabel } from
'../lib/describe.js'
const Robot = lazy(() => import('../components/Robot.jsx'))
// The backend runs these steps in order. A step shows as finished once its evidence is saved.
const URL_STEPS = [
 ['tls', 'TLS and certificate', ['certificate', 'protocol', 'cipher']],
 ['http', 'Security headers and cookies', ['http_response', 'cookie',
'protection']],
 ['dns', 'DNS records', ['dns']],
 ['software', 'Software versions', ['software']],
]
const FILE_STEPS = [
 ['unpack', 'Reading the files', ['upload_summary']],
 ['files', 'Certificates and keys', ['certificate', 'private_key',
'public_key', 'keystore']], 
['code', 'Cryptography in source code', ['code_match']],
]
function stepStates(steps, assets, finished) {
 const failed = new Set(assets.filter((a) => a.asset_type ===
'scan_note').map((a) => a.algorithm))
 const counts = steps.map(([, , types]) => assets.filter((a) =>
types.includes(a.asset_type)).length)
 const touched = steps.map(([name], i) => failed.has(name) || counts[i] > 0)
 const last = touched.lastIndexOf(true)
 const rows = steps.map(([name, label], i) => {
 const state = failed.has(name) ? 'failed' : finished || i <= last ?
'done' : i === last + 1 ? 'running' : 'waiting'
 return { name, label, state, count: counts[i] }
 })
 const analysisRuns = !finished && last === steps.length - 1
 rows.push({ name: 'analysis', label: 'Scoring and remediation plan', state:
failed.has('analysis') ? 'failed' : finished ? 'done' : analysisRuns ?
'running' : 'waiting', count: 0 })
 return rows
}
const STATE_TEXT = { done: 'Done', running: 'Checking', waiting: 'Waiting',
failed: 'Could not run' }
export default function Live() {
 const { id } = useParams()
 const [data, setData] = useState(null)
 const [error, setError] = useState(null)
 const [attempt, setAttempt] = useState(0)
 useEffect(() => {
 let active = true
 let timer
 const poll = async () => {
 try {
 const scan = await getScan(id) // status first, so a finished scan always has all its assets
 const assets = await getAssets(id)
 if (!active) return
 setData({ scan, assets })
 if (scan.status === 'queued' || scan.status === 'running') timer =
setTimeout(poll, 1000) 
} catch (problem) {
    if (active) setError(problem)
    }
    }
    poll()
    return () => {
    active = false
    clearTimeout(timer)
    }
    }, [id, attempt])
    const retry = () => {
    setError(null)
    setAttempt((n) => n + 1)
    }
    if (error) return <Page title="Live assessment"><ErrorBox error={error}
   onRetry={error.status === 404 ? null : retry} /></Page>
    if (!data) return <Page title="Live assessment"><Loading text="Connecting"
   /></Page>
    const { scan, assets } = data
    const finished = scan.status === 'done' || scan.status === 'failed'
    const rows = stepStates(scan.scan_type === 'url' ? URL_STEPS : FILE_STEPS,
   assets, finished)
    const found = assets.filter((a) => a.asset_type !== 'scan_note')
    const title = scan.status === 'failed' ? 'Assessment stopped' : finished ?
   'Assessment complete' : 'Assessing now'
    return (
    <div className="live">
    <Page title={title} lead={targetName(scan.target)}>
    {scan.status === 'failed' && <div className="notice bad"><p>
   {scan.error || 'Every check failed.'}</p></div>}
    <ol className="steps" aria-live="polite">
    {rows.map((row) => (
    <li key={row.name} className={row.state}>
    <i aria-hidden="true" />
    <span>{row.label}</span>
    <em>{row.state === 'done' && row.count > 0 ? `${row.count}
   found` : STATE_TEXT[row.state]}</em>
    </li>
    ))}
    </ol> 
    {scan.status === 'done' && <Link className="btn solid big" to=
{`/assessment/${id}/posture`}>View posture</Link>}
 {scan.status === 'failed' && <Link className="btn solid big"
to="/assess">Start again</Link>}
 {found.length > 0 && (
 <section>
 <h2>{plural(found.length, 'item')} found{finished ? '' : ' so far'}</h2>
 <ul className="feed">
 {found.slice(-12).reverse().map((asset) => (
 <li key={asset.id}><span className="label">
{typeLabel(asset.asset_type)}</span><span>{describeAsset(asset)}</span></li>
 ))}
 </ul>
 {found.length > 12 && <p className="hint">Showing the latest 12.
The full inventory is under Audit evidence.</p>}
 </section>
 )}
 </Page>
 <div className="live-robot">
 <Suspense fallback={null}><Robot view="close" face={scan.status ===
'done' ? 'happy' : finished ? 'eyes' : 'scan'} /></Suspense>
 </div>
 </div>
 )
}
   