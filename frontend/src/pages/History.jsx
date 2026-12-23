import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { ErrorBox, Loading, Page } from '../components/ui.jsx'
import { listScans } from '../lib/api.js'
import { formatDate, kindLabel, targetName } from '../lib/describe.js'
const middle = (scan) => (scan.score_low + scan.score_high) / 2
const scored = (scan) => scan.status === 'done' && scan.score_low !== null
// Compare with the previous scored assessment of the same asset (the list is newest first)
function change(scans, index) {
 const scan = scans[index]
 const before = scans.slice(index + 1).find((other) => other.target ===
scan.target && scored(other))
 if (!scored(scan) || !before) return null
 return Math.round(middle(scan) - middle(before))
}
export default function History() {
 const [scans, setScans] = useState(null)
 const [error, setError] = useState(null)
 const [attempt, setAttempt] = useState(0)
 useEffect(() => {
 let active = true
 listScans().then((list) => active && setScans(list)).catch((problem) =>
active && setError(problem))
 return () => { active = false }
 }, [attempt])
 const retry = () => {
 setError(null)
 setAttempt((n) => n + 1)
 }
 return (
 <Page wide title="Assessment history" lead="Your latest 50 assessments.
Assess an asset again after a fix to see how its posture changed.">
 {error ? <ErrorBox error={error} onRetry={retry} /> : !scans ? <Loading
text="Loading history" /> : scans.length === 0 ? ( 
<><p>No assessments yet.</p><Link className="btn solid"
to="/assess">Start the first one</Link></>
 ) : (
 <div className="scroll">
 <table className="history">
 <thead><tr><th>Asset</th><th>Type</th><th>Date</th><th>Data
lifetime</th><th>Score range</th><th>Change</th></tr></thead>
 <tbody>
 {scans.map((scan, index) => {
 const delta = change(scans, index)
 return (
 <tr key={scan.id}>
 <td><Link to={`/assessment/${scan.id}/posture`}>
{targetName(scan.target)}</Link></td>
 <td>{kindLabel[scan.scan_type] || scan.scan_type}</td>
 <td>{formatDate(scan.created_at)}</td>
 <td>{scan.data_lifetime_years} yr</td>
 <td>{scored(scan) ? <b>{scan.score_low ===
scan.score_high ? `${scan.score_low}%` : `${scan.score_low}% to
${scan.score_high}%`}</b> : scan.status === 'failed' ? 'Did not finish' :
scan.status === 'done' ? 'Not scored' : 'In progress'}</td>
 <td>{delta === null ? <span className="dim">First
result</span> : delta === 0 ? 'No change' : <span className={delta > 0 ? 'up'
: 'down'}>{delta > 0 ? `+${delta}` : `−${-delta}`} points</span>}</td>
 </tr>
 )
 })}
 </tbody>
 </table>
 </div>
 )}
 </Page>
 )
}