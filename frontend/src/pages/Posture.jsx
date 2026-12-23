import { Link, useOutletContext } from 'react-router-dom'
import { Page, Severity } from '../components/ui.jsx'
import { plural, SEVERITIES, strengths, withGains } from '../lib/describe.js'
function Ring({ value }) {
 const radius = 88
 const length = 2 * Math.PI * radius
 return (
 <div className="ring" role="img" aria-label={`Cryptographic posture score
${value} percent`}>
 <svg viewBox="0 0 200 200" aria-hidden="true"> 
 <defs>
 <linearGradient id="ring-fill" x1="0" y1="1" x2="1" y2="0">
 <stop stopColor="#ffb347" /><stop offset=".5" stopColor="#ff5a5f"
/><stop offset="1" stopColor="#ff3d8b" />
 </linearGradient>
 </defs>
 <circle cx="100" cy="100" r={radius} className="track" />
 {value > 0 && (
 <circle cx="100" cy="100" r={radius} className="fill"
stroke="url(#ring-fill)"
 strokeDasharray={`${(value / 100) * length} ${length}`}
transform="rotate(-90 100 100)" />
 )}
 </svg>
 <strong aria-hidden="true">{value}<small>%</small></strong>
 </div>
 )
}
export default function Posture() {
 const { scan, assets, report, roadmap } = useOutletContext()
 const { summary } = report
 const score = summary.score_estimate
 const lost = 100 - score
 const actions = withGains(roadmap)
 const inPlace = strengths(assets)
 const counts = SEVERITIES.filter((level) => summary.finding_counts[level])
 const sure = summary.score_low === summary.score_high
 return (
 <Page title="Cryptographic posture">
 <div className="posture">
 <div className="score">
 <Ring value={score} />
 <p className="range">
 {sure ? <>Certain at <b>{score}%</b></> : <>Likely range <b>
{summary.score_low}% to {summary.score_high}%</b></>}
 <br />Grade <b>{summary.grade_range.replace('-', ' to ')}</b>
 </p>
 </div>
 <div className="reasons">
 <h2>Why this score</h2>
 <p>
 Every assessment starts at 100%.{' '}
 {report.findings.length === 0
 ? 'Nothing was found that takes points away.'
 : <>{plural(report.findings.length, 'finding')} took away
{plural(lost, 'point')}. Serious and certain findings cost the most.</>}
 </p>
 {counts.length > 0 && (
 <p className="counts">{counts.map((level) => <span key={level}>
<b>{summary.finding_counts[level]}</b> <Severity level={level} /></span>)}
</p>
 )}
 {!sure && <p>The range shows how sure the result is. The low end
counts every finding in full. The high end counts uncertain ones at half
weight or not at all.</p>}
 {summary.failed_checks > 0 && (
 <div className="notice">
 <p>{plural(summary.failed_checks, 'check')} could not run,
which lowers the bottom of the range. {scan.error}</p>
 </div>
 )}
 {inPlace.length > 0 && (
 <>
 <h3>Already in place</h3>
 <ul className="ticks">{inPlace.map((text) => <li key={text}>
{text}</li>)}</ul>
 </>
 )}
 </div>
 </div>
 {actions.length > 0 && (
 <section>
 <h2>What is lacking: the remaining {lost}%</h2>
 <p className="lead small">Points you win back with each fix, in the
recommended order.</p>
 <ul className="lacking">
 {actions.map((action) => (
 <li key={action.step}>
 <b>{action.gain > 0 ? `+${action.gain}%` : '0%'}</b>
 <span>{action.action}{action.gain <= 0 && <small>This type of
finding has already reached its maximum deduction, or the change rounds to
zero.</small>}</span> 
<Severity level={action.worst_severity} />
 </li>
 ))}
 </ul>
 <Link className="btn solid" to="../plan">Open the remediation
plan</Link>
 </section>
 )}
 </Page>
 )
}