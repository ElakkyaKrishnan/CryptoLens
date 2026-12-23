import { useOutletContext } from 'react-router-dom'
import { Page, Severity } from '../components/ui.jsx'
import { plural, withGains } from '../lib/describe.js'
const WHEN = { now: 'Do now', next: 'Do next', 'plan ahead': 'Plan ahead' }
// Score after each fix, as a stepped line
function ScoreChart({ start, actions }) {
 const W = 760
 const H = 230
 const [left, right, top, bottom] = [38, 20, 26, 34]
 const points = [start, ...actions.map((action) => action.score_after)]
 const x = (i) => left + (i * (W - left - right)) / (points.length - 1)
 const y = (value) => top + ((100 - value) * (H - top - bottom)) / 100
 const line = points.map((value, i) => (i ? `H${x(i)}V${y(value)}` :
`M${x(0)} ${y(value)}`)).join('')
 const every = Math.ceil(points.length / 9) // keep the labels apart on longplans
 return (
 <svg className="chart" viewBox={`0 0 ${W} ${H}`} role="img" aria-label=
{`Expected score rises from ${start} to ${points.at(-1)} percent`}>
 {[0, 50, 100].map((value) => (
 <g key={value}><line x1={left} x2={W - right} y1={y(value)} y2=
{y(value)} /><text x={left - 8} y={y(value) + 4} textAnchor="end">{value}
</text></g>
 ))}
 <path d={line} /> 
 {points.map((value, i) => (
 <g key={i}>
 <circle cx={x(i)} cy={y(value)} r="4.5" />
 {(i % every === 0 || i === points.length - 1) && (
 <>
 <text className="value" x={x(i)} y={y(value) - 11}
textAnchor="middle">{value}%</text>
 <text x={x(i)} y={H - 10} textAnchor="middle">{i === 0 ? 'Now'
: `Fix ${i}`}</text>
 </>
 )}
 </g>
 ))}
 </svg>
 )
}
export default function Plan() {
 const { roadmap } = useOutletContext()
 const actions = withGains(roadmap)
 if (actions.length === 0) {
 return <Page title="Remediation plan"><p className="lead">Nothing needs
fixing. This assessment has no findings that lower the score.</p></Page>
 }
 return (
 <Page title="Remediation plan" lead={`${plural(actions.length, 'fix',
'fixes')}, ordered by how much risk each removes for the effort it takes.
Expected score: ${roadmap.start_estimate}% now, ${roadmap.final_estimate}%
after the last one.`}>
 <div className="chart-box"><ScoreChart start={roadmap.start_estimate}
actions={actions} /></div>
 <ol className="plan">
 {actions.map((action) => (
 <li key={action.step}>
 <span className="num">{action.step}</span>
 <div>
 <strong>{action.action}</strong>
 <p className="meta"><Severity level={action.worst_severity} />
Resolves {plural(action.fixes, 'finding')}</p>
 <details>
 <summary>Where to fix it</summary>
 <ul>{action.locations.map((place, i) => <li key={i}><code>
{place || 'Whole asset'}</code></li>)}</ul> 
{action.fixes > action.locations.length && <p>And
{action.fixes - action.locations.length} more. See Findings.</p>}
 {action.references.length > 0 && <p>Reference:
{action.references.join(', ')}</p>}
 </details>
 </div>
 <dl>
 <div><dt>Priority</dt><dd>{WHEN[action.when] || action.when}
</dd></div>
 <div><dt>Effort</dt><dd>{action.effort_label}</dd></div>
 <div><dt>Score after</dt><dd><b>{action.score_after}%</b></dd>
</div>
 </dl>
 </li>
 ))}
 </ol>
 </Page>
 )
}