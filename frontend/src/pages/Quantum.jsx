
import { useOutletContext } from 'react-router-dom'
import { Page, Severity, YearsSlider } from '../components/ui.jsx'
import { plural } from '../lib/describe.js'
const AXIS = 55
export default function Quantum() {
    const { report, years, setYears } = useOutletContext()
    const { horizon_years: horizon, migration_years: migration } =
      report.summary.quantum
    const exposedUntil = years + migration // updates at once while the backend
    // re-scores
    const gap = exposedUntil - horizon
    const findings = report.findings.filter((item) => item.category ===
      'quantum')
    const at = (value) => `${(value / AXIS) * 100}%`
 return (
 <Page title="Post-quantum readiness" lead="Encrypted traffic can be
recorded today and decrypted once quantum computers are strong enough. The
longer your data must stay confidential, the sooner you need to migrate.">
 <YearsSlider value={years} onChange={setYears} />
 <section>
 <h2>Harvest now, decrypt later exposure</h2>
 <p className="verdict">
 {gap > 0 
 ? <>Your data would still be confidential <b>{plural(gap,
    'year')} after</b> today's public-key cryptography is expected to break.</>
     : gap === 0
     ? <>Your data stops being confidential <b>just as</b> today's
    public-key cryptography is expected to break.</>
     : <>Your data stops being confidential <b>{plural(-gap,
    'year')} before</b> today's public-key cryptography is expected to break.</>}
     </p>
     <div className="timeline" role="img" aria-label={`Migration takes
    ${migration} years and the data stays confidential for ${years} more. Quantum
    computers are assumed to arrive in ${horizon} years.`}>
     <div className="horizon" style={{ left: at(horizon) }}>
    <span>Quantum computer expected: year {horizon}</span></div>
     <div className="lane">
     <i className="migrate" style={{ width: at(migration) }} />
     <i className="secret" style={{ left: at(migration), width:
    at(Math.min(exposedUntil, Math.max(horizon, migration)) - migration) }} />
     {gap > 0 && <i className="exposed" style={{ left: at(horizon),
    width: at(gap) }} />}
     </div>
     <div className="axis">{[0, 10, 20, 30, 40, 50].map((year) => <span
    key={year} style={{ left: at(year) }}>{year === 0 ? 'Today' : year}</span>)}
    </div>
     </div>
     <ul className="legend">
     <li><i className="migrate" />Migration, {plural(migration, 'year')}
    </li>
     <li><i className="secret" />Data confidential</li>
     {gap > 0 && <li><i className="exposed" />Exposed, {plural(gap,
    'year')}</li>}
     </ul>
     <p className="hint">The {horizon}-year and {migration}-year figures
    are assumptions. Experts disagree about when a quantum computer will be able
    to do this.</p>
     </section>
     <section>
     <h2>{findings.length ? `${plural(findings.length, 'quantum-vulnerable item')}` : 'No quantum-vulnerable items found'}</h2>
     {findings.length === 0 && <p>This assessment found no public-key
    cryptography that a quantum computer could break.</p>}
     <ul className="qlist">
     {findings.map((item, index) => ( 
        <li key={index}>
        <Severity level={item.severity} />
        <div><strong>{item.message}</strong><code>{item.evidence}
       </code><p>{item.recommendation}</p></div>
        </li>
        ))}
        </ul>
        </section>
        </Page>
        )
       }
       