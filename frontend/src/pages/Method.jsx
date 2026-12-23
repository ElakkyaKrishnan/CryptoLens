// These numbers mirror backend/app/analysis/scoring.py and quantum.py. Change them together.
import { Page, Severity } from '../components/ui.jsx'
const WEIGHTS = [
 ['critical', 25, 'An expired certificate'],
 ['high', 12, 'MD5 or DES in source code'],
 ['medium', 5, 'A missing content security policy'],
 ['low', 2, 'A missing CAA record'],
 ['info', 0, 'A note with nothing to fix'],
]
const CONFIDENCE = [
 ['High', 'Counted in full', 'Counted in full', 'Counted in full'],
 ['Medium', 'Counted in full', 'Three quarters', 'Half'],
 ['Low', 'Counted in full', 'Two fifths', 'Not counted'],
]
export default function Method() {
 return (
 <Page title="How scoring works" lead="The score starts at 100%. Each
finding takes points away, depending on how serious it is and how certain
CryptoLens is about it.">
 <section>
 <h2>How serious it is</h2>
 <table>
 <thead><tr><th>Severity</th><th>Points removed</th><th>Example</th>
</tr></thead>
 <tbody>{WEIGHTS.map(([level, points, example]) => <tr key={level}>
<td><Severity level={level} /></td><td>{points}</td><td>{example}</td></tr>)}
</tbody>
 </table>
 <p>One type of finding can remove at most 35 points, and quantum
findings at most 20. That stops one noisy area from hiding everything else.
</p>
 </section>
 <section>
 <h2>How certain it is</h2>
 <p>Some evidence is direct, such as an expiry date. Some is a clue,
such as a version banner that a server could fake. So you get a range instead
of one number.</p>
 <div className="scroll">
 <table>
 <thead><tr><th>Confidence</th><th>Low end of range</th><th>Score
 shown</th><th>High end of range</th></tr></thead>
 <tbody>{CONFIDENCE.map((row) => <tr key={row[0]}>{row.map((cell,
i) => <td key={i}>{cell}</td>)}</tr>)}</tbody>
 </table>
 </div>
 <p>Each check that could not run lowers the low end by 3 more points,
because something may have been missed.</p>
 </section>
 <section>
 <h2>How quantum risk is judged</h2>
 <p>CryptoLens adds the years your data must stay confidential to an
assumed 3 years of migration. It compares the total with an assumed 15 years
until a quantum computer can break RSA and elliptic curves.</p>
 <ul className="plain">
 <li>Total of 15 years or less: key exchange risk is <Severity
level="low" /></li>
 <li>Up to 5 years past that point: <Severity level="medium" /></li>
 <li>More than 5 years past it: <Severity level="high" /></li>
 </ul>
 <p>Both figures are assumptions, and every report states them.</p>
 </section>
 <section>
 <h2>What it does not do</h2>
 <p>CryptoLens uses passive checks. It does not try to break in, and
it does not prove that an asset has no weaknesses. Software findings based on
version numbers are potential, because vendors often patch without changing
the version.</p>
 </section>
 </Page>
 )
}