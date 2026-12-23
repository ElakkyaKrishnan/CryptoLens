import { useEffect } from 'react'
import { API } from '../lib/api.js'
export function Page({ title, lead, children, wide }) {
 useEffect(() => {
 document.title = `${title} | CryptoLens`
 }, [title])
 return (
 <main className={wide ? 'page wide' : 'page'}>
 <h1>{title}</h1>
 {lead && <p className="lead">{lead}</p>}
 {children}
 </main>
 )
}
export const Severity = ({ level }) => <span className={`sev ${level}`}>
{level}</span>
export function ErrorBox({ error, onRetry }) {
 return (
 <div className="notice bad" role="alert">
 <p><strong>{error.message}</strong></p>
 {error.status === 0 && (
 <p>
 Start MySQL in XAMPP, then run <code>uvicorn app.main:app --
reload</code> in the backend folder.
 This site expects the backend at <code>{API}</code>.
 </p>
 )}
 {onRetry && <button className="btn" onClick={onRetry}>Try
again</button>}
 </div>
 )
}
export const Loading = ({ text = 'Loading' }) => <p className="loading"
role="status">{text}<i /></p>
// The shelf-life slider is used on two pages, so it lives here
export function YearsSlider({ value, onChange, label = 'How many years must this data stay confidential?' }) {
 return (
    <div className="years">
 <label htmlFor="years">{label}</label>
 <output htmlFor="years">{value} <small>{value === 1 ? 'year' : 'years'}
</small></output>
 <input
 id="years" type="range" min="1" max="50" value={value}
 style={{ '--fill': `${((value - 1) / 49) * 100}%` }}
 onChange={(event) => onChange(Number(event.target.value))}
 />
 <div className="ends"><span>1 year</span><span>50 years</span></div>
 </div>
 )
}