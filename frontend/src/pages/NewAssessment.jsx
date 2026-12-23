import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { ErrorBox, Page, YearsSlider } from '../components/ui.jsx'
import { startDomain, startSnippet, startUpload } from '../lib/api.js'
const MAX_BYTES = 10 * 1024 * 1024
const TABS = [
 ['domain', 'Domain or website'],
 ['code', 'Source code or archive'],
 ['keys', 'Certificate or key files'],
] 
function FilePicker({ file, onPick, hint }) {
    const [over, setOver] = useState(false)
    return (
    <label
    className={over ? 'drop over' : 'drop'}
    onDragOver={(event) => { event.preventDefault(); setOver(true) }}
    onDragLeave={() => setOver(false)}
    onDrop={(event) => {
    event.preventDefault()
    setOver(false)
    if (event.dataTransfer.files[0]) onPick(event.dataTransfer.files[0])
    }}
    >
    <input type="file" onChange={(event) => event.target.files[0] &&
   onPick(event.target.files[0])} />
    <strong>{file ? file.name : 'Choose a file or drop it here'}</strong>
    <span>{file ? `${Math.max(1, Math.round(file.size / 1024))} KB. Choose
   again to replace it.` : hint}</span>
    </label>
    )
   }
   export default function NewAssessment() {
    const navigate = useNavigate()
    const [tab, setTab] = useState('domain')
    const [paste, setPaste] = useState(false)
    const [domain, setDomain] = useState('')
    const [file, setFile] = useState(null)
    const [code, setCode] = useState('')
    const [filename, setFilename] = useState('snippet.py')
    const [years, setYears] = useState(5)
    const [consent, setConsent] = useState(false)
    const [busy, setBusy] = useState(false)
    const [error, setError] = useState(null)
    const pasting = tab === 'code' && paste
    const choose = (next) => {
    setTab(next)
    setFile(null)
    setError(null)
    } 
    const submit = async (event) => {
        event.preventDefault()
        const missing =
        tab === 'domain' ? !domain.trim() && 'Enter the domain you want to assess.'
        : pasting ? (!code.trim() && 'Paste the code you want to assess.') ||
       (!filename.trim() && 'Give the code a file name, so the language is known.')
        : (!file && 'Choose a file to assess.') || (file.size > MAX_BYTES &&
       'This file is larger than 10 MB. Upload a smaller archive.')
        const problem = missing || (!consent && 'Confirm that you are authorizedto assess this asset.')
        if (problem) return setError({ message: problem })
        setBusy(true)
        setError(null)
        try {
        const scan = tab === 'domain' ? await startDomain(domain.trim(), years)
        : pasting ? await startSnippet(code, filename.trim(), years)
        : await startUpload(file, years)
        navigate(`/assessment/${scan.id}/live`)
        } catch (failure) {
        setError(failure)
        setBusy(false)
        }
        return undefined
        }
        return (
        <Page
        title="New assessment"
        lead="Assess the websites, certificates and source code your
       organization owns. You get the weak and quantum-vulnerable cryptography, and
       the fixes ranked by effort."
        >
        <form className="assess" onSubmit={submit} noValidate>
        <div className="tabs" role="group" aria-label="Type of asset">
        {TABS.map(([key, label]) => (
        <button type="button" key={key} aria-pressed={tab === key}
       onClick={() => choose(key)}>{label}</button>
        ))}
        </div>
        <div className="panel"> 
        {tab === 'domain' && (
 <div className="field">
 <label htmlFor="domain">Asset to assess (a domain you own)
</label>
 <input id="domain" type="text" inputMode="url"
autoComplete="url" spellCheck="false" placeholder="yourcompany.com"
 value={domain} onChange={(event) =>
setDomain(event.target.value)} />
 <p className="hint">Passive checks only: TLS, certificate,
security headers, DNS and visible software versions.</p>
 </div>
 )}
 {tab === 'code' && (
 <>
 {paste ? (
 <div className="field">
 <label htmlFor="code">Code to assess</label>
 <textarea id="code" rows="9" spellCheck="false" value=
{code} onChange={(event) => setCode(event.target.value)} />
 <label htmlFor="filename">File name (tells CryptoLens the
language)</label>
 <input id="filename" type="text" spellCheck="false" value=
{filename} onChange={(event) => setFilename(event.target.value)} />
 </div>
 ) : (
 <FilePicker file={file} onPick={setFile} hint="One source
file or a .zip of your project, up to 10 MB" />
 )}
 <button type="button" className="textlink" onClick={() => {
setPaste(!paste); setError(null) }}>
 {paste ? 'Upload a file instead' : 'Paste code instead'}
 </button>
 </>
 )}
 {tab === 'keys' && (
 <FilePicker file={file} onPick={setFile} hint=".pem, .crt, .cer,
.key, .p12 or a .zip of them, up to 10 MB" />
 )}
 <YearsSlider value={years} onChange={setYears} />
 <p className="hint">Traffic recorded today could be decrypted later by a quantum computer, so data that stays confidential longer carries more
risk.</p>
 </div>
 <label className="consent">
 <input type="checkbox" checked={consent} onChange={(event) =>
setConsent(event.target.checked)} />
 I am authorized to assess this asset
 </label>
 {error && <ErrorBox error={error} />}
 <button className="btn solid big" disabled={busy}>{busy ? 'Starting'
: 'Start assessment'}</button>
 </form>
 </Page>
 )
}          