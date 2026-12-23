import { useEffect, useState } from 'react'
import { useOutletContext } from 'react-router-dom'
import { Page } from '../components/ui.jsx'
import { cbomUrl, reportUrl, validateCbom } from '../lib/api.js'
import { describeAsset, plural, typeLabel } from '../lib/describe.js'
export default function Evidence() {
 const { scan, assets, years } = useOutletContext()
 const [check, setCheck] = useState(null)
 useEffect(() => {
 let active = true
 validateCbom(scan.id)
 .then((result) => active && setCheck(result))
 .catch((error) => active && setCheck({ valid: false, message:
error.message }))
 return () => { active = false }
 }, [scan.id])
 const items = assets.filter((a) => !['scan_note',
'upload_summary'].includes(a.asset_type))
 return (
 <Page title="Audit evidence" lead="Files your auditors can keep, built
from this assessment.">
 <div className="exports">
 <section>
 <h2>Cryptographic inventory (CBOM)</h2>
 <p>A machine-readable list of the algorithms, certificates, keys
and protocols found, in the CycloneDX 1.6 standard.</p>
 <p className={`check ${check ? (check.valid ? 'ok' : 'no') : ''}`}
role="status">{check ? check.message : 'Validating against the CycloneDX schema'}</p>
 <a className="btn solid" href={cbomUrl(scan.id)}>Download CBOM</a>
 </section>
 <section> 
<h2>Assessment report</h2>
 <p>The score, assumptions, remediation plan and findings on one
printable page. To keep it as a PDF, open it and print.</p>
 <p className="check">Uses a confidentiality period of
{plural(years, 'year')}</p>
 <div className="row">
 <a className="btn solid" href={reportUrl(scan.id, years)}
target="_blank" rel="noreferrer">Open report</a>
 <a className="btn" href={reportUrl(scan.id, years,
true)}>Download HTML</a>
 </div>
 </section>
 </div>
 <section>
 <h2>{plural(items.length, 'item')} collected</h2>
 {items.length === 0 ? <p>No cryptography was found in this asset.</p>
: (
 <div className="scroll">
 <table>
 <thead><tr><th>Type</th><th>What was found</th><th>Where</th>
<th>Quantum-vulnerable</th></tr></thead>
 <tbody>
 {items.map((asset) => (
 <tr key={asset.id}>
 <td>{typeLabel(asset.asset_type)}</td>
 <td>{describeAsset(asset)}</td>
 <td><code>{asset.location}</code></td>
 <td>{asset.quantum_vulnerable === true ? 'Yes' :
asset.quantum_vulnerable === false ? 'No' : 'Not rated'}</td>
 </tr>
 ))}
 </tbody>
 </table>
 </div>
 )}
 </section>
 </Page>
 )
}
