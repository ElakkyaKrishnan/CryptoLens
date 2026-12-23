// Turns the raw backend data into plain text for the pages.
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']
export const CATEGORY_LABEL = {
 weak: 'Weak cryptography',
 expired: 'Certificate validity',
 quantum: 'Quantum-vulnerable', 
 config: 'Configuration',
 software: 'Software',
 secret: 'Exposed secret',
}
const TYPE_LABEL = {
 certificate: 'Certificate',
 protocol: 'Protocol',
 cipher: 'Cipher',
 private_key: 'Private key',
 public_key: 'Public key',
 keystore: 'Keystore',
 code_match: 'Source code',
 http_response: 'Web response',
 cookie: 'Cookie',
 protection: 'Protection',
 dns: 'DNS',
 software: 'Software',
 upload_summary: 'Upload',
 scan_note: 'Check failed',
}
export const typeLabel = (type) => TYPE_LABEL[type] || type.replaceAll('_', ' ')
export const plural = (count, one, many = one + 's') => `${count} ${count ===
1 ? one : many}`
export const targetName = (target) => target.replace(/^(upload|snippet): /,
'').replace(/^https?:\/\//, '').replace(/\/$/, '')
export const kindLabel = { url: 'Domain', file: 'Files', code: 'Source code'
}
export function formatDate(value, withTime = true) {
 if (!value) return ''
 const options = { day: 'numeric', month: 'short', year: 'numeric' }
 if (withTime) Object.assign(options, { hour: 'numeric', minute: '2-digit'
})
 return new Date(value).toLocaleString('en-IN', options)
}
// One line describing what a scanner found
export function describeAsset(asset) {
    const raw = asset.raw || {}
 const size = asset.key_size ? ` ${asset.key_size}-bit` : ''
 switch (asset.asset_type) {
 case 'certificate':
 return `${asset.algorithm || 'Unknown'}${size}
certificate${asset.not_after ? `, valid until ${formatDate(asset.not_after,
false)}` : ''}`
 case 'protocol':
 return `${asset.algorithm}: ${(raw.status || 'unknown').replaceAll('_',
' ')}`
 case 'cipher':
 return asset.algorithm
 case 'http_response':
 return `Security headers read (status ${raw.status})`
 case 'cookie':
 return `Cookie ${asset.algorithm}`
 case 'protection':
 return `${asset.algorithm} in front of the site`
 case 'dns':
 return raw.records?.length ? `CAA: ${plural(raw.records.length,
'record')} found` : 'CAA: no records found'
 case 'upload_summary':
 return `${plural(raw.files_read ?? 0, 'file')}
read${raw.skipped?.length ? `, ${raw.skipped.length} skipped` : ''}`
 case 'private_key':
 return raw.encrypted ? 'Encrypted private key' : `${asset.algorithm ||
'Unknown'}${size} private key, not encrypted`
 case 'keystore':
 return `${asset.algorithm} file`
 case 'scan_note':
 return `${asset.algorithm}: ${raw.error || 'could not run'}`
 case 'software':
 return `${asset.algorithm}${raw.version ? ` ${raw.version}` : ''}`
 default:
 return `${asset.algorithm || typeLabel(asset.asset_type)}${size}`
 }
}
// What the assessment confirmed is already in place. Only facts in the saved assets count.
export function strengths(assets) {
 const list = []
 const protocols = Object.fromEntries( 
    assets.filter((a) => a.asset_type === 'protocol').map((a) =>
        [a.algorithm, a.raw?.status]),
         )
         if (protocols['TLSv1.3'] === 'supported') list.push('TLS 1.3 is enabled')
         if (protocols['TLSv1.0'] === 'not_supported' && protocols['TLSv1.1'] ===
        'not_supported')
         list.push('TLS 1.0 and 1.1 are switched off')
         if (assets.some((a) => a.asset_type === 'certificate' &&
        a.raw?.verification?.ok === true))
         list.push('The certificate chain and host name are verified')
         const http = assets.find((a) => a.asset_type === 'http_response')?.raw
         if (http?.http_to_https?.result === true) list.push('Plain HTTP is redirected to HTTPS')
         const headers = http?.security_headers || {}
         if (headers['strict-transport-security']) list.push('HSTS is set')
         if (headers['content-security-policy']) list.push('A content security policy is set')
         if (assets.some((a) => a.asset_type === 'dns' && a.raw?.records?.length))
        list.push('CAA records limit who can issue certificates')
         return list
        }
        // Points each fix wins back, in roadmap order. Taken from the backend's own re-scoring.
        export function withGains(roadmap) {
         let previous = roadmap.start_estimate
         return roadmap.actions.map((action) => {
         const gain = action.score_after - previous
         previous = action.score_after
         return { ...action, gain }
         }) 
        }        