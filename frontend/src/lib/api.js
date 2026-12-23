// Every call to the FastAPI backend goes through this file.
export const API = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000'
export class ApiError extends Error {
 constructor(message, status) {
 super(message)
 this.status = status // 0 means the backend could not be reached
 }
}
async function request(path, options) {
 let response
 try {
 response = await fetch(API + path, options)
 } catch (error) {
 if (error.name === 'AbortError') throw error
 throw new ApiError('The CryptoLens backend is not answering.', 0)
 }
 const body = await response.json().catch(() => null)
 if (!response.ok) {
 // FastAPI sends a string for our own errors and a list for validation
errors
 const detail = body?.detail
 const message = Array.isArray(detail)
 ? detail.map((item) => item.msg).join('. ')
 : detail || `The backend returned an error (${response.status}).`
 throw new ApiError(message, response.status)
 }
 return body
}
const postJson = (path, data) =>
 request(path, {
 method: 'POST',
 headers: { 'Content-Type': 'application/json' },
 body: JSON.stringify(data), 
})
export const startDomain = (url, years) =>
 postJson('/scans/url', { url, data_lifetime_years: years, consent: true })
export const startSnippet = (code, filename, years) =>
 postJson('/scans/snippet', { code, filename, data_lifetime_years: years,
consent: true })
export function startUpload(file, years) {
 const form = new FormData()
 form.append('file', file)
 form.append('data_lifetime_years', years)
 form.append('consent', 'true')
 return request('/scans/upload', { method: 'POST', body: form })
}
export const listScans = () => request('/scans')
export const getScan = (id) => request(`/scans/${id}`)
export const getAssets = (id) => request(`/scans/${id}/assets`)
export const getReport = (id, years, signal) =>
 request(`/scans/${id}/report?data_lifetime_years=${years}`, { signal })
export const getRoadmap = (id, years, signal) =>
 request(`/scans/${id}/roadmap?data_lifetime_years=${years}`, { signal })
export const validateCbom = (id) => request(`/scans/${id}/cbom/validate`)
export const cbomUrl = (id) => `${API}/scans/${id}/cbom?download=true`
export const reportUrl = (id, years, download) =>
 `${API}/scans/${id}/export/report?data_lifetime_years=${years}${download ?
'&download=true' : ''}`

