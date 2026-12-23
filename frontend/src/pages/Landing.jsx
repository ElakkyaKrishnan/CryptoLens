import { lazy, Suspense, useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Logo } from '../components/Nav.jsx'
const Robot = lazy(() => import('../components/Robot.jsx')) // three.js loads after the text
const LINES = [
 'Your Cryptographic Security, One Step Ahead.',
 'Make Your Cryptography Visible. Make Your Future Resilient.',
 'Beyond Encryption. Into Quantum-Safe Security.',
 'Every Asset. Every Algorithm. Every Risk. One Clear View.',
]
const reducedMotion = () => window.matchMedia('(prefers-reduced-motion:reduce)').matches
// Types a line, holds it, deletes it, then moves on to the next one
function useTypedLines() {
 const [text, setText] = useState(() => (reducedMotion() ? LINES[0] : ''))
 useEffect(() => { 
    if (reducedMotion()) return undefined
    let line = 0
    let length = 0
    let deleting = false
    let timer
    const tick = () => {
    const full = LINES[line]
    length = deleting ? Math.max(0, length - 2) : length + 1
    setText(full.slice(0, length))
    let wait = deleting ? 14 : 38
    if (!deleting && length === full.length) {
    deleting = true
    wait = 2600
    } else if (deleting && length === 0) {
    deleting = false
    line = (line + 1) % LINES.length
    wait = 250
    }
    timer = setTimeout(tick, wait)
    }
    timer = setTimeout(tick, 600)
    return () => clearTimeout(timer)
    }, [])
    return text
   }
   export default function Landing() {
    const navigate = useNavigate()
    const text = useTypedLines()
    const [leaving, setLeaving] = useState(false)
    const timer = useRef()
    useEffect(() => {
    document.title = 'CryptoLens'
    return () => clearTimeout(timer.current)
    }, [])
    // The camera glides in to the robot's face, then the product opens
    const enter = () => {
    if (leaving) return
    setLeaving(true)
    timer.current = setTimeout(() => navigate('/assess'), reducedMotion() ? 0
   : 1000)
    } 
    return (
        <main className={leaving ? 'landing leaving' : 'landing'}>
        <i className="guide" style={{ left: '17%' }} />
        <i className="guide" style={{ left: '50%' }} />
        <i className="guide" style={{ left: '83%' }} />
        <Suspense fallback={null}><Robot view={leaving ? 'close' : 'intro'}
       face={leaving ? 'happy' : 'eyes'} /></Suspense>
        <header className="landing-nav"><Logo /></header>
        <div className="quote">
        <span className="mark" aria-hidden="true">“</span>
        <p aria-hidden="true">{text}<i className="caret" /></p>
        <p className="sr-only">{LINES.join(' ')}</p>
        </div>
        <h1 aria-label="CryptoLens"><span>Crypto</span><span>Lens</span></h1>
        <button className="enter" onClick={enter}>
        Assess your cryptography
        <svg width="18" height="12" viewBox="0 0 18 12" aria-hidden="true">
       <path d="M0 6h16M11 1l5 5-5 5" fill="none" stroke="currentColor"
       strokeWidth="1.5" /></svg>
        </button>
        </main>
        )
       }
          