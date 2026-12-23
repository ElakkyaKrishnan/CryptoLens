import { Link, NavLink } from 'react-router-dom'
export function Logo() {
 return (
 <Link className="logo" to="/" aria-label="CryptoLens home">
 <svg width="27" height="27" viewBox="0 0 27 27" aria-hidden="true">
 <defs>
 <linearGradient id="logo-edge" x1="0" y1="0" x2="1" y2="1">
 <stop stopColor="#ff8a3d" />
 <stop offset="1" stopColor="#ff3d8b" />
 </linearGradient>
 </defs>
 <path d="M25 9V8a6 6 0 0 0-6-6H8a6 6 0 0 0-6 6v11a6 6 0 0 0 6 6h11a6
6 0 0 0 6-6v-1" fill="none" stroke="url(#logo-edge)" strokeWidth="3" />
 <circle cx="10" cy="13.5" r="1.8" fill="#141414" />
 <circle cx="17" cy="13.5" r="1.8" fill="#141414" />
 </svg>
 CryptoLens
 </Link>
 )
}
export default function Nav() {
 return (
 <header className="nav">
 <Logo />
 <nav aria-label="Main">
 <NavLink to="/assess">New assessment</NavLink>
 <NavLink to="/history">Assessment history</NavLink>
 <NavLink to="/method">How scoring works</NavLink>
 </nav>
 </header>
 )
}
