import { useEffect } from 'react'
import { Link, Navigate, Outlet, Route, Routes, useLocation } from 'react-router-dom'
import Nav from './components/Nav.jsx'
import ScanLayout from './components/ScanLayout.jsx'
import { Page } from './components/ui.jsx'
import Landing from './pages/Landing.jsx'
import NewAssessment from './pages/NewAssessment.jsx'
import Live from './pages/Live.jsx'
import Posture from './pages/Posture.jsx'
import Quantum from './pages/Quantum.jsx'
import Plan from './pages/Plan.jsx'
import Findings from './pages/Findings.jsx'
import Evidence from './pages/Evidence.jsx'
import History from './pages/History.jsx'
import Method from './pages/Method.jsx'
const Shell = () => (
 <>
 <Nav />
 <Outlet />
 </>
)
const NotFound = () => (
 <Page title="This page does not exist" lead="The address may be mistyped,
or the page has moved.">
 <Link className="btn solid" to="/assess">New assessment</Link>
 </Page>
)
export default function App() {
 const { pathname } = useLocation()
 useEffect(() => {
 window.scrollTo(0, 0)
 }, [pathname])
 return (
 <Routes>
 <Route path="/" element={<Landing />} />
 <Route element={<Shell />}>
 <Route path="/assess" element={<NewAssessment />} />
 <Route path="/history" element={<History />} />
 <Route path="/method" element={<Method />} />
 <Route path="/assessment/:id/live" element={<Live />} />
 <Route path="/assessment/:id" element={<ScanLayout />}>
 <Route index element={<Navigate to="posture" replace />} />
 <Route path="posture" element={<Posture />} />
 <Route path="quantum" element={<Quantum />} />
 <Route path="plan" element={<Plan />} />
 <Route path="findings" element={<Findings />} />
 <Route path="evidence" element={<Evidence />} />
 </Route>
 <Route path="*" element={<NotFound />} />
 </Route>
 </Routes>
 )
}