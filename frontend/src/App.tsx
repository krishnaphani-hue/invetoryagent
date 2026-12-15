import { useEffect, useState, type ReactNode } from 'react'
import { NavLink, Navigate, Route, Routes, useLocation, useNavigate } from 'react-router'
import {
  AppBar, Box, Button, Drawer, IconButton, InputBase, List, ListItemButton, ListItemIcon, ListItemText, ListSubheader,
  Toolbar, Tooltip, Typography, useMediaQuery, useTheme,
} from '@mui/material'
import DashboardIcon from '@mui/icons-material/DashboardOutlined'
import ComputerIcon from '@mui/icons-material/ComputerOutlined'
import AppsIcon from '@mui/icons-material/AppsOutlined'
import LanIcon from '@mui/icons-material/LanOutlined'
import SecurityIcon from '@mui/icons-material/SecurityOutlined'
import ShieldIcon from '@mui/icons-material/AssignmentTurnedInOutlined'
import HistoryIcon from '@mui/icons-material/HistoryOutlined'
import UploadIcon from '@mui/icons-material/UploadFileOutlined'
import AddMachineIcon from '@mui/icons-material/AddToQueueOutlined'
import SearchIcon from '@mui/icons-material/Search'
import TravelExploreIcon from '@mui/icons-material/TravelExploreOutlined'
import RadarIcon from '@mui/icons-material/RadarOutlined'
import PodcastsIcon from '@mui/icons-material/PodcastsOutlined'
import FactoryIcon from '@mui/icons-material/FactoryOutlined'
import ArticleIcon from '@mui/icons-material/ArticleOutlined'
import ShieldMoon2Icon from '@mui/icons-material/PublicOutlined'
import HubIcon from '@mui/icons-material/HubOutlined'
import SmartToyIcon from '@mui/icons-material/SmartToyOutlined'
import ShieldMoonIcon from '@mui/icons-material/GppGoodOutlined'
import DarkIcon from '@mui/icons-material/DarkModeOutlined'
import LightIcon from '@mui/icons-material/LightModeOutlined'
import MenuIcon from '@mui/icons-material/Menu'
import Dashboard from './pages/Dashboard'
import Machines from './pages/Machines'
import MachineDetail from './pages/MachineDetail'
import Software from './pages/Software'
import Ports from './pages/Ports'
import Vulnerabilities from './pages/Vulnerabilities'
import Snapshots from './pages/Snapshots'
import Upload from './pages/Upload'
import Enroll from './pages/Enroll'
import Assistant from './pages/Assistant'
import Remediation from './pages/Remediation'
import CveExplorer from './pages/CveExplorer'
import HuntLauncher from './pages/HuntLauncher'
import OsintRadar from './pages/OsintRadar'
import IotOtWatch from './pages/IotOtWatch'
import Reports from './pages/Reports'
import LlmGateway from './pages/LlmGateway'
import AtiConsole from './pages/AtiConsole'
import { useCrewStatus } from './api'

const DRAWER_WIDTH = 270

type NavItem = { to: string; label: string; title: string; icon: ReactNode }
// Grouped like ATI's Command Center: threat hunting first, then the asset inventory it protects.
const GROUPS: { heading: string; items: NavItem[] }[] = [
  { heading: 'Threat Intelligence', items: [
    { to: '/', label: 'Hunter Dashboard', title: 'Executive Threat Hunter Dashboard', icon: <DashboardIcon /> },
    { to: '/ati', label: 'ATI Command Center', title: 'ATI Command Center (embedded)', icon: <ShieldMoon2Icon /> },
    { to: '/cves', label: 'CVE Explorer', title: 'CVE Explorer', icon: <TravelExploreIcon /> },
    { to: '/hunt', label: 'Hunt Launcher', title: 'Hunt Launcher: threat-intelligence crew', icon: <RadarIcon /> },
    { to: '/osint', label: 'OSINT Radar', title: 'OSINT Radar', icon: <PodcastsIcon /> },
    { to: '/iot-ot', label: 'IoT / OT Watch', title: 'IoT / OT Watch', icon: <FactoryIcon /> },
    { to: '/vulnerabilities', label: 'Vulnerable Software', title: 'Vulnerable Software on Your Machines', icon: <SecurityIcon /> },
    { to: '/remediation', label: 'Remediation', title: 'Remediation Tracking', icon: <ShieldIcon /> },
    { to: '/reports', label: 'Reports & Export', title: 'Reports & Export', icon: <ArticleIcon /> },
  ] },
  { heading: 'Asset Inventory', items: [
    { to: '/machines', label: 'Machines', title: 'Machines', icon: <ComputerIcon /> },
    { to: '/software', label: 'Software', title: 'Installed Software', icon: <AppsIcon /> },
    { to: '/ports', label: 'Ports', title: 'Listening Ports', icon: <LanIcon /> },
    { to: '/snapshots', label: 'Snapshots', title: 'Snapshots', icon: <HistoryIcon /> },
    { to: '/upload', label: 'Upload Excel', title: 'Upload Excel', icon: <UploadIcon /> },
    { to: '/enroll', label: 'Add machine', title: 'Add Machine', icon: <AddMachineIcon /> },
  ] },
  { heading: 'AI', items: [
    { to: '/assistant', label: 'AI Assistant', title: 'AI Assistant (agents + RAG)', icon: <SmartToyIcon /> },
    { to: '/gateway', label: 'LLM Gateway', title: 'LLM Gateway', icon: <HubIcon /> },
  ] },
]
const ALL = GROUPS.flatMap((g) => g.items)

function Clock() {
  const [now, setNow] = useState(new Date())
  useEffect(() => { const t = setInterval(() => setNow(new Date()), 1000); return () => clearInterval(t) }, [])
  return <Typography variant="body2" sx={{ fontFamily: 'var(--font-mono)', color: 'text.secondary', display: { xs: 'none', md: 'block' } }}>
    {now.toLocaleTimeString([], { hour12: false })}
  </Typography>
}

export default function App({ mode, onToggleMode }: { mode: 'light' | 'dark'; onToggleMode: () => void }) {
  const theme = useTheme()
  const desktop = useMediaQuery(theme.breakpoints.up('md'))
  const [open, setOpen] = useState(false)
  const [quick, setQuick] = useState('')
  const loc = useLocation()
  const navigate = useNavigate()
  const crew = useCrewStatus()
  const current = ALL.find((i) => (i.to === '/' ? loc.pathname === '/' : loc.pathname.startsWith(i.to)))
  const running = crew.data?.running
  const cyan = theme.palette.primary.main

  const nav = (
    <Box sx={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }}>
      <Box sx={{ pt: 1.5 }} />
      <Box sx={{ px: 2, pb: 1.5 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.2 }}>
          <ShieldMoonIcon sx={{ color: cyan, fontSize: 34 }} />
          <Box>
            <Typography sx={{ fontWeight: 800, letterSpacing: 0.5, lineHeight: 1.1 }}>
              AI POWER <Box component="span" sx={{ fontSize: 10, border: 1, borderColor: cyan, color: cyan, borderRadius: 1, px: 0.5, ml: 0.5 }}>V1</Box>
            </Typography>
            <Typography variant="caption" color="text.secondary">Threat Intel Command</Typography>
          </Box>
        </Box>
        <Box sx={{ mt: 1.5, display: 'inline-flex', alignItems: 'center', gap: 1, px: 1.2, py: 0.4, borderRadius: 5,
                   border: 1, borderColor: running ? 'warning.main' : 'success.main', fontSize: 11, fontWeight: 700,
                   color: running ? 'warning.main' : 'success.main' }}>
          <Box sx={{ width: 8, height: 8, borderRadius: '50%', bgcolor: 'currentColor',
                     animation: 'pulse 1.6s infinite', '@keyframes pulse': { '50%': { opacity: 0.3 } } }} />
          {running ? 'HUNTER CREW: RUNNING' : 'HUNTER CREW: ONLINE'}
        </Box>
      </Box>
      <List sx={{ px: 1, flexGrow: 1, overflowY: 'auto', minHeight: 0, scrollbarWidth: 'thin' }} disablePadding>
        {GROUPS.map((g) => (
          <Box key={g.heading}>
            <ListSubheader disableSticky sx={{ bgcolor: 'transparent', lineHeight: '30px', fontSize: 11, letterSpacing: 1.2,
                                               textTransform: 'uppercase', color: 'text.disabled' }}>{g.heading}</ListSubheader>
            {g.items.map((item) => (
              <ListItemButton key={item.to} component={NavLink} to={item.to} end={item.to === '/'} onClick={() => setOpen(false)}
                sx={{ borderRadius: 2, mb: 0.4, borderLeft: 3, borderColor: 'transparent',
                      '&.active': { bgcolor: 'action.selected', color: 'primary.main', borderColor: 'primary.main' },
                      '&.active .MuiListItemIcon-root': { color: 'primary.main' } }}>
                <ListItemIcon sx={{ minWidth: 38 }}>{item.icon}</ListItemIcon>
                <ListItemText primary={item.label} />
              </ListItemButton>
            ))}
          </Box>
        ))}
      </List>
      <Box sx={{ p: 2, fontSize: 11, color: 'text.disabled', display: 'flex', flexDirection: 'column' }}>
        <span>Engine: LangGraph agents + RAG</span>
        <span>CVEs: {crew.data ? crew.data.cves.toLocaleString() : '--'} tracked</span>
      </Box>
    </Box>
  )

  return (
    <Box sx={{ display: 'flex', minHeight: '100vh' }}>
      <AppBar position="fixed" color="inherit" elevation={0}
              sx={{ zIndex: (t) => t.zIndex.drawer + 1, borderBottom: 1, borderColor: 'divider', backgroundImage: 'none' }}>
        <Toolbar sx={{ gap: 1.5 }}>
          {!desktop && <IconButton edge="start" onClick={() => setOpen(true)} aria-label="menu"><MenuIcon /></IconButton>}
          <Typography variant="h6" noWrap sx={{ flexGrow: 1, fontWeight: 600, fontSize: { xs: 15, md: 18 } }}>
            {current?.title ?? 'AI Power'}
          </Typography>
          <Box sx={{ display: { xs: 'none', sm: 'flex' }, alignItems: 'center', gap: 1, px: 1.5, py: 0.3, borderRadius: 2,
                     border: 1, borderColor: 'divider', minWidth: 280 }}>
            <SearchIcon fontSize="small" sx={{ color: 'text.secondary' }} />
            <InputBase fullWidth placeholder="Quick search CVE / vendor..." value={quick}
              onChange={(e) => setQuick(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter' && quick.trim()) { navigate(`/cves?q=${encodeURIComponent(quick.trim())}`); setQuick('') } }} />
          </Box>
          <Clock />
          <Button variant="contained" size="small" startIcon={<RadarIcon />} onClick={() => navigate('/hunt')}
                  sx={{ fontWeight: 700, whiteSpace: 'nowrap', display: { xs: 'none', sm: 'inline-flex' },
                        boxShadow: mode === 'dark' ? `0 0 14px ${cyan}66` : undefined }}>
            Launch Threat Hunt
          </Button>
          <Tooltip title={mode === 'light' ? 'Dark mode' : 'Light mode'}>
            <IconButton onClick={onToggleMode}>{mode === 'light' ? <DarkIcon /> : <LightIcon />}</IconButton>
          </Tooltip>
        </Toolbar>
      </AppBar>

      <Drawer variant={desktop ? 'permanent' : 'temporary'} open={desktop || open} onClose={() => setOpen(false)}
        sx={{ width: DRAWER_WIDTH, flexShrink: 0,
              '& .MuiDrawer-paper': { width: DRAWER_WIDTH, boxSizing: 'border-box', backgroundImage: 'none',
                                      display: 'flex', flexDirection: 'column', overflow: 'hidden' } }}>
        {desktop && <Toolbar />}
        {nav}
      </Drawer>

      <Box component="main" sx={{ flexGrow: 1, minWidth: 0, p: { xs: 2, md: 3 } }}>
        <Toolbar />
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/ati" element={<AtiConsole />} />
          <Route path="/cves" element={<CveExplorer />} />
          <Route path="/hunt" element={<HuntLauncher />} />
          <Route path="/osint" element={<OsintRadar />} />
          <Route path="/iot-ot" element={<IotOtWatch />} />
          <Route path="/reports" element={<Reports />} />
          <Route path="/gateway" element={<LlmGateway />} />
          <Route path="/machines" element={<Machines />} />
          <Route path="/machines/:id" element={<MachineDetail />} />
          <Route path="/software" element={<Software />} />
          <Route path="/ports" element={<Ports />} />
          <Route path="/vulnerabilities" element={<Vulnerabilities />} />
          <Route path="/remediation" element={<Remediation />} />
          <Route path="/snapshots" element={<Snapshots />} />
          <Route path="/upload" element={<Upload />} />
          <Route path="/enroll" element={<Enroll />} />
          <Route path="/assistant" element={<Assistant />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Box>
    </Box>
  )
}
