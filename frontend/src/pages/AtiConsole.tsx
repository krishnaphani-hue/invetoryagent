import { useState } from 'react'
import { Alert, Box, Button, Tab, Tabs } from '@mui/material'
import OpenInNewIcon from '@mui/icons-material/OpenInNew'
import { useGateway } from '../api'
import { ErrorBox, Loading, PageHeader } from '../components/common'

// ATI's own views (hash routes of its Command Center), shown inside this dashboard.
const VIEWS = [
  ['dashboard', 'Hunter Dashboard'], ['cves', 'CVE Explorer'], ['scans', 'Hunt Launcher'], ['osint', 'OSINT Radar'],
  ['iot-ot', 'IoT / OT'], ['reports', 'Reports'], ['assets', 'Owned Assets'], ['inventory', 'Asset Inventory'],
  ['ai', 'AI Assistant'], ['system', 'LLM Gateway'],
] as const

export default function AtiConsole() {
  const { data, error, isLoading } = useGateway()
  const [view, setView] = useState<string>('dashboard')
  if (error) return <ErrorBox error={error} />
  if (isLoading || !data) return <Loading />
  const base = data.ati_url?.replace(/\/$/, '')
  if (!base) return <Alert severity="info">ATI_URL is not set in .env, so there is no ATI Command Center to show. Set it to your ATI server (for example http://127.0.0.1:8001) and restart.</Alert>
  const src = `${base}/#${view}`
  return (
    <Box>
      <PageHeader title="ATI Command Center" subtitle={`Advanced-Threat-Intelligence at ${base}, embedded with all of its views`}
        action={<Button startIcon={<OpenInNewIcon />} href={src} target="_blank" rel="noreferrer noopener">Open in its own tab</Button>} />
      <Tabs value={view} onChange={(_, v) => setView(v)} variant="scrollable" scrollButtons="auto" sx={{ mb: 1, borderBottom: 1, borderColor: 'divider' }}>
        {VIEWS.map(([key, label]) => <Tab key={key} value={key} label={label} />)}
      </Tabs>
      <Box component="iframe" key={view} src={src} title="ATI Command Center"
        sx={{ width: '100%', height: 'calc(100vh - 250px)', minHeight: 520, border: 1, borderColor: 'divider', borderRadius: 2, bgcolor: '#080c14' }} />
      <Alert severity="info" sx={{ mt: 1 }}>
        If the frame stays blank, ATI is not running at that address or your browser cannot reach it. ATI's AI Assistant tab needs ATI restarted after the clone's changes.
      </Alert>
    </Box>
  )
}
