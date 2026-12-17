import { Alert, Box, Button, Chip, Paper, Stack, Typography } from '@mui/material'
import RadarIcon from '@mui/icons-material/RadarOutlined'
import { startCrew, useCrewStatus } from '../api'
import { PageHeader } from '../components/common'

const PIPELINE = [
  ['plan', 'Plan', 'Which installed products still need CVE data'],
  ['kev', 'CISA KEV', 'Confirmed exploited vulnerabilities'],
  ['collect', 'NVD collect', 'CVEs for the planned products'],
  ['epss', 'EPSS', 'Exploit probability scores'],
  ['hunt', 'Exploit hunt', 'Nuclei templates and public PoC lists'],
  ['osint', 'OSINT radar', 'Hacker News chatter and ransomware victims'],
  ['classify', 'AI link labels', 'Model labels advisory links (code verifies)'],
  ['score', 'Risk score', 'Transparent 0-100 score per CVE'],
  ['correlate', 'Asset match', 'NVD version ranges against installed software'],
] as const
const COLOR = { ok: 'success', skipped: 'default', error: 'error' } as const

export default function HuntLauncher() {
  const { data, refetch } = useCrewStatus()
  const steps = new Map((data?.last_run?.steps ?? []).map((s) => [s.step, s]))
  return (
    <Box>
      <PageHeader title="Hunt Launcher"
        subtitle="The threat-intelligence crew collects CVE data for the software installed on your machines, hunts exploits, scores them and matches them to your assets."
        action={<Button variant="contained" size="large" startIcon={<RadarIcon />} disabled={data?.running}
          onClick={async () => { await startCrew(); refetch() }}>{data?.running ? 'Hunt running...' : 'Launch Threat Hunt'}</Button>} />
      <Alert severity="info" sx={{ mb: 2 }}>
        A hunt sends the main word of up to 15 installed product names (for example "chrome") to NIST NVD to find their CVEs. No host names or versions leave this server.
      </Alert>
      <Paper sx={{ p: 2, mb: 2, maxWidth: 900, bgcolor: '#05080f', fontFamily: 'var(--font-mono)', fontSize: 13, minHeight: 90 }}>
        <Typography variant="caption" color="text.disabled" sx={{ display: 'block', mb: 0.5 }}>LIVE TERMINAL</Typography>
        {(data?.running ? data.live : (data?.last_run?.steps ?? []).map((s) => ({ ...s, at: '' }))).map((s, i) => (
          <Box key={i} sx={{ color: s.status === 'error' ? 'error.main' : s.status === 'skipped' ? 'text.disabled' : 'success.main' }}>
            {s.at ? `[${new Date(s.at).toLocaleTimeString([], { hour12: false })}] ` : ''}{s.step.toUpperCase()} {s.status}: {s.detail}
          </Box>
        ))}
        {data?.running && <Box sx={{ color: 'warning.main' }}>working...</Box>}
        {!data?.running && !data?.last_run && <Box color="text.disabled">No hunt has run yet.</Box>}
      </Paper>
      <Stack spacing={1.5} sx={{ maxWidth: 900 }}>
        {PIPELINE.map(([key, label, what], i) => {
          const s = steps.get(key)
          return (
            <Paper key={key} sx={{ p: 2, display: 'flex', gap: 2, alignItems: 'center' }}>
              <Typography sx={{ fontFamily: 'var(--font-mono)', color: 'text.disabled', width: 24 }}>{i + 1}</Typography>
              <Box sx={{ flexGrow: 1 }}>
                <Typography sx={{ fontWeight: 600 }}>{label}</Typography>
                <Typography variant="body2" color="text.secondary">{what}</Typography>
                {s?.detail && <Typography variant="body2" sx={{ fontFamily: 'var(--font-mono)', mt: 0.5, wordBreak: 'break-word' }}>{s.detail}</Typography>}
              </Box>
              {data?.running && !s ? <Chip size="small" label="waiting" variant="outlined" /> :
                s ? <Chip size="small" color={COLOR[s.status as keyof typeof COLOR] ?? 'default'} label={s.status} /> : null}
            </Paper>
          )
        })}
      </Stack>
    </Box>
  )
}
