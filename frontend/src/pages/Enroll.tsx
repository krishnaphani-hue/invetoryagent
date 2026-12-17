import { useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import axios from 'axios'
import {
  Alert, Box, Button, Card, CardContent, Chip, IconButton, Paper, Stack, Table, TableBody, TableCell, TableHead,
  TableRow, ToggleButton, ToggleButtonGroup, Tooltip, Typography,
} from '@mui/material'
import ContentCopyIcon from '@mui/icons-material/ContentCopyOutlined'
import DownloadIcon from '@mui/icons-material/DownloadOutlined'
import { decideEnrollment, useEnrollments, useEnrollStatus, type Enrollment } from '../api'
import { ErrorBox, Loading, PageHeader } from '../components/common'
import { fmtDate } from '../format'

const STATUS_COLOR = { pending: 'warning', approved: 'success', rejected: 'default', unsupported: 'error' } as const
const STATUS_LABEL = { pending: 'Waiting for you', approved: 'Approved', rejected: 'Rejected', unsupported: 'No package fits' } as const

function aiLine(e: Enrollment): string | null {
  const ai = e.ai
  if (!ai || !ai.ran) return null
  if (ai.error) return 'AI did not answer; rules only'
  const read = `${ai.os_family} / ${ai.arch}`
  if (e.source === 'rules+ai') return `AI filled in a missing field (${read})`
  return ai.agrees ? `AI agrees (${read})` : `AI differs (${read}); the report's own fields were used`
}

function Row({ e, onChanged }: { e: Enrollment; onChanged: () => void }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const caption = (e.facts.os_caption as string | undefined) || e.os_family
  const build = e.facts.os_build as number | undefined
  const ai = aiLine(e)

  const decide = async (action: 'approve' | 'reject') => {
    setBusy(true); setError(null)
    try { await decideEnrollment(e.id, action); onChanged() }
    catch (err) {
      setError(axios.isAxiosError(err) && typeof err.response?.data?.detail === 'string' ? err.response.data.detail : 'Request failed.')
    } finally { setBusy(false) }
  }

  return (
    <TableRow sx={{ verticalAlign: 'top' }}>
      <TableCell>
        <Typography variant="body2" sx={{ fontWeight: 600 }}>{e.hostname ?? 'unknown'}</Typography>
        <Typography variant="caption" color="text.secondary">{fmtDate(e.created_at)}{e.remote_addr ? ` · ${e.remote_addr}` : ''}</Typography>
      </TableCell>
      <TableCell>
        <Typography variant="body2">{caption}{build ? ` (build ${build})` : ''}</Typography>
        <Typography variant="caption" color="text.secondary">architecture: {e.arch}</Typography>
      </TableCell>
      <TableCell>
        {e.variant ? <Chip size="small" label={e.variant} variant="outlined" /> : <Typography variant="body2">none</Typography>}
        {e.notes.map((n, i) => <Typography key={i} variant="caption" color="text.secondary" sx={{ display: 'block', mt: 0.5 }}>{n}</Typography>)}
        {e.warnings.map((w, i) => <Typography key={i} variant="caption" color="warning.main" sx={{ display: 'block' }}>{w}</Typography>)}
        {ai && <Typography variant="caption" color="text.secondary" sx={{ display: 'block' }}>{ai}</Typography>}
      </TableCell>
      <TableCell>
        <Chip size="small" color={STATUS_COLOR[e.status]} label={STATUS_LABEL[e.status]} />
        {e.package_sha256 && (
          <Tooltip title={`SHA-256 of the approved package: ${e.package_sha256}`}>
            <Typography variant="caption" sx={{ display: 'block', mt: 0.5, fontFamily: 'monospace' }}>{e.package_sha256.slice(0, 16)}…</Typography>
          </Tooltip>
        )}
        {e.status === 'approved' && <Typography variant="caption" color="text.secondary">downloaded {e.downloads}×</Typography>}
      </TableCell>
      <TableCell align="right">
        <Stack direction="row" spacing={1} sx={{ justifyContent: 'flex-end' }}>
          {(e.status === 'pending' || e.status === 'approved') && (
            <Button size="small" variant={e.status === 'pending' ? 'contained' : 'outlined'} disabled={busy} onClick={() => decide('approve')}>
              {e.status === 'pending' ? 'Approve' : 'Re-approve'}
            </Button>
          )}
          {e.status === 'approved' && (
            <Button size="small" startIcon={<DownloadIcon />} href={`/api/v1/enroll/${e.id}/package`}>{e.variant && !e.variant.startsWith("windows") ? "tar.gz" : "ZIP"}</Button>
          )}
          {(e.status === 'pending' || e.status === 'approved') && (
            <Button size="small" color="inherit" disabled={busy} onClick={() => decide('reject')}>
              {e.status === 'approved' ? 'Revoke' : 'Reject'}
            </Button>
          )}
        </Stack>
        {error && <Typography variant="caption" color="error" sx={{ display: 'block', mt: 0.5 }}>{error}</Typography>}
      </TableCell>
    </TableRow>
  )
}

export default function Enroll() {
  const queryClient = useQueryClient()
  const status = useEnrollStatus()
  const list = useEnrollments()
  const origin = window.location.origin
  const command =
    `iwr -UseBasicParsing ${origin}/api/v1/enroll/bootstrap.ps1 -OutFile bootstrap.ps1\n` +
    `powershell -ExecutionPolicy Bypass -File .\\bootstrap.ps1 -Install`
  const unixCommand =
    `curl -fsSO ${origin}/api/v1/enroll/bootstrap.sh
` +
    `sudo sh bootstrap.sh --install`
  const [os, setOs] = useState<'windows' | 'unix'>('windows')
  const shown = os === 'windows' ? command : unixCommand
  const [copied, setCopied] = useState(false)
  const copy = async () => {
    try { await navigator.clipboard.writeText(shown); setCopied(true); setTimeout(() => setCopied(false), 2000) } catch { /* clipboard blocked */ }
  }
  const refresh = () => { queryClient.invalidateQueries({ queryKey: ['enrollments'] }) }

  return (
    <>
      <PageHeader
        title="Add machine"
        subtitle="A new machine reports its operating system and CPU, the server picks the matching agent package, and you approve it before anything is downloaded."
      />

      {status.data && !status.data.can_build && (
        <Alert severity="warning" sx={{ mb: 2 }}>
          Packages cannot be built yet:
          <Box component="ul" sx={{ m: 0, pl: 3 }}>{status.data.problems.map((p) => <li key={p}>{p}</li>)}</Box>
        </Alert>
      )}
      {status.data && <Alert severity="info" sx={{ mb: 2 }}>{status.data.warning}</Alert>}

      <Card sx={{ mb: 3 }}>
        <CardContent>
          <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>
            1. On the new machine{' '}
            <ToggleButtonGroup size="small" exclusive value={os} onChange={(_, v) => v && setOs(v)} sx={{ ml: 1 }}>
              <ToggleButton value="windows">Windows (PowerShell)</ToggleButton>
              <ToggleButton value="unix">Linux / macOS (sh)</ToggleButton>
            </ToggleButtonGroup>
          </Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>
            The script sends facts only (OS name, build, CPU, admin or not, computer name), waits for your approval here,
            downloads the package, checks its SHA-256 and unpacks it. It installs nothing unless you add <code>{os === 'windows' ? '-Install' : '--install'}</code>.
            On Linux/macOS the script also reports the package manager, init system and Python version, and the server builds an installer
            for exactly that machine (systemd timer, launchd or cron).
            Use the server's network address instead of <code>{origin}</code> if the machine cannot reach this one.
          </Typography>
          <Paper variant="outlined" sx={{ p: 1.5, display: 'flex', alignItems: 'flex-start', gap: 1 }}>
            <Box component="pre" sx={{ m: 0, flex: 1, overflowX: 'auto', fontSize: 13 }}>{shown}</Box>
            <Tooltip title={copied ? 'Copied' : 'Copy'}><IconButton size="small" onClick={copy} aria-label="copy command"><ContentCopyIcon fontSize="small" /></IconButton></Tooltip>
          </Paper>
          <Typography variant="subtitle1" sx={{ fontWeight: 600, mt: 2 }}>2. Approve below, then install on that machine</Typography>
          <Typography variant="body2" color="text.secondary">
            Approving builds the package and fixes its SHA-256. Run <code>install.ps1</code> from an administrator PowerShell
            (or run the script again with <code>-Install</code>). The machine then appears under Machines after its first collection.
          </Typography>
        </CardContent>
      </Card>

      {list.isLoading && <Loading />}
      {list.error && <ErrorBox error={list.error} />}
      {list.data && list.data.items.length === 0 && <Alert severity="info">No machine has asked for the agent yet.</Alert>}
      {list.data && list.data.items.length > 0 && (
        <Paper sx={{ overflowX: 'auto' }}>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>Machine</TableCell><TableCell>Detected</TableCell><TableCell>Package</TableCell>
                <TableCell>Status</TableCell><TableCell align="right">Decision</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>{list.data.items.map((e) => <Row key={e.id} e={e} onChanged={refresh} />)}</TableBody>
          </Table>
        </Paper>
      )}
    </>
  )
}
