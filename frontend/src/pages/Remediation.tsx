import { useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import {
  Alert, Box, Button, Chip, Dialog, DialogContent, DialogTitle, FormControlLabel, MenuItem, Select, Stack, Switch,
  TextField, Typography,
} from '@mui/material'
import DownloadIcon from '@mui/icons-material/DownloadOutlined'
import { DataGrid, type GridColDef } from '@mui/x-data-grid'
import { updateRemediation, useRemediation, useRemediations, type Remediation as Item, type RemState } from '../api'
import { ErrorBox, Loading, PageHeader } from '../components/common'
import { fmtDate } from '../format'

const LABEL: Record<RemState, string> = {
  open: 'Open', in_progress: 'In progress', fixed: 'Fixed (waiting for rescan)', verified: 'Verified fixed',
  accepted_risk: 'Risk accepted', false_positive: 'False positive',
}
const COLOR: Record<RemState, 'default' | 'warning' | 'info' | 'success' | 'error'> = {
  open: 'error', in_progress: 'warning', fixed: 'info', verified: 'success', accepted_risk: 'default', false_positive: 'default',
}
const ACTIVE: RemState[] = ['open', 'in_progress', 'fixed']
// moves a person may make (verified is set only by a rescan); mirrors the server's rules
const MOVES: Record<RemState, RemState[]> = {
  open: ['in_progress', 'fixed', 'accepted_risk', 'false_positive'],
  in_progress: ['open', 'fixed', 'accepted_risk', 'false_positive'],
  fixed: ['open', 'in_progress'], verified: ['open'], accepted_risk: ['open'], false_positive: ['open'],
}

function Detail({ id, onClose }: { id: string | null; onClose: () => void }) {
  const q = useRemediation(id)
  const qc = useQueryClient()
  const [error, setError] = useState<string | null>(null)
  const it = q.data
  const act = async (b: Parameters<typeof updateRemediation>[1]) => {
    if (!id) return
    setError(null)
    try {
      await updateRemediation(id, b)
      await qc.invalidateQueries()
    } catch (e) {
      setError(String((e as { response?: { data?: { detail?: string } } }).response?.data?.detail ?? e))
    }
  }
  return (
    <Dialog open={!!id} onClose={onClose} maxWidth="sm" fullWidth>
      {it && (
        <>
          <DialogTitle>
            {it.cve_id} <Chip size="small" sx={{ ml: 1 }} color={COLOR[it.state]} label={LABEL[it.state]} />
          </DialogTitle>
          <DialogContent>
            <Stack spacing={1.5} sx={{ mt: 0.5 }}>
              <Typography variant="body2">
                {it.software_name} {it.software_version ?? ''} on <b>{it.hostname}</b> · priority {it.priority}/100 · SLA {it.sla_days} days
                · due {fmtDate(it.due_at)}{it.overdue ? ' (overdue)' : ''}
              </Typography>
              {error && <Alert severity="error">{error}</Alert>}
              <Stack direction="row" spacing={1} sx={{ flexWrap: 'wrap', rowGap: 1 }}>
                {MOVES[it.state].map((s) => (
                  <Button key={s} size="small" variant="outlined" onClick={() => act({ state: s })}>Mark: {LABEL[s]}</Button>
                ))}
              </Stack>
              <TextField size="small" label="Assignee" defaultValue={it.assignee ?? ''} key={`a-${it.updated_at}`}
                         onBlur={(e) => e.target.value !== (it.assignee ?? '') && act({ assignee: e.target.value || null })} />
              <TextField size="small" label="Note" multiline minRows={2} defaultValue={it.note ?? ''} key={`n-${it.updated_at}`}
                         onBlur={(e) => e.target.value !== (it.note ?? '') && act({ note: e.target.value || null })} />
              <Typography variant="subtitle2">History</Typography>
              {it.events.map((e, i) => (
                <Typography key={i} variant="body2" color="text.secondary">
                  {fmtDate(e.at)} · {e.actor === 'rescan' ? 'rescan' : 'person'}: {e.event}
                </Typography>
              ))}
            </Stack>
          </DialogContent>
        </>
      )}
    </Dialog>
  )
}

const columns: GridColDef<Item>[] = [
  { field: 'state', headerName: 'State', width: 190,
    renderCell: (p) => <Chip size="small" color={COLOR[p.row.state]} label={LABEL[p.row.state]} /> },
  { field: 'priority', headerName: 'Priority', type: 'number', width: 90 },
  { field: 'due_at', headerName: 'Due', width: 150,
    renderCell: (p) => (
      <Typography variant="body2" color={p.row.overdue ? 'error.main' : 'text.primary'} sx={{ lineHeight: '52px' }}>
        {fmtDate(p.row.due_at)}{p.row.overdue ? ' · overdue' : p.row.days_left != null ? ` · ${p.row.days_left}d` : ''}
      </Typography>
    ) },
  { field: 'cve_id', headerName: 'CVE', width: 150 },
  { field: 'hostname', headerName: 'Machine', width: 180 },
  { field: 'software_name', headerName: 'Software', flex: 1, minWidth: 220 },
  { field: 'software_version', headerName: 'Version', width: 120 },
  { field: 'assignee', headerName: 'Assignee', width: 150 },
]

export default function Remediation() {
  const [view, setView] = useState<'active' | 'done' | 'all'>('active')
  const [overdueOnly, setOverdueOnly] = useState(false)
  const [selected, setSelected] = useState<string | null>(null)
  const states: RemState[] = view === 'active' ? ACTIVE : view === 'done' ? ['verified', 'accepted_risk', 'false_positive'] : []
  const q = useRemediations(states, overdueOnly)
  if (q.isLoading) return <Loading />
  if (q.error || !q.data) return <ErrorBox error={q.error} />
  const d = q.data
  return (
    <Box>
      <PageHeader
        title="Remediation"
        subtitle="Findings you are fixing: who owns them, when they are due, and whether a rescan confirmed the fix. Start tracking from a finding on the Vulnerabilities page."
        action={
          <Button startIcon={<DownloadIcon />} variant="outlined" href="/api/v1/remediations/export.csv">Export tickets (CSV)</Button>
        }
      />
      <Stack direction="row" spacing={1} sx={{ mb: 2, flexWrap: 'wrap', rowGap: 1, alignItems: 'center' }}>
        {(['open', 'in_progress', 'fixed', 'verified'] as RemState[]).map((s) => (
          <Chip key={s} color={COLOR[s]} variant="outlined" label={`${LABEL[s]}: ${d.by_state[s]}`} />
        ))}
        <Chip color={d.overdue ? 'error' : 'default'} label={`Overdue: ${d.overdue}`} />
        <Select size="small" value={view} onChange={(e) => setView(e.target.value as typeof view)} sx={{ ml: 2 }}>
          <MenuItem value="active">Still being fixed</MenuItem>
          <MenuItem value="done">Closed</MenuItem>
          <MenuItem value="all">All</MenuItem>
        </Select>
        <FormControlLabel control={<Switch checked={overdueOnly} onChange={(e) => setOverdueOnly(e.target.checked)} />} label="Overdue only" />
      </Stack>
      <DataGrid rows={d.items} columns={columns} getRowId={(r) => r.id} autoHeight rowHeight={52} disableRowSelectionOnClick
                onRowClick={(p) => setSelected(p.row.id)} pageSizeOptions={[25, 50, 100]}
                initialState={{ pagination: { paginationModel: { pageSize: 25 } } }}
                localeText={{ noRowsLabel: 'Nothing tracked yet. Open a finding and press "Track fix".' }} />
      <Detail id={selected} onClose={() => setSelected(null)} />
    </Box>
  )
}
