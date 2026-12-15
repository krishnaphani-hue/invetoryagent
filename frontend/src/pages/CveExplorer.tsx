import { useSearchParams } from 'react-router'
import {
  Box, Button, Checkbox, Chip, FormControlLabel, LinearProgress, MenuItem, Paper, Stack, Table, TableBody, TableCell,
  TableHead, TableRow, TextField, Typography,
} from '@mui/material'
import { useCrewStatus, useCrewCves, type CveFilters } from '../api'
import { ErrorBox, PageHeader } from '../components/common'

const PAGE = 25
const SEV_COLOR: Record<string, 'error' | 'warning' | 'info' | 'default'> = { critical: 'error', high: 'warning', medium: 'info', low: 'default' }

function Score({ v }: { v: number | null }) {
  if (v == null) return <Typography variant="body2" color="text.disabled">--</Typography>
  const color = v >= 80 ? 'error.main' : v >= 60 ? 'warning.main' : v >= 35 ? 'info.main' : 'text.secondary'
  return (
    <Box sx={{ minWidth: 90 }}>
      <Typography variant="body2" sx={{ fontFamily: 'var(--font-mono)', color, fontWeight: 700 }}>{v.toFixed(0)}</Typography>
      <LinearProgress variant="determinate" value={Math.min(100, v)} sx={{ height: 4, borderRadius: 2, '& .MuiLinearProgress-bar': { bgcolor: color } }} />
    </Box>
  )
}

export default function CveExplorer() {
  const [params, setParams] = useSearchParams()
  const f: CveFilters = {
    q: params.get('q') ?? '', severity: params.get('severity') ?? '', kev_only: params.get('kev') === '1',
    poc_only: params.get('poc') === '1', sort: params.get('sort') ?? 'risk_score', offset: Number(params.get('offset') ?? 0),
  }
  const set = (patch: Record<string, string | null>) => {
    const p = new URLSearchParams(params)
    Object.entries({ offset: '0', ...patch }).forEach(([k, v]) => (v ? p.set(k, v) : p.delete(k)))
    setParams(p, { replace: true })
  }
  const { data, error, isFetching } = useCrewCves(f, PAGE)
  const status = useCrewStatus()
  if (error) return <ErrorBox error={error} />
  const total = data?.total ?? 0

  return (
    <Box>
      <PageHeader title="CVE Explorer"
        subtitle={`${status.data?.cves.toLocaleString() ?? '--'} CVEs collected by the crew for the software installed on your machines`} />
      <Paper sx={{ p: 2, mb: 2 }}>
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={2} sx={{ alignItems: { md: 'center' }, flexWrap: 'wrap' }}>
          <TextField size="small" label="Search CVE ID, vendor, product, text" value={f.q} sx={{ minWidth: 300 }}
            onChange={(e) => set({ q: e.target.value || null })} />
          <TextField select size="small" label="Severity" value={f.severity} sx={{ minWidth: 150 }}
            onChange={(e) => set({ severity: e.target.value || null })}>
            <MenuItem value="">All severities</MenuItem>
            {['Critical', 'High', 'Medium', 'Low'].map((s) => <MenuItem key={s} value={s}>{s}</MenuItem>)}
          </TextField>
          <TextField select size="small" label="Sort by" value={f.sort} sx={{ minWidth: 170 }}
            onChange={(e) => set({ sort: e.target.value === 'risk_score' ? null : e.target.value })}>
            <MenuItem value="risk_score">Risk score</MenuItem>
            <MenuItem value="cvss_v3">CVSS score</MenuItem>
            <MenuItem value="epss">EPSS probability</MenuItem>
            <MenuItem value="published">Published date</MenuItem>
          </TextField>
          <FormControlLabel control={<Checkbox checked={f.kev_only} onChange={(e) => set({ kev: e.target.checked ? '1' : null })} />} label="CISA KEV" />
          <FormControlLabel control={<Checkbox checked={f.poc_only} onChange={(e) => set({ poc: e.target.checked ? '1' : null })} />} label="Public exploit" />
          <Button size="small" onClick={() => setParams({}, { replace: true })}>Reset</Button>
        </Stack>
      </Paper>
      {isFetching && <LinearProgress sx={{ mb: 1 }} />}
      <Paper sx={{ overflow: 'auto' }}>
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>CVE ID</TableCell><TableCell>Severity / CVSS</TableCell><TableCell>EPSS</TableCell>
              <TableCell>Vendor &amp; product</TableCell><TableCell>Exploit weaponization</TableCell><TableCell>Risk</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {data?.items.map((c) => (
              <TableRow key={c.cve_id} hover>
                <TableCell sx={{ fontFamily: 'var(--font-mono)', whiteSpace: 'nowrap' }}>
                  {c.cve_id}
                  {c.description && <Typography variant="caption" color="text.secondary" sx={{ display: 'block', maxWidth: 380, whiteSpace: 'normal' }}>{c.description.slice(0, 110)}</Typography>}
                </TableCell>
                <TableCell>
                  {c.severity ? <Chip size="small" color={SEV_COLOR[c.severity.toLowerCase()] ?? 'default'} label={c.severity} /> : <Chip size="small" variant="outlined" label="n/a" />}
                  {c.cvss_v3_score != null && <Typography variant="caption" sx={{ ml: 1, fontFamily: 'var(--font-mono)' }}>{c.cvss_v3_score}</Typography>}
                </TableCell>
                <TableCell sx={{ fontFamily: 'var(--font-mono)' }}>{c.epss_score != null ? `${(c.epss_score * 100).toFixed(1)}%` : 'NA'}</TableCell>
                <TableCell>{[c.affected_vendor, c.affected_product].filter(Boolean).join(' / ') || '-'}</TableCell>
                <TableCell>
                  <Stack direction="row" spacing={0.5} sx={{ flexWrap: 'wrap', gap: 0.5 }}>
                    {c.is_cisa_kev && <Chip size="small" color="error" label="KEV" />}
                    {c.has_public_poc && <Chip size="small" color="warning" label="PoC" />}
                    {c.has_nuclei && <Chip size="small" color="secondary" label="Nuclei" />}
                    {c.has_metasploit && <Chip size="small" color="secondary" label="Metasploit" />}
                    {!(c.is_cisa_kev || c.has_public_poc || c.has_nuclei || c.has_metasploit) && <Typography variant="caption" color="text.disabled">none found</Typography>}
                  </Stack>
                </TableCell>
                <TableCell><Score v={c.ati_score} /></TableCell>
              </TableRow>
            ))}
            {data && data.items.length === 0 && <TableRow><TableCell colSpan={6} align="center">No CVEs match. Run the crew from Hunt Launcher to collect some.</TableCell></TableRow>}
          </TableBody>
        </Table>
      </Paper>
      <Stack direction="row" spacing={2} sx={{ mt: 2, alignItems: 'center', justifyContent: 'space-between' }}>
        <Typography variant="body2" color="text.secondary">
          Showing {total ? f.offset + 1 : 0}-{Math.min(f.offset + PAGE, total)} of {total.toLocaleString()}
        </Typography>
        <Stack direction="row" spacing={1}>
          <Button size="small" variant="outlined" disabled={f.offset === 0} onClick={() => set({ offset: String(Math.max(0, f.offset - PAGE)) })}>Previous</Button>
          <Button size="small" variant="outlined" disabled={f.offset + PAGE >= total} onClick={() => set({ offset: String(f.offset + PAGE) })}>Next</Button>
        </Stack>
      </Stack>
    </Box>
  )
}
