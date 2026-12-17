import { Box, Chip, Paper, Stack, Table, TableBody, TableCell, TableHead, TableRow, Typography } from '@mui/material'
import { useIot } from '../api'
import { ErrorBox, Loading, PageHeader } from '../components/common'

export default function IotOtWatch() {
  const { data, error, isLoading } = useIot()
  if (error) return <ErrorBox error={error} />
  if (isLoading || !data) return <Loading />
  return (
    <Box>
      <PageHeader title="IoT / OT Watch"
        subtitle={`${data.total} industrial, embedded and device CVEs among the ones collected. Matched by code from a vendor list and keywords (SCADA, PLC, HMI, firmware...), not by a model.`} />
      <Paper sx={{ overflow: 'auto' }}>
        <Table size="small">
          <TableHead><TableRow><TableCell>CVE ID</TableCell><TableCell>Device type</TableCell><TableCell>Vendor &amp; product</TableCell>
            <TableCell>Flags</TableCell><TableCell>Risk</TableCell></TableRow></TableHead>
          <TableBody>
            {data.items.map((c) => (
              <TableRow key={c.cve_id} hover>
                <TableCell sx={{ fontFamily: 'var(--font-mono)', whiteSpace: 'nowrap' }}>{c.cve_id}
                  <Typography variant="caption" color="text.secondary" sx={{ display: 'block', maxWidth: 420, whiteSpace: 'normal' }}>{c.description.slice(0, 120)}</Typography></TableCell>
                <TableCell><Chip size="small" variant="outlined" label={c.device_type} /></TableCell>
                <TableCell>{[c.affected_vendor, c.affected_product].filter(Boolean).join(' / ')}</TableCell>
                <TableCell><Stack direction="row" spacing={0.5}>
                  {c.is_cisa_kev && <Chip size="small" color="error" label="KEV" />}
                  {(c.has_public_poc || c.has_nuclei) && <Chip size="small" color="warning" label="PoC" />}</Stack></TableCell>
                <TableCell sx={{ fontFamily: 'var(--font-mono)' }}>{c.ati_score?.toFixed(0) ?? '--'}</TableCell>
              </TableRow>
            ))}
            {data.items.length === 0 && <TableRow><TableCell colSpan={5} align="center">No device CVEs collected yet.</TableCell></TableRow>}
          </TableBody>
        </Table>
      </Paper>
    </Box>
  )
}
