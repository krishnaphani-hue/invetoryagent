import { useState } from 'react'
import { Box, Button, Card, CardContent, Checkbox, FormControlLabel, Stack, Typography } from '@mui/material'
import DescriptionIcon from '@mui/icons-material/DescriptionOutlined'
import TableChartIcon from '@mui/icons-material/TableChartOutlined'
import { PageHeader } from '../components/common'

export default function Reports() {
  const [narrative, setNarrative] = useState(false)
  return (
    <Box>
      <PageHeader title="Reports & Export" subtitle="Everything is built from the database. The optional AI summary is printed in its own labelled box." />
      <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: { xs: '1fr', md: '1fr 1fr' }, maxWidth: 1000 }}>
        <Card><CardContent>
          <Stack spacing={1.5}>
            <DescriptionIcon color="primary" />
            <Typography variant="h6">Executive threat briefing</Typography>
            <Typography variant="body2" color="text.secondary">One printable page: machines, confirmed and to-review findings, KEV and exploit counts, overdue fixes, the ten riskiest findings on your machines and recent Hacker News chatter. Use the browser's Print to save a PDF.</Typography>
            <FormControlLabel control={<Checkbox checked={narrative} onChange={(e) => setNarrative(e.target.checked)} />}
              label="Add an AI-written summary (needs the model; slower)" />
            <Button variant="contained" component="a" target="_blank" href={`/api/v1/ai/reports/briefing?narrative=${narrative}`}>Open briefing</Button>
          </Stack>
        </CardContent></Card>
        <Card><CardContent>
          <Stack spacing={1.5}>
            <TableChartIcon color="primary" />
            <Typography variant="h6">CVE export (CSV)</Typography>
            <Typography variant="body2" color="text.secondary">Every CVE the crew tracks with severity, CVSS, EPSS, KEV, exploit flags and risk score. Opens in Excel.</Typography>
            <Stack direction="row" spacing={1}>
              <Button variant="outlined" component="a" href="/api/v1/ai/reports/cves.csv">All CVEs</Button>
              <Button variant="outlined" component="a" href="/api/v1/ai/reports/cves.csv?kev_only=true">KEV only</Button>
            </Stack>
          </Stack>
        </CardContent></Card>
      </Box>
    </Box>
  )
}
