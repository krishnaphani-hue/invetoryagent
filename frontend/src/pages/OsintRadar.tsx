import { Box, Chip, Link, Paper, Stack, Typography } from '@mui/material'
import { useOsint, type OsintItem } from '../api'
import { ErrorBox, Loading, PageHeader } from '../components/common'
import { timeAgo } from '../format'

function Feed({ title, hint, items, kind }: { title: string; hint: string; items: OsintItem[]; kind: 'hn' | 'rw' }) {
  return (
    <Paper sx={{ p: 2 }}>
      <Typography variant="h6" sx={{ fontWeight: 600 }}>{title}</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 1.5 }}>{hint}</Typography>
      <Stack spacing={1.2}>
        {items.map((o) => (
          <Box key={o.url} sx={{ borderLeft: 3, borderColor: kind === 'hn' ? 'warning.main' : 'error.main', pl: 1.5 }}>
            <Link href={o.url} target="_blank" rel="noreferrer noopener" underline="hover" sx={{ fontWeight: 600 }}>{o.title}</Link>
            <Stack direction="row" spacing={1} sx={{ alignItems: 'center', flexWrap: 'wrap', mt: 0.3 }}>
              {o.cve_id && <Chip size="small" label={o.cve_id} sx={{ fontFamily: 'var(--font-mono)' }} />}
              {o.score != null && <Typography variant="caption" color="text.secondary">{o.score} points</Typography>}
              {o.detail && <Typography variant="caption" color="text.secondary">{o.detail}</Typography>}
              {o.seen_at && <Typography variant="caption" color="text.disabled">{timeAgo(o.seen_at)}</Typography>}
            </Stack>
          </Box>
        ))}
        {items.length === 0 && <Typography color="text.secondary">Nothing collected yet. Launch a threat hunt.</Typography>}
      </Stack>
    </Paper>
  )
}

export default function OsintRadar() {
  const { data, error, isLoading } = useOsint()
  if (error) return <ErrorBox error={error} />
  if (isLoading || !data) return <Loading />
  return (
    <Box>
      <PageHeader title="OSINT Radar"
        subtitle={`${data.counts.hn ?? 0} Hacker News stories naming tracked CVEs, ${data.counts.ransomware ?? 0} recent ransomware victims. Public sources only; only CVE ids are sent out.`} />
      <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: { xs: '1fr', lg: '1fr 1fr' } }}>
        <Feed kind="hn" title="Hacker News: CVE chatter" hint="Stories that name one of the riskiest CVEs you track" items={data.stories} />
        <Feed kind="rw" title="Ransomware leak sites" hint="Recent victims from ransomware.live (not linked to a CVE)" items={data.ransomware} />
      </Box>
    </Box>
  )
}
