import { useState } from 'react'
import { Alert, Box, Button, Chip, Paper, Stack, Typography } from '@mui/material'
import { testGateway, useGateway } from '../api'
import { ErrorBox, Loading, PageHeader } from '../components/common'

function Row({ k, v }: { k: string; v: React.ReactNode }) {
  return (
    <Stack direction="row" sx={{ py: 0.8, borderBottom: 1, borderColor: 'divider' }}>
      <Typography sx={{ width: 190, color: 'text.secondary' }}>{k}</Typography>
      <Typography sx={{ fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}>{v}</Typography>
    </Stack>
  )
}

export default function LlmGateway() {
  const { data, error, isLoading } = useGateway()
  const [result, setResult] = useState<Awaited<ReturnType<typeof testGateway>> | null>(null)
  const [busy, setBusy] = useState(false)
  if (error) return <ErrorBox error={error} />
  if (isLoading || !data) return <Loading />
  return (
    <Box>
      <PageHeader title="LLM Gateway" subtitle="The language model, embeddings and tools behind the agents. One OpenAI-compatible endpoint; a local Ollama keeps data on this network." />
      <Stack spacing={2} sx={{ maxWidth: 900 }}>
        <Paper sx={{ p: 2 }}>
          <Stack direction="row" sx={{ justifyContent: 'space-between', alignItems: 'center' }}>
            <Typography variant="h6">Model</Typography>
            <Chip color={data.model_configured ? 'success' : 'warning'} label={data.model_configured ? 'configured' : 'not configured'} />
          </Stack>
          <Row k="Model" v={data.model ?? '-'} />
          <Row k="Endpoint host" v={data.host ?? '-'} />
          <Row k="Embeddings" v={data.embedding} />
          <Row k="Timeout" v={`${data.limits.timeout_seconds} s`} />
          <Row k="Agent limits" v={`${data.limits.max_steps} tool rounds, ${data.limits.max_rows} rows per tool`} />
          <Stack direction="row" spacing={2} sx={{ mt: 2, alignItems: 'center' }}>
            <Button variant="outlined" disabled={busy || !data.model_configured}
              onClick={async () => { setBusy(true); try { setResult(await testGateway()) } finally { setBusy(false) } }}>
              {busy ? 'Testing...' : 'Test connection'}</Button>
            {result && <Alert severity={result.ok ? 'success' : 'error'} sx={{ py: 0 }}>
              {result.ok ? `Replied "${result.reply}" in ${result.seconds} s` : result.error}</Alert>}
          </Stack>
        </Paper>
        <Paper sx={{ p: 2 }}>
          <Typography variant="h6">Knowledge index (RAG)</Typography>
          {Object.entries(data.rag_passages).map(([k, n]) => <Row key={k} k={k} v={`${n.toLocaleString()} passages`} />)}
        </Paper>
        <Paper sx={{ p: 2 }}>
          <Typography variant="h6">Threat data source</Typography>
          <Row k="Source" v={data.threat_source} />
          <Row k="ATI_URL" v={data.ati_url ?? 'not set (own crew data is used)'} />
        </Paper>
        <Paper sx={{ p: 2 }}>
          <Typography variant="h6" sx={{ mb: 1 }}>Agent tools (all read-only)</Typography>
          <Stack direction="row" sx={{ flexWrap: 'wrap', gap: 1 }}>{data.tools.map((t) => <Chip key={t} size="small" variant="outlined" label={t} sx={{ fontFamily: 'var(--font-mono)' }} />)}</Stack>
        </Paper>
      </Stack>
    </Box>
  )
}
