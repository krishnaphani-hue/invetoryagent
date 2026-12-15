import { useState } from 'react'
import { Alert, Box, Button, Chip, Paper, Stack, TextField, Typography } from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { askAssistant, getCrewStatus, startCrew, type AiAnswer } from '../api'
import { PageHeader } from '../components/common'

type Turn = { question: string; answer?: AiAnswer; error?: string }

const EXAMPLES = ['How many machines are online?', 'Which machines have Chrome installed?', 'What are the riskiest CVEs right now?', 'What is overdue in remediation?']

export default function Assistant() {
  const [turns, setTurns] = useState<Turn[]>([])
  const [text, setText] = useState('')
  const [busy, setBusy] = useState(false)
  const crew = useQuery({ queryKey: ['crew'], queryFn: getCrewStatus, refetchInterval: (q) => (q.state.data?.running ? 3000 : 30000) })

  const send = async (q: string) => {
    if (!q.trim() || busy) return
    setBusy(true)
    setText('')
    const i = turns.length
    setTurns((t) => [...t, { question: q }])
    try {
      const answer = await askAssistant(q)
      setTurns((t) => t.map((x, k) => (k === i ? { ...x, answer } : x)))
    } catch (e) {
      setTurns((t) => t.map((x, k) => (k === i ? { ...x, error: String(e) } : x)))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Box>
      <PageHeader title="AI assistant" subtitle="Agents answer from read-only lookups of this server's data and docs. They never change anything." />
      <Stack spacing={2} sx={{ maxWidth: 900 }}>
        <Paper variant="outlined" sx={{ p: 2 }}>
          <Stack direction="row" spacing={2} sx={{ alignItems: 'center', justifyContent: 'space-between' }}>
            <Box>
              <Typography sx={{ fontWeight: 600 }}>Threat-intelligence crew</Typography>
              <Typography variant="body2" color="text.secondary">
                {crew.data ? `${crew.data.cves} CVEs known, ${crew.data.kev} confirmed exploited. ` : ''}
                {crew.data?.running ? 'Running...' : crew.data?.last_run ? `Last run: ${crew.data.last_run.state}` : 'Never run.'}
              </Typography>
            </Box>
            <Button variant="outlined" disabled={crew.data?.running}
              onClick={async () => { await startCrew(); crew.refetch() }}>Run crew</Button>
          </Stack>
          {crew.data?.last_run?.steps.map((s) => (
            <Typography key={s.step} variant="body2" color={s.status === 'error' ? 'error' : 'text.secondary'}>
              {s.step}: {s.status}{s.detail ? ` - ${s.detail}` : ''}
            </Typography>
          ))}
        </Paper>
        {turns.length === 0 && (
          <Stack direction="row" spacing={1} sx={{ flexWrap: 'wrap', gap: 1 }}>
            {EXAMPLES.map((e) => <Chip key={e} label={e} onClick={() => send(e)} />)}
          </Stack>
        )}
        {turns.map((t, i) => (
          <Paper key={i} variant="outlined" sx={{ p: 2 }}>
            <Typography sx={{ fontWeight: 600 }}>{t.question}</Typography>
            {t.error && <Alert severity="error" sx={{ mt: 1 }}>{t.error}</Alert>}
            {!t.answer && !t.error && <Typography color="text.secondary" sx={{ mt: 1 }}>Thinking...</Typography>}
            {t.answer && (
              <>
                <Typography sx={{ mt: 1, whiteSpace: 'pre-wrap' }}>{t.answer.answer}</Typography>
                <Stack direction="row" spacing={1} sx={{ mt: 1, flexWrap: 'wrap', gap: 1 }}>
                  {t.answer.route && <Chip size="small" label={`agent: ${t.answer.route}`} />}
                  {[...new Set(t.answer.tools_used)].map((n) => <Chip key={n} size="small" variant="outlined" label={n} />)}
                  {t.answer.agent && !t.answer.grounded && <Chip size="small" color="warning" label="unverified" />}
                </Stack>
                {t.answer.passages.map((p, k) => (
                  <Typography key={k} variant="body2" color="text.secondary" sx={{ mt: 1 }}>
                    <b>{p.source}</b>: {p.text.slice(0, 300)}
                  </Typography>
                ))}
              </>
            )}
          </Paper>
        ))}
        <Stack direction="row" spacing={1}>
          <TextField fullWidth size="small" value={text} placeholder="Ask about machines, software, CVEs, remediation or how the system works"
            onChange={(e) => setText(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && send(text)} />
          <Button variant="contained" disabled={busy || !text.trim()} onClick={() => send(text)}>Ask</Button>
        </Stack>
      </Stack>
    </Box>
  )
}
