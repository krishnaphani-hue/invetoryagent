import { StrictMode, useMemo, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { CssBaseline, ThemeProvider, createTheme } from '@mui/material'
import App from './App'

// Every page re-fetches its data every 5 minutes so the dashboard shows recent deliveries without a reload.
const REFRESH_MS = 5 * 60_000

const queryClient = new QueryClient({
  defaultOptions: { queries: { retry: 1, refetchOnWindowFocus: false, refetchInterval: REFRESH_MS } },
})

function readMode(): 'light' | 'dark' {
  try {
    const saved = localStorage.getItem('theme-mode')
    if (saved === 'light' || saved === 'dark') return saved
  } catch { /* storage unavailable */ }
  return 'dark' // ATI's Command Center look is dark first
}

function Root() {
  const [mode, setMode] = useState<'light' | 'dark'>(readMode)
  const theme = useMemo(
    () => createTheme({
      palette: mode === 'dark'
        ? {
            mode, primary: { main: '#00f0ff', contrastText: '#04121a' }, secondary: { main: '#a855f7' },
            error: { main: '#ff0055' }, warning: { main: '#f59e0b' }, success: { main: '#10b981' }, info: { main: '#38bdf8' },
            background: { default: '#080c14', paper: '#0e1626' }, divider: '#1e293b',
            text: { primary: '#f8fafc', secondary: '#94a3b8', disabled: '#64748b' },
          }
        : { mode, primary: { main: '#1565c0' }, background: { default: '#f4f6f9' } },
      shape: { borderRadius: 10 },
      typography: { fontFamily: "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" },
      components: {
        MuiCard: { defaultProps: { variant: 'outlined' }, styleOverrides: { root: { backgroundImage: 'none' } } },
        MuiPaper: { defaultProps: { variant: 'outlined' }, styleOverrides: { root: { backgroundImage: 'none' } } },
        MuiTableCell: { styleOverrides: { head: { textTransform: 'uppercase', fontSize: 11, letterSpacing: 0.8, fontWeight: 700 } } },
        MuiCssBaseline: { styleOverrides: { ':root': { '--font-mono': "'JetBrains Mono', 'Cascadia Mono', 'Courier New', monospace" } } },
      },
    }),
    [mode],
  )
  const toggle = () => {
    const next = mode === 'light' ? 'dark' : 'light'
    setMode(next)
    try { localStorage.setItem('theme-mode', next) } catch { /* ignore */ }
  }
  return (
    <ThemeProvider theme={theme}>
      <CssBaseline />
      <QueryClientProvider client={queryClient}>
        <BrowserRouter>
          <App mode={mode} onToggleMode={toggle} />
        </BrowserRouter>
      </QueryClientProvider>
    </ThemeProvider>
  )
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <Root />
  </StrictMode>,
)
