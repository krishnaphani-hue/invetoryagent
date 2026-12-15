import axios from 'axios'
import { keepPreviousData, useQuery } from '@tanstack/react-query'

// indexes: null sends arrays as ?a=1&a=2 (what FastAPI expects), not ?a[]=1&a[]=2
export const http = axios.create({ baseURL: '/api/v1', paramsSerializer: { indexes: null } })

// ---------- types (mirror backend/app/routers/read.py) ----------
export type Section = 'software' | 'ports' | 'processes' | 'services'

export interface Snapshot {
  id: string
  machine_id: string
  hostname?: string
  source: string
  filename: string | null
  collected_at: string
  received_at: string
  software_count: number | null
  port_count: number | null
  process_count: number | null
  service_count: number | null
  extra: Record<string, unknown> | null
}

export interface Machine {
  id: string
  hostname: string | null
  os: string | null
  first_seen: string
  last_seen: string | null
  extra: Record<string, unknown> | null
  online: boolean
  criticality: 'critical' | 'high' | 'medium' | 'low' | null
  environment: 'production' | 'staging' | 'development' | 'test' | null
  asset_owner: string | null
  snapshot_count: number
  software_count?: number | null
  port_count?: number | null
  process_count?: number | null
  service_count?: number | null
}

export interface Stats {
  machines: number
  online: number
  online_minutes: number
  period_hours: number
  snapshots_recent: number
  unique_apps: number
  exposed_ports: number
  top_software: { name: string; publisher: string | null; machine_count: number }[]
  top_ports: { protocol: string | null; port: number; machine_count: number; exposed: boolean }[]
  recent_snapshots: Snapshot[]
}

/** Dashboard filters (query parameters of GET /stats). Empty = no filter. */
export interface StatsFilters {
  machine_id: string[]
  os: string
  status: '' | 'online' | 'offline'
  hours: number
}

export interface SectionResponse<T> {
  snapshot: Snapshot | null
  included: boolean
  items: T[]
}

export interface SoftwareRow { id: number; name: string; version: string | null; publisher: string | null; extra: unknown }
export interface PortRow {
  id: number; protocol: string | null; local_address: string | null; port: number; pid: number | null
  process_name: string | null; path: string | null; version: string | null; exposed: boolean; extra: unknown
}
export interface ProcessRow { id: number; name: string; pid: number | null; path: string | null; version: string | null; extra: unknown }
export interface ServiceRow {
  id: number; name: string; display_name: string | null; status: string | null; start_type: string | null; extra: unknown
}

export interface MachineRef { id: string; hostname: string | null; local_address?: string | null; version?: string | null }
export interface FleetSoftware { name: string; publisher: string | null; version: string | null; machine_count: number; machines: MachineRef[] }
export interface FleetPort {
  protocol: string | null; port: number; process_name: string | null; machine_count: number; exposed: boolean; machines: MachineRef[]
}

// ---------- threat intelligence (mirror backend/app/routers/threat.py) ----------
export type VulnStatus = 'vulnerable' | 'review' | 'ruled_out'
export interface PortRef { protocol: string | null; port: number; exposed: boolean }
export interface Vulnerability {
  machine_id: string; hostname: string | null
  software_name: string; software_version: string | null; publisher: string | null
  cve_id: string; status: VulnStatus; reason: string | null; risk: number
  severity: string | null; cvss_v3: number | null; epss: number | null
  is_cisa_kev: boolean; has_public_poc: boolean; has_metasploit: boolean; has_nuclei: boolean
  vulnerable_range: string | null; fixed_version: string | null
  matched_vendor: string | null; matched_product: string | null; ai_summary: string | null
  match_source: 'name' | 'ai' // 'ai' = found only through the AI name translator's vendor:product suggestion
  confidence: 'high' | 'medium' | 'low'
  fix_check: 'below_fixed' | 'at_or_above_fixed' | 'no_fixed_version' | 'unknown'
  ati_score: number | null
  criticality: Machine['criticality']; environment: Machine['environment']; asset_owner: string | null
  remediation: { id: string; state: string; due_at: string; overdue: boolean } | null
  exposed: boolean; ports: PortRef[]
}
export interface VulnFilters {
  status: 'actionable' | VulnStatus | 'all'
  kev_only: boolean
  exploit_only: boolean
  q: string
}
export interface VulnSummary {
  findings: number; machines: number; applications: number; cves: number
  vulnerable: number; review: number; kev: number; exploit: number
  by_severity: Record<string, number>
  top_cves: { cve_id: string; severity: string | null; cvss_v3: number | null; is_cisa_kev: boolean; risk: number; machines: number; software: string }[]
}
/** One group of findings = one installed program version; `facts` is built by the server, `note` is the AI's reason. */
export interface TriageItem {
  rank: number; software_name: string; software_version: string | null
  machines: number; cves: number; vulnerable: number; review: number; unchecked: number
  kev: number; exploit: number; max_risk: number; facts: string; note: string | null
}
export interface Triage {
  ai: 'off' | 'working' | 'ready' | 'failed'; model: string | null; total_groups: number; items: TriageItem[]
}
export interface ThreatStatus {
  enabled: boolean; ati_url: string | null; poll_minutes: number; max_range_lookups: number
  cached_ranges: number; stored_findings: number
  running: boolean; last_run: string | null; last_error: string | null
  last_result: { applications: number; candidate_cves: number; lookups: number; lookup_errors: number; lookups_pending: number
                 vulnerable: number; review: number; ruled_out: number } | null
}

export interface UploadResult {
  filename: string
  snapshots: { snapshot_id: string; machine_id: string; hostname: string | null; collected_at: string; counts: Record<string, number | null> }[]
}
export interface UploadError { sheet: string | null; row: number | null; error: string }

// ---------- hooks ----------
const get = async <T,>(url: string, params?: object) => (await http.get<T>(url, { params })).data

export const useStats = (f: StatsFilters) =>
  useQuery({
    queryKey: ['stats', f],
    queryFn: () => get<Stats>('/stats', {
      machine_id: f.machine_id.length ? f.machine_id : undefined,
      os: f.os || undefined,
      status: f.status || undefined,
      hours: f.hours,
    }),
    placeholderData: keepPreviousData, // keep the page while new filter results load
  })

export const useMachines = () =>
  useQuery({ queryKey: ['machines'], queryFn: () => get<{ total: number; items: Machine[] }>('/machines', { limit: 5000 }) })

export const useMachine = (id: string) =>
  useQuery({ queryKey: ['machine', id], queryFn: () => get<Machine>(`/machines/${id}`) })

export const useMachineSnapshots = (id: string) =>
  useQuery({ queryKey: ['machine-snapshots', id], queryFn: () => get<{ items: Snapshot[] }>(`/machines/${id}/snapshots`) })

export const useMachineSection = <T,>(id: string, section: Section, snapshotId: string) =>
  useQuery({
    queryKey: ['machine-section', id, section, snapshotId],
    queryFn: () => get<SectionResponse<T>>(`/machines/${id}/${section}`, snapshotId ? { snapshot_id: snapshotId } : undefined),
  })

export const useSnapshots = () =>
  useQuery({ queryKey: ['snapshots'], queryFn: () => get<{ items: Snapshot[] }>('/snapshots', { limit: 2000 }) })

export const useFleetSoftware = () =>
  useQuery({ queryKey: ['fleet-software'], queryFn: () => get<{ items: FleetSoftware[] }>('/software') })

export const useFleetPorts = () =>
  useQuery({ queryKey: ['fleet-ports'], queryFn: () => get<{ items: FleetPort[] }>('/ports') })

export const useVulnerabilities = (f: VulnFilters) =>
  useQuery({
    queryKey: ['vulnerabilities', f],
    queryFn: () => get<{ total: number; items: Vulnerability[] }>('/vulnerabilities', {
      status: f.status, kev_only: f.kev_only || undefined, exploit_only: f.exploit_only || undefined,
      q: f.q || undefined, limit: 10000,
    }),
    placeholderData: keepPreviousData,
  })

export const useVulnSummary = () =>
  useQuery({ queryKey: ['vulnerability-summary'], queryFn: () => get<VulnSummary>('/vulnerabilities/summary') })

/** "Fix these first". The AI order arrives a few seconds after the first (formula) answer, so poll until it does. */
export const useTriage = () =>
  useQuery({
    queryKey: ['vulnerability-triage'],
    queryFn: () => get<Triage>('/vulnerabilities/triage', { limit: 8 }),
    refetchInterval: (q) => (q.state.data?.ai === 'working' ? 3000 : false),
  })

/** Polls faster while a scan is running. */
export const useThreatStatus = () =>
  useQuery({
    queryKey: ['threat-status'],
    queryFn: () => get<ThreatStatus>('/vulnerabilities/status'),
    refetchInterval: (q) => (q.state.data?.running ? 3000 : 30000),
  })

export const startThreatScan = async () => (await http.post('/vulnerabilities/scan')).data

// ---------- machine enrollment (backend/app/routers/enroll.py) ----------
export interface EnrollAi {
  ran: boolean
  model?: string
  os_family?: string
  arch?: string
  confidence?: number
  agrees?: boolean
  error?: string
}

export interface Enrollment {
  id: string
  created_at: string
  hostname: string | null
  remote_addr: string | null
  status: 'pending' | 'approved' | 'rejected' | 'unsupported'
  variant: string | null
  decided_at: string | null
  package_sha256: string | null
  package_bytes: number | null
  downloads: number
  facts: Record<string, unknown>
  os_family: string
  arch: string
  supported: boolean
  emulated: boolean
  source: 'rules' | 'rules+ai'
  notes: string[]
  warnings: string[]
  ai: EnrollAi | null
}

export interface EnrollStatus {
  can_build: boolean
  problems: string[]
  ai_enabled: boolean
  agent_dir: string
  local_only: boolean
  variants: { id: string; label: string }[]
  warning: string
}

export const useEnrollStatus = () =>
  useQuery({ queryKey: ['enroll-status'], queryFn: () => get<EnrollStatus>('/enroll/status') })

/** New requests arrive from other machines, so poll. */
export const useEnrollments = () =>
  useQuery({
    queryKey: ['enrollments'],
    queryFn: () => get<{ items: Enrollment[] }>('/enroll'),
    refetchInterval: 5000,
  })

export const decideEnrollment = async (id: string, action: 'approve' | 'reject') =>
  (await http.post<Enrollment>(`/enroll/${id}/${action}`)).data

export type MachineProfile = Pick<Machine, 'criticality' | 'environment' | 'asset_owner'>
export const saveMachineProfile = async (id: string, body: Partial<MachineProfile>) =>
  (await http.patch<MachineProfile>(`/machines/${id}/profile`, body)).data

export type RemState = 'open' | 'in_progress' | 'fixed' | 'verified' | 'accepted_risk' | 'false_positive'
export interface Remediation {
  id: string; machine_id: string; hostname: string | null; software_name: string; software_version: string | null
  cve_id: string; state: RemState; priority: number; sla_days: number; due_at: string; assignee: string | null
  note: string | null; created_at: string; updated_at: string; fixed_at: string | null; verified_at: string | null
  overdue: boolean; days_left: number | null
}
export interface RemediationList { total: number; overdue: number; by_state: Record<RemState, number>; items: Remediation[] }
export interface RemediationDetail extends Remediation { events: { at: string; actor: string; event: string }[] }
export const useRemediations = (state: RemState[], overdueOnly: boolean) =>
  useQuery({
    queryKey: ['remediations', state, overdueOnly],
    queryFn: () => get<RemediationList>('/remediations', { state, overdue_only: overdueOnly }),
    refetchInterval: 30_000,
  })
export const useRemediation = (id: string | null) =>
  useQuery({ queryKey: ['remediation', id], enabled: !!id, queryFn: () => get<RemediationDetail>(`/remediations/${id}`) })
export const trackFinding = async (b: { machine_id: string; software_name: string; cve_id: string; assignee?: string }) =>
  (await http.post<Remediation>('/remediations', b)).data
export const updateRemediation = async (id: string, b: { state?: RemState; assignee?: string | null; note?: string | null }) =>
  (await http.patch<Remediation>(`/remediations/${id}`, b)).data

export type AiPassage = { source: string; kind: string; score: number; text: string }
export type AiAnswer = {
  answer: string; route: string | null; tools_used: string[]; grounded: boolean; agent: boolean; passages: AiPassage[]
}
export const askAssistant = async (question: string) => (await http.post<AiAnswer>('/ai/chat', { question })).data

export type CrewStatus = {
  running: boolean; cves: number; kev: number
  critical: number; pocs: number; live: { step: string; status: string; detail: string; at: string }[]
  last_run: null | { id: number; state: string; started_at: string; finished_at: string | null; steps: { step: string; status: string; detail: string }[] }
}
export const getCrewStatus = async () => (await http.get<CrewStatus>('/ai/crew/status')).data
export const startCrew = async () => (await http.post('/ai/crew/run')).data

export type CrewCve = {
  cve_id: string; affected_vendor: string | null; affected_product: string | null; severity: string | null
  cvss_v3_score: number | null; epss_score: number | null; is_cisa_kev: boolean; has_public_poc: boolean
  has_nuclei: boolean; has_metasploit: boolean; ati_score: number | null; ai_summary: string | null
  published: string | null; description: string
}
export type CveFilters = { q: string; severity: string; kev_only: boolean; poc_only: boolean; sort: string; offset: number }
export const useCrewCves = (f: CveFilters, limit = 25) =>
  useQuery({
    queryKey: ['crew-cves', f, limit],
    queryFn: () => get<{ total: number; items: CrewCve[] }>('/ai/crew/cves', { ...f, limit }),
    placeholderData: keepPreviousData,
  })
export const useCrewStatus = () =>
  useQuery({ queryKey: ['crew'], queryFn: getCrewStatus, refetchInterval: (q) => (q.state.data?.running ? 3000 : 30000) })

export type OsintItem = { cve_id: string | null; title: string; url: string; detail: string | null; score: number | null; seen_at: string | null }
export type OsintData = { counts: Record<string, number>; stories: OsintItem[]; ransomware: OsintItem[] }
export const useOsint = () => useQuery({ queryKey: ['osint'], queryFn: () => get<OsintData>('/ai/crew/osint', { limit: 60 }) })

export type IotItem = CrewCve & { device_type: string }
export const useIot = () => useQuery({ queryKey: ['iot'], queryFn: () => get<{ total: number; items: IotItem[] }>('/ai/crew/iot', { limit: 150 }) })

export type Gateway = {
  model_configured: boolean; model: string | null; host: string | null; embedding: string; rag_passages: Record<string, number>
  tools: string[]; ati_url: string | null; threat_source: string; limits: { max_steps: number; max_rows: number; timeout_seconds: number }
}
export const useGateway = () => useQuery({ queryKey: ['gateway'], queryFn: () => get<Gateway>('/ai/gateway') })
export const testGateway = async () => (await http.post<{ ok: boolean; seconds?: number; reply?: string; error?: string }>('/ai/gateway/test')).data
