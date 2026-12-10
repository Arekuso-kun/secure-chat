export interface Credentials {
  username: string
  password: string
}

export interface Session {
  username: string
  csrf_token: string
  research_access: boolean
}

export interface ResearchRun {
  run_id: string
  experiment_id: ResearchExperiment
  profile: ResearchProfile
  started_utc: string
  status: "completed" | "completed_with_errors" | "interrupted" | "failed"
  seed: number
  planned_sessions: number
  planned_samples: number
  sessions_recorded: number
  valid_samples: number
  errors: number
}

interface ResearchStatistics {
  scenario: "ws" | "tls12" | "tls13"
  valid_samples: number
  error_count: number
}

export interface RttStatistics extends ResearchStatistics {
  payload_bytes: number
  complete_sessions: number
  median_rtt_ms: number | null
  p95_rtt_ms: number | null
}

export interface HandshakeStatistics extends ResearchStatistics {
  metric: "handshake_ms" | "tcp_connect_ms"
  median_ms: number | null
  p95_ms: number | null
}

export interface ResearchRunDetail {
  run: ResearchRun
  summary: (RttStatistics | HandshakeStatistics)[]
  figures: string[]
  exports: ("csv" | "json")[]
}

export type ResearchExperiment = "E2" | "E3"
export type ResearchProfile = "pilot" | "main"

export const researchExperimentNames: Record<ResearchExperiment, string> = {
  E2: "Latența mesajelor",
  E3: "Comparația handshake-ului TLS 1.2 și TLS 1.3",
}

export const researchModeNames: Record<ResearchProfile, string> = {
  pilot: "Rapid",
  main: "Complet",
}

export interface ResearchJob {
  run_id: string
  experiment_id: ResearchExperiment
  profile: ResearchProfile
  status: "running" | "completed" | "failed"
  phase: "measurement" | "analysis"
  error: string | null
}

export class ApiError extends Error {
  readonly status: number

  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

async function request(path: string, options: RequestInit = {}): Promise<Response> {
  const response = await fetch(path, { ...options, credentials: "same-origin" })
  if (!response.ok) {
    const body: { detail?: unknown } | null = await response.json().catch(() => null)
    const detail = typeof body?.detail === "string" ? body.detail : "Serverul nu a putut procesa cererea."
    throw new ApiError(response.status, detail)
  }
  return response
}

export async function getSession(signal?: AbortSignal): Promise<Session | null> {
  try {
    const response = await request("/api/auth/me", { signal })
    return await response.json()
  } catch (error) {
    if (error instanceof ApiError && error.status === 401) return null
    throw error
  }
}

export async function register(credentials: Credentials): Promise<{ username: string }> {
  const response = await request("/api/auth/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(credentials),
  })
  return response.json()
}

export async function login(credentials: Credentials): Promise<Session> {
  const response = await request("/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(credentials),
  })
  return response.json()
}

export async function logout(csrfToken: string): Promise<void> {
  await request("/api/auth/logout", { method: "POST", headers: { "X-CSRF-Token": csrfToken } })
}

export async function getAvailableUsers(signal?: AbortSignal): Promise<string[]> {
  const response = await request("/api/users", { signal })
  const data: { users: string[] } = await response.json()
  return data.users
}

export function researchRunUrl(runId: string): string {
  return `/api/research/runs/${encodeURIComponent(runId)}`
}

export async function getResearchRun(runId: string, signal: AbortSignal): Promise<ResearchRunDetail> {
  const response = await request(researchRunUrl(runId), { signal })
  return response.json()
}

export async function getCurrentResearchJob(signal: AbortSignal): Promise<ResearchJob | null> {
  const response = await request("/api/research/jobs/current", { signal })
  return response.json()
}

export async function startResearchExperiment(experiment: ResearchExperiment, profile: ResearchProfile, csrfToken: string): Promise<ResearchJob> {
  const response = await request(`/api/research/jobs/${experiment.toLowerCase()}-${profile}`,
    { method: "POST", headers: { "X-CSRF-Token": csrfToken } })
  return response.json()
}

export function errorMessage(error: unknown): string {
  return error instanceof ApiError ? error.message : "Conexiunea cu serverul a eșuat. Încearcă din nou."
}
