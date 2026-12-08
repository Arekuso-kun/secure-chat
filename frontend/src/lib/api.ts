export interface Credentials {
  username: string
  password: string
}

export interface Session {
  username: string
  csrf_token: string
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

export function errorMessage(error: unknown): string {
  return error instanceof ApiError ? error.message : "Conexiunea cu serverul a eșuat. Încearcă din nou."
}
