import { useEffect, useState } from "react"
import { ResearchControls } from "@/components/ResearchControls"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import {
  ApiError, errorMessage, getResearchRun, researchExperimentNames, researchModeNames, researchRunUrl,
  type ResearchRunDetail, type Session,
} from "@/lib/api"

const transports = { ws: "WS", tls12: "TLS 1.2", tls13: "TLS 1.3" }
const figureLabels: Record<string, string> = {
  "rtt_by_payload.png": "Mediana și percentila 95 a RTT-ului după dimensiunea mesajului",
  "rtt_session_medians.png": "Distribuția medianelor RTT pe sesiune",
  "handshake_and_tcp.png": "Distribuția timpului de handshake TLS și a timpului de conectare TCP",
}
const date = new Intl.DateTimeFormat("ro-RO", { dateStyle: "short", timeStyle: "short" })
const count = new Intl.NumberFormat("ro-RO")
const duration = new Intl.NumberFormat("ro-RO", { minimumFractionDigits: 3, maximumFractionDigits: 3 })

function displayTime(value: number | null) {
  return value === null ? "—" : duration.format(value)
}

function ResearchSummary({ detail }: { detail: ResearchRunDetail }) {
  const { run, summary, figures, exports } = detail
  const runUrl = researchRunUrl(run.run_id)
  const columns = ["Transport", run.experiment_id === "E2" ? "Dimensiune (octeți)" : "Măsurătoare", "Probe valide", "Mediană (ms)", "P95 (ms)"]

  return (
    <>
      <Card>
        <CardHeader>
          <CardTitle><h2>{researchExperimentNames[run.experiment_id]}</h2></CardTitle>
          <CardDescription>{researchModeNames[run.profile]} · {date.format(new Date(run.started_utc))} · Seed {run.seed}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <dl className="flex flex-wrap gap-x-8 gap-y-3 text-sm">
            <div><dt className="text-muted-foreground">Sesiuni</dt><dd className="font-medium">{count.format(run.sessions_recorded)} / {count.format(run.planned_sessions)}</dd></div>
            <div><dt className="text-muted-foreground">Probe valide</dt><dd className="font-medium">{count.format(run.valid_samples)} / {count.format(run.planned_samples)}</dd></div>
            <div><dt className="text-muted-foreground">Erori</dt><dd className="font-medium">{count.format(run.errors)}</dd></div>
          </dl>
          <p className="text-xs break-all text-muted-foreground">Sursă · rularea {run.run_id}</p>
          <div className="flex flex-wrap gap-2">
            {exports.map((format) => (
              <Button key={format} asChild variant="outline" size="sm">
                <a href={`${runUrl}/export?format=${format}`}>Descarcă probele {format.toUpperCase()}</a>
              </Button>
            ))}
          </div>
          <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="Statisticile măsurătorilor">
            <table className="w-full text-left text-sm">
              <caption className="sr-only">Statisticile măsurătorilor</caption>
              <thead className="border-b text-muted-foreground">
                <tr>{columns.map((column) => <th key={column} scope="col" className="px-3 py-2 font-medium">{column}</th>)}</tr>
              </thead>
              <tbody className="tabular-nums">
                {summary.map((row) => {
                  const rtt = "payload_bytes" in row
                  const transport = rtt && row.scenario !== "ws" ? `WSS / ${transports[row.scenario]}` : transports[row.scenario]
                  return (
                    <tr key={`${row.scenario}-${rtt ? row.payload_bytes : row.metric}`} className="border-b whitespace-nowrap last:border-b-0">
                      <th scope="row" className="px-3 py-2 font-medium">{transport}</th>
                      <td className="px-3 py-2">{rtt ? count.format(row.payload_bytes) : row.metric === "handshake_ms" ? "Handshake TLS" : "Conectare TCP"}</td>
                      <td className="px-3 py-2">{count.format(row.valid_samples)}</td>
                      <td className="px-3 py-2">{displayTime(rtt ? row.median_rtt_ms : row.median_ms)}</td>
                      <td className="px-3 py-2">{displayTime(rtt ? row.p95_rtt_ms : row.p95_ms)}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>
      {figures.length > 0 && (
        <Card>
          <CardHeader><CardTitle><h2>Grafice</h2></CardTitle></CardHeader>
          <CardContent className="space-y-6">
            {figures.map((figure) => (
              <img key={figure} src={`${runUrl}/figures/${encodeURIComponent(figure)}`}
                alt={figureLabels[figure] ?? "Grafic experimental"} className="h-auto w-full rounded-md border" />
            ))}
          </CardContent>
        </Card>
      )}
    </>
  )
}

interface ResearchScreenProps {
  hasAccess: boolean
  csrfToken: string
  onSessionChange: (session: Session | null) => void
  onLogout: () => void
  loggingOut: boolean
  logoutError: string
}

function CurrentResult({ runId, onSessionChange }: { runId: string; onSessionChange: ResearchScreenProps["onSessionChange"] }) {
  const [detail, setDetail] = useState<ResearchRunDetail | null>(null)
  const [error, setError] = useState("")
  const [retry, setRetry] = useState(0)

  useEffect(() => {
    const controller = new AbortController()
    void getResearchRun(runId, controller.signal).then((value) => {
      if (!controller.signal.aborted) setDetail(value)
    }).catch((reason: unknown) => {
      if (controller.signal.aborted) return
      if (reason instanceof ApiError && reason.status === 401) onSessionChange(null)
      else setError(errorMessage(reason))
    })
    return () => controller.abort()
  }, [onSessionChange, runId, retry])

  if (error) return (
    <div className="space-y-3">
      <p role="alert" className="text-sm text-destructive">{error}</p>
      <Button variant="outline" onClick={() => { setError(""); setRetry((value) => value + 1) }}>Încearcă din nou</Button>
    </div>
  )
  return detail ? <ResearchSummary detail={detail} /> : <p role="status" className="text-sm text-muted-foreground">Se încarcă rezultatul…</p>
}

export function ResearchScreen({ hasAccess, csrfToken, onSessionChange, onLogout, loggingOut, logoutError }: ResearchScreenProps) {
  const [runId, setRunId] = useState<string | null | undefined>(undefined)

  return (
    <div className="min-h-dvh">
      <header className="border-b bg-card">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-2 px-4 py-3 sm:px-6">
          <h1 className="text-base font-semibold tracking-tight">Experimente</h1>
          <nav aria-label="Navigare" className="flex flex-wrap gap-2">
            <Button asChild size="sm" variant="ghost"><a href="/chat">Chat</a></Button>
            <Button size="sm" variant="ghost" onClick={onLogout} disabled={loggingOut}>Ieși din cont</Button>
          </nav>
        </div>
      </header>
      <main className="mx-auto max-w-6xl space-y-4 px-4 py-4 sm:px-6 sm:py-6">
        {logoutError && <p role="alert" className="text-sm text-destructive">{logoutError}</p>}
        {hasAccess ? (
          <>
            <ResearchControls csrfToken={csrfToken} onSessionChange={onSessionChange} onResultChange={setRunId} />
            {runId && <CurrentResult key={runId} runId={runId} onSessionChange={onSessionChange} />}
            {runId === null && <p role="status" className="text-sm text-muted-foreground">Nu există măsurători.</p>}
          </>
        ) : <p role="alert" className="text-sm text-destructive">Accesul la pagina Experimente este rezervat contului de laborator.</p>}
      </main>
    </div>
  )
}
