import { useEffect, useRef, useState } from "react"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Label } from "@/components/ui/label"
import {
  ApiError, errorMessage, getCurrentResearchJob, researchExperimentNames, researchModeNames, startResearchExperiment,
  type ResearchExperiment, type ResearchProfile, type ResearchJob, type Session,
} from "@/lib/api"

const descriptions = {
  E2: { pilot: "900 de probe RTT în 45 de sesiuni.", main: "15.000 de probe RTT în 150 de sesiuni." },
  E3: { pilot: "6 handshake-uri, câte 3 per versiune TLS.", main: "60 de handshake-uri, câte 30 per versiune TLS." },
}

interface ResearchControlsProps {
  csrfToken: string
  onSessionChange: (session: Session | null) => void
  onResultChange: (runId: string | null) => void
}

export function ResearchControls({ csrfToken, onSessionChange, onResultChange }: ResearchControlsProps) {
  const [experiment, setExperiment] = useState<ResearchExperiment>("E2")
  const [profile, setProfile] = useState<ResearchProfile>("pilot")
  const [job, setJob] = useState<ResearchJob | null | undefined>(undefined)
  const [starting, setStarting] = useState(false)
  const [error, setError] = useState("")
  const [refresh, setRefresh] = useState(0)
  const following = useRef(false)

  useEffect(() => {
    const controller = new AbortController()
    let timer: ReturnType<typeof setTimeout> | undefined
    async function check() {
      try {
        const current = await getCurrentResearchJob(controller.signal)
        if (controller.signal.aborted) return
        setError("")
        setJob(current)
        onResultChange(current?.status === "completed" ? current.run_id : null)
        following.current = current?.status === "running"
        if (current?.status === "running") {
          setExperiment(current.experiment_id)
          setProfile(current.profile)
          timer = setTimeout(() => void check(), 1000)
        }
      } catch (reason) {
        if (controller.signal.aborted) return
        if (reason instanceof ApiError && reason.status === 401) onSessionChange(null)
        else {
          setError(errorMessage(reason))
          if (following.current) timer = setTimeout(() => void check(), 2500)
        }
      }
    }
    void check()
    return () => { controller.abort(); clearTimeout(timer) }
  }, [onResultChange, onSessionChange, refresh])

  async function start() {
    if (starting || job === undefined || job?.status === "running") return
    setStarting(true)
    setError("")
    try {
      const current = await startResearchExperiment(experiment, profile, csrfToken)
      following.current = true
      setJob(current)
      onResultChange(null)
      setRefresh((value) => value + 1)
    } catch (reason) {
      if (reason instanceof ApiError && reason.status === 409) setRefresh((value) => value + 1)
      else if (reason instanceof ApiError && reason.status === 401) onSessionChange(null)
      else setError(errorMessage(reason))
    } finally {
      setStarting(false)
    }
  }

  const running = job?.status === "running"
  const phase = job?.phase === "analysis" ? "analiza" : "măsurarea"
  const statusLabel = job ? `${researchExperimentNames[job.experiment_id]} · ${researchModeNames[job.profile]}` : ""

  return (
    <Card>
      <CardHeader>
        <CardTitle><h2>Rulare experimentală</h2></CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="flex flex-wrap gap-4">
          <div className="min-w-0 space-y-2">
            <Label htmlFor="research-experiment">Experiment</Label>
            <select id="research-experiment" aria-describedby="run-description" disabled={starting || running}
              className="block h-9 max-w-full rounded-md border bg-background px-3 text-sm disabled:opacity-50"
              value={experiment} onChange={(event) => setExperiment(event.target.value === "E2" ? "E2" : "E3")}>
              <option value="E2">{researchExperimentNames.E2}</option>
              <option value="E3">{researchExperimentNames.E3}</option>
            </select>
          </div>
          <div className="space-y-2">
            <Label htmlFor="research-profile">Mod</Label>
            <select id="research-profile" aria-describedby="run-description" disabled={starting || running}
              className="block h-9 rounded-md border bg-background px-3 text-sm disabled:opacity-50"
              value={profile} onChange={(event) => setProfile(event.target.value === "main" ? "main" : "pilot")}>
              <option value="pilot">{researchModeNames.pilot}</option>
              <option value="main">{researchModeNames.main}</option>
            </select>
          </div>
        </div>
        <CardDescription id="run-description">{descriptions[experiment][profile]}</CardDescription>
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => void start()} disabled={starting || running || job === undefined}>
            {starting ? "Se pornește…" : "Pornește experimentul"}
          </Button>
          {error && !running && (
            <Button variant="outline" onClick={() => setRefresh((value) => value + 1)}>Verifică din nou</Button>
          )}
        </div>
        {running && <p role="status" className="text-sm text-muted-foreground">{statusLabel} · În curs ({phase}).</p>}
        {job?.status === "completed" && <p role="status" className="text-sm text-muted-foreground">{statusLabel} · Rulare finalizată și analizată.</p>}
        {job?.status === "failed" && <p role="alert" className="text-sm text-destructive">{statusLabel} · A eșuat {phase}. {job.error}</p>}
        {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
      </CardContent>
    </Card>
  )
}
