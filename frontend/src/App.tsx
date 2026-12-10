import { LoaderCircle } from "lucide-react"
import { useCallback, useEffect, useState } from "react"
import { AuthScreen } from "@/components/AuthScreen"
import { ChatScreen } from "@/components/ChatScreen"
import { ResearchScreen } from "@/components/ResearchScreen"
import { Button } from "@/components/ui/button"
import { ApiError, errorMessage, getSession, logout, type Session } from "@/lib/api"

export function App() {
  const [session, setSession] = useState<Session | null | undefined>(undefined)
  const [startupError, setStartupError] = useState("")
  const [startupAttempt, setStartupAttempt] = useState(0)
  const [sessionNotice, setSessionNotice] = useState("")
  const [logoutError, setLogoutError] = useState("")
  const [loggingOut, setLoggingOut] = useState(false)

  useEffect(() => {
    if (window.location.protocol !== "https:") {
      setStartupError("Deschide aplicația prin HTTPS pe serverul local.")
      return
    }
    const controller = new AbortController()
    void getSession(controller.signal).then((value) => {
      if (controller.signal.aborted) return
      if (value && window.location.pathname !== "/research") window.history.replaceState(null, "", "/chat")
      else if (window.location.pathname === "/chat") window.history.replaceState(null, "", "/login")
      setSession(value)
    }).catch((error: unknown) => {
      if (!controller.signal.aborted) setStartupError(errorMessage(error))
    })
    return () => controller.abort()
  }, [startupAttempt])

  const onSessionChange = useCallback((next: Session | null) => {
    if (!next) {
      window.history.replaceState(null, "", "/login")
      setSessionNotice("Sesiunea s-a încheiat. Autentifică-te din nou pentru a continua.")
    }
    setSession(next)
  }, [])

  function onLogin(authenticated: Session) {
    if (window.location.pathname !== "/research") window.history.replaceState(null, "", "/chat")
    setSessionNotice("")
    setLogoutError("")
    setSession(authenticated)
  }

  async function onLogout() {
    if (!session || loggingOut) return
    setLoggingOut(true)
    setLogoutError("")
    try {
      await logout(session.csrf_token)
    } catch (error) {
      if (!(error instanceof ApiError && error.status === 401)) {
        setLogoutError(errorMessage(error))
        return
      }
    } finally {
      setLoggingOut(false)
    }
    window.history.replaceState(null, "", "/login")
    setSessionNotice("Te-ai deconectat.")
    setSession(null)
  }

  if (session === undefined) {
    return (
      <main className="mx-auto flex min-h-dvh max-w-md flex-col items-center justify-center gap-5 p-8 text-center">
        {startupError ? (
          <>
            <p role="alert" className="text-sm text-destructive">{startupError}</p>
            {window.location.protocol === "https:" && <Button onClick={() => {
              setStartupError("")
              setStartupAttempt((count) => count + 1)
            }}>Încearcă din nou</Button>}
          </>
        ) : (
          <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground">
            <LoaderCircle aria-hidden="true" className="size-4 animate-spin" /> Se verifică sesiunea…
          </p>
        )}
      </main>
    )
  }

  if (!session) {
    const mode = window.location.pathname === "/register" ? "register" : "login"
    return <AuthScreen initialMode={mode} sessionNotice={sessionNotice} onLogin={onLogin} />
  }

  if (window.location.pathname === "/research") {
    return <ResearchScreen key={session.username} hasAccess={session.research_access} csrfToken={session.csrf_token} onSessionChange={onSessionChange}
      onLogout={onLogout} loggingOut={loggingOut} logoutError={logoutError} />
  }

  return <ChatScreen key={session.username} username={session.username} showResearch={session.research_access} onSessionChange={onSessionChange}
    onLogout={onLogout} loggingOut={loggingOut} logoutError={logoutError} />
}
