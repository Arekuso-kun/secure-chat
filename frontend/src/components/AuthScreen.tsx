import { LoaderCircle } from "lucide-react"
import { useState, type FormEvent } from "react"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { errorMessage, login, register, type Session } from "@/lib/api"

interface AuthScreenProps {
  initialMode: "login" | "register"
  sessionNotice: string
  onLogin: (session: Session) => void
}

export function AuthScreen({ initialMode, sessionNotice, onLogin }: AuthScreenProps) {
  const [mode, setMode] = useState(initialMode)
  const [username, setUsername] = useState("")
  const [password, setPassword] = useState("")
  const [notice, setNotice] = useState(sessionNotice)
  const [error, setError] = useState("")
  const [busy, setBusy] = useState(false)
  const registering = mode === "register"

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy) return
    setError("")
    setNotice("")
    const credentials = { username: username.trim(), password }
    if (registering && (!/^[A-Za-z0-9_]{3,32}$/.test(credentials.username) ||
        Array.from(password).length < 12 || Array.from(password).length > 128)) {
      setError("Alege un nume de 3–32 de litere ASCII, cifre sau _ și o parolă de 12–128 de caractere.")
      return
    }
    setBusy(true)
    try {
      if (registering) {
        const account = await register(credentials)
        setUsername(account.username)
        setPassword("")
        setMode("login")
        window.history.replaceState(null, "", "/login")
        setNotice("Contul a fost creat. Te poți autentifica.")
      } else {
        onLogin(await login(credentials))
      }
    } catch (error) {
      setError(errorMessage(error))
    } finally {
      setBusy(false)
    }
  }

  return (
    <main className="grid min-h-dvh place-items-center px-4 py-8">
      <section className="w-full max-w-sm">
        <Card className="gap-5 shadow-none">
          <CardHeader>
            <h1 className="text-xl font-semibold tracking-tight">
              {registering ? "Creează un cont" : "Autentificare"}
            </h1>
          </CardHeader>
          <CardContent>
            <form onSubmit={submit} className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="username">Nume de utilizator</Label>
                <Input id="username" name="username" autoComplete="username" autoCapitalize="none"
                  spellCheck={false} required value={username} onChange={(event) => setUsername(event.target.value)} />
              </div>
              <div className="space-y-2">
                <Label htmlFor="password">Parolă</Label>
                <Input id="password" name="password" type="password" required value={password}
                  autoComplete={registering ? "new-password" : "current-password"}
                  aria-describedby={registering ? "password-rule" : undefined}
                  onChange={(event) => setPassword(event.target.value)} />
                {registering && <p id="password-rule" className="text-xs text-muted-foreground">Folosește 12–128 de caractere.</p>}
              </div>
              {error && <p role="alert" className="text-sm leading-5 text-destructive">{error}</p>}
              {notice && <p role="status" className="text-sm leading-5 text-secondary-foreground">{notice}</p>}
              <Button type="submit" disabled={busy} className="w-full">
                {busy && <LoaderCircle aria-hidden="true" className="animate-spin" />}
                {registering ? "Creează contul" : "Autentifică-te"}
              </Button>
            </form>
            <div className="mt-5 text-center text-sm text-muted-foreground">
              {registering ? "Ai deja un cont? " : "Nu ai un cont? "}
              <a className="font-medium text-primary underline-offset-4 hover:underline" href={registering ? "/login" : "/register"}>
                {registering ? "Autentifică-te" : "Înregistrează-te"}
              </a>
            </div>
          </CardContent>
        </Card>
      </section>
    </main>
  )
}
