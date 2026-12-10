import { LoaderCircle } from "lucide-react"
import { useEffect, useRef, useState, type FormEvent, type KeyboardEvent } from "react"
import { Button } from "@/components/ui/button"
import { Textarea } from "@/components/ui/textarea"
import { useChat, type ChatStatus } from "@/hooks/useChat"
import type { Session } from "@/lib/api"

const MAX_TEXT_LENGTH = 2000
const clock = new Intl.DateTimeFormat("ro-RO", { hour: "2-digit", minute: "2-digit" })

const connectionStatus: Record<ChatStatus, { label: string; dot: string }> = {
  connecting: { label: "Se conectează…", dot: "bg-amber-500" },
  connected: { label: "WSS conectat", dot: "bg-emerald-600" },
  disconnected: { label: "WSS deconectat", dot: "bg-gray-400" },
  error: { label: "Eroare WSS", dot: "bg-red-600" },
}

interface ChatScreenProps {
  username: string
  showResearch: boolean
  onSessionChange: (session: Session | null) => void
  onLogout: () => void
  loggingOut: boolean
  logoutError: string
}

export function ChatScreen({ username, showResearch, onSessionChange, onLogout, loggingOut, logoutError }: ChatScreenProps) {
  const { status, online, messages, sending, presenceError, send, reconnect } = useChat(username, onSessionChange)
  const [selected, setSelected] = useState<string | null>(null)
  const [draft, setDraft] = useState("")
  const [sendError, setSendError] = useState("")
  const history = useRef<HTMLDivElement>(null)
  const composer = useRef<HTMLFormElement>(null)

  const contacts = [...new Set([...online, ...messages.map((message) => message.sender === username ? message.recipient : message.sender)])]
  if (selected && !contacts.includes(selected)) contacts.push(selected)
  const active = selected ?? contacts[0]
  const activeOnline = active !== undefined && online.includes(active)
  const conversation = messages.filter((message) =>
    (message.sender === username && message.recipient === active) ||
    (message.recipient === username && message.sender === active),
  )
  const length = Array.from(draft).length
  const showCount = length >= MAX_TEXT_LENGTH - 200
  const canSend = status === "connected" && activeOnline && draft.trim().length > 0 && length <= MAX_TEXT_LENGTH && !sending

  useEffect(() => {
    const pane = history.current
    if (pane) pane.scrollTop = pane.scrollHeight
  }, [active, conversation.length])

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!active || !canSend) return
    setSendError("")
    const submitted = draft
    try {
      await send(active, submitted.trim())
      setDraft((current) => current === submitted ? "" : current)
    } catch (error) {
      setSendError(error instanceof Error ? error.message : "Trimiterea mesajului a eșuat.")
    }
  }

  function onComposerKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
      event.preventDefault()
      if (canSend) composer.current?.requestSubmit()
    }
  }

  return (
    <div className="min-h-dvh">
      <header className="border-b bg-card">
        <div className="mx-auto flex max-w-6xl flex-col gap-2.5 px-4 py-3 sm:flex-row sm:items-center sm:justify-between sm:gap-4 sm:px-6">
          <h1 className="text-base font-semibold tracking-tight">SASI · Mesagerie securizată</h1>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 sm:justify-end">
            <div className="flex items-center gap-2">
              <span role="status" className={`inline-flex items-center gap-1.5 text-xs ${status === "connected" ? "text-secondary-foreground" : "text-muted-foreground"}`}>
                <span aria-hidden="true" className={`size-1.5 shrink-0 rounded-full ${connectionStatus[status].dot}`} />
                HTTPS · {connectionStatus[status].label}
              </span>
              {(status === "error" || status === "disconnected") && (
                <Button type="button" variant="link" size="sm" className="h-auto p-0" onClick={reconnect}>
                  Reconectează
                </Button>
              )}
            </div>
            {showResearch && (
              <Button asChild variant="ghost" size="sm">
                <a href="/research" target="_blank" rel="noopener" aria-label="Experimente (filă nouă)">Experimente</a>
              </Button>
            )}
            <Button type="button" variant="ghost" size="sm" onClick={onLogout} disabled={loggingOut}>
              {loggingOut && <LoaderCircle aria-hidden="true" className="animate-spin" />}
              Ieși din cont
            </Button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-4 py-4 sm:px-6 sm:py-6">
        {logoutError && <p role="alert" className="mb-4 text-sm text-destructive">{logoutError}</p>}

        <div className="grid overflow-hidden rounded-lg border bg-card md:h-[min(76dvh,46rem)] md:min-h-[26rem] md:grid-cols-[13rem_minmax(0,1fr)] md:grid-rows-[auto_minmax(0,1fr)_auto]">
          <aside aria-labelledby="participants"
            className="flex min-h-0 min-w-0 flex-col border-b md:col-start-1 md:row-span-3 md:row-start-1 md:grid md:grid-rows-subgrid md:border-r md:border-b-0">
            <div className="flex min-h-0 flex-col p-3 sm:p-4 md:row-span-2">
              <h2 id="participants" className="mb-2 text-sm font-semibold">Conversații</h2>
              {presenceError && <p role="status" className="mb-3 text-xs text-muted-foreground">Lista online se va reîncărca.</p>}
              {contacts.length ? (
                <ul className="flex gap-1 overflow-x-auto p-1 md:min-h-0 md:flex-1 md:flex-col md:overflow-y-auto">
                  {contacts.map((name) => {
                    const available = online.includes(name)
                    return (
                      <li key={name} className="min-w-0 shrink-0 md:shrink">
                        <Button type="button" variant={name === active ? "secondary" : "ghost"} size="sm"
                          aria-pressed={name === active} aria-label={`${name}, ${available ? "online" : "indisponibil"}`}
                          className="w-full justify-start"
                          onClick={() => { setSelected(name); setSendError("") }}>
                          <span aria-hidden="true" className={`size-1.5 shrink-0 rounded-full ${available ? "bg-emerald-600" : "bg-gray-400"}`} />
                          <span className="max-w-36 truncate" title={name}>{name}</span>
                        </Button>
                      </li>
                    )
                  })}
                </ul>
              ) : (
                <p className="text-sm text-muted-foreground">Momentan nu sunt alți utilizatori online.</p>
              )}
            </div>
            <div className="mx-3 flex items-center border-t py-3 sm:mx-4">
              <p className="truncate text-base text-muted-foreground" title={username}>
                Conectat ca <span className="font-medium text-foreground">{username}</span>
              </p>
            </div>
          </aside>

          <section aria-label="Conversația curentă"
            className="flex h-[calc(100dvh-14rem)] min-h-[20rem] min-w-0 flex-col md:col-start-2 md:row-span-3 md:row-start-1 md:grid md:h-auto md:min-h-0 md:grid-rows-subgrid">
            <div className="flex items-center justify-between gap-3 border-b px-4 py-3 sm:px-5">
              <h2 className="truncate text-sm font-semibold" title={active}>{active ?? "Alege un destinatar"}</h2>
              {active && !activeOnline && <span className="text-xs text-muted-foreground">Indisponibil</span>}
            </div>

            <div ref={history} role="log" aria-label="Mesaje" tabIndex={0}
              className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto p-4 focus-visible:outline-ring sm:p-5">
              {conversation.length ? conversation.map((message) => {
                const outgoing = message.sender === username
                return (
                  <article key={message.id} className={`max-w-[85%] space-y-1 first:mt-auto ${outgoing ? "self-end" : "self-start"}`}>
                    <div className={`rounded-lg px-3 py-2 text-sm leading-6 wrap-anywhere whitespace-pre-wrap ${
                      outgoing ? "bg-primary text-primary-foreground" : "bg-muted"}`}>
                      {message.text}
                    </div>
                    <time dateTime={message.sent_at} className={`block text-xs text-muted-foreground ${outgoing ? "text-right" : "text-left"}`}>
                      {clock.format(new Date(message.sent_at))}
                    </time>
                  </article>
                )
              }) : (
                <p className="m-auto text-center text-sm text-muted-foreground">
                  {active ? "Conversația este goală." : "Selectează un utilizator din listă."}
                </p>
              )}
            </div>

            <form ref={composer} onSubmit={submit} className="border-t p-3 sm:px-5">
              <div className="flex items-end gap-2">
                <label htmlFor="message" className="sr-only">Mesaj</label>
                <Textarea id="message" value={draft} onChange={(event) => setDraft(event.target.value)}
                  onKeyDown={onComposerKeyDown} placeholder="Scrie un mesaj…"
                  disabled={!activeOnline || status !== "connected"} rows={1} aria-describedby={showCount ? "message-count" : undefined}
                  className="min-h-9 max-h-32 resize-none" />
                <Button type="submit" disabled={!canSend}>
                  {sending && <LoaderCircle aria-hidden="true" className="animate-spin" />}
                  Trimite
                </Button>
              </div>
              {(sendError || showCount) && (
                <div className="mt-2 flex items-center gap-3 text-xs">
                  {sendError && <p role="alert" className="text-destructive">{sendError}</p>}
                  {showCount && <span id="message-count" className={`ml-auto shrink-0 ${length > MAX_TEXT_LENGTH ? "text-destructive" : "text-muted-foreground"}`}>
                    {length} / {MAX_TEXT_LENGTH}
                  </span>}
                </div>
              )}
            </form>
          </section>
        </div>
      </main>
    </div>
  )
}
