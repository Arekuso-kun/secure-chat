import { useCallback, useEffect, useRef, useState } from "react"
import { ApiError, getAvailableUsers, getSession, type Session } from "@/lib/api"

export type ChatStatus = "connecting" | "connected" | "disconnected" | "error"

interface ChatMessage {
  type: "message" | "ack"
  id: string
  sender: string
  recipient: string
  text: string
  sent_at: string
}

interface ChatError {
  type: "error"
  message: string
}

interface PendingSend {
  timer: number
  resolve: () => void
  reject: (error: Error) => void
}

const reconnectDelays = [1000, 2000, 4000, 8000]
const onlineRefreshInterval = 3000

function parseEvent(data: unknown): ChatMessage | ChatError | null {
  if (typeof data !== "string") return null
  try {
    const value: unknown = JSON.parse(data)
    if (!value || typeof value !== "object") return null
    const event = value as Record<string, unknown>
    if (event.type === "error" && typeof event.message === "string") {
      return { type: "error", message: event.message }
    }
    const { type, id, sender, recipient, text, sent_at } = event
    if ((type === "message" || type === "ack") && typeof id === "string" && typeof sender === "string" &&
        typeof recipient === "string" && typeof text === "string" && typeof sent_at === "string" &&
        Number.isFinite(Date.parse(sent_at))) {
      return { type, id, sender, recipient, text, sent_at }
    }
  } catch {
    return null
  }
  return null
}

export function useChat(username: string, onSessionChange: (session: Session | null) => void) {
  const [status, setStatus] = useState<ChatStatus>("connecting")
  const [online, setOnline] = useState<string[]>([])
  const [messages, setMessages] = useState<ChatMessage[]>([])
  const [sending, setSending] = useState(false)
  const [presenceError, setPresenceError] = useState(false)
  const [reconnectKey, setReconnectKey] = useState(0)
  const socketRef = useRef<WebSocket | null>(null)
  const pendingRef = useRef<PendingSend | null>(null)

  const finishSend = useCallback((error?: Error) => {
    const pending = pendingRef.current
    if (!pending) return
    pendingRef.current = null
    window.clearTimeout(pending.timer)
    setSending(false)
    if (error) pending.reject(error)
    else pending.resolve()
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    let attempts = 0
    let reconnectTimer: number | undefined
    let presenceTimer: number | undefined
    let handshakeTimer: number | undefined

    function current(socket: WebSocket): boolean {
      return !controller.signal.aborted && socketRef.current === socket
    }

    async function refreshUsers(socket: WebSocket) {
      try {
        const users = await getAvailableUsers(controller.signal)
        if (current(socket) && socket.readyState === WebSocket.OPEN) {
          setOnline(users)
          setPresenceError(false)
        }
      } catch (error) {
        if (!current(socket)) return
        if (error instanceof ApiError && error.status === 401) {
          onSessionChange(null)
          return
        }
        setPresenceError(true)
      }
      if (current(socket) && socket.readyState === WebSocket.OPEN) {
        presenceTimer = window.setTimeout(() => void refreshUsers(socket), onlineRefreshInterval)
      }
    }

    async function reopen(socket: WebSocket, openedAt: number) {
      try {
        const session = await getSession(controller.signal)
        if (!current(socket)) return
        onSessionChange(session)
        if (!session || session.username !== username) return
      } catch {
        if (!current(socket)) return
        setStatus("error")
      }
      if (openedAt && Date.now() - openedAt >= 15_000) attempts = 0
      const delay = reconnectDelays[attempts]
      if (delay === undefined) return
      attempts += 1
      reconnectTimer = window.setTimeout(connect, delay)
    }

    function connect() {
      if (controller.signal.aborted) return
      setStatus("connecting")
      const url = new URL("/ws/chat", window.location.origin)
      url.protocol = "wss:"
      const socket = new WebSocket(url)
      socketRef.current = socket
      let openedAt = 0
      let transportError = false

      handshakeTimer = window.setTimeout(() => {
        if (current(socket) && socket.readyState === WebSocket.CONNECTING) {
          transportError = true
          socket.close()
        }
      }, 8000)

      socket.onopen = () => {
        if (!current(socket)) return
        window.clearTimeout(handshakeTimer)
        openedAt = Date.now()
        setStatus("connected")
        void refreshUsers(socket)
      }
      socket.onmessage = ({ data }) => {
        if (!current(socket)) return
        const event = parseEvent(data)
        if (!event) return
        if (event.type === "error") {
          finishSend(new Error(event.message))
          return
        }
        setMessages((items) => items.some(({ id }) => id === event.id) ? items : [...items, event])
        if (event.type === "ack") finishSend()
      }
      socket.onerror = () => {
        if (!current(socket)) return
        transportError = true
        setStatus("error")
      }
      socket.onclose = () => {
        if (!current(socket)) return
        window.clearTimeout(handshakeTimer)
        window.clearTimeout(presenceTimer)
        setOnline([])
        setPresenceError(false)
        setStatus(transportError ? "error" : "disconnected")
        finishSend(new Error("Conexiunea s-a închis înainte de confirmarea mesajului."))
        void reopen(socket, openedAt)
      }
    }

    connect()
    return () => {
      controller.abort()
      window.clearTimeout(handshakeTimer)
      window.clearTimeout(presenceTimer)
      window.clearTimeout(reconnectTimer)
      finishSend(new Error("Conexiunea a fost închisă."))
      const socket = socketRef.current
      socketRef.current = null
      if (socket) {
        socket.onopen = socket.onmessage = socket.onerror = socket.onclose = null
        socket.close()
      }
    }
  }, [finishSend, onSessionChange, reconnectKey, username])

  function send(recipient: string, text: string): Promise<void> {
    const socket = socketRef.current
    if (!socket || socket.readyState !== WebSocket.OPEN || pendingRef.current) {
      return Promise.reject(new Error("Trimiterea nu este disponibilă momentan."))
    }
    return new Promise((resolve, reject) => {
      const timer = window.setTimeout(() => {
        finishSend(new Error("Serverul nu a confirmat mesajul la timp."))
        socket.close()
      }, 8000)
      pendingRef.current = { timer, resolve, reject }
      setSending(true)
      try {
        socket.send(JSON.stringify({ type: "message", recipient, text }))
      } catch {
        finishSend(new Error("Mesajul nu a putut fi trimis."))
      }
    })
  }

  function reconnect() {
    setReconnectKey((key) => key + 1)
  }

  return { status, online, messages, sending, presenceError, send, reconnect }
}
