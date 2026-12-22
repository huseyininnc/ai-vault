import { FetchError } from 'ofetch'

export type ItemType = 'api_token' | 'basic_auth' | 'login' | 'card' | 'ssh' | 'rdp' | 'postgres' | 'oracle' | 'mysql' | 'mssql'
  | 'mongodb' | 'redis' | 'database' | 'smtp' | 'note'
export type ApprovalRule = 'never' | 'writes' | 'always'

export interface Item {
  id: string
  name: string
  type: ItemType
  fields: string[]
  hint: string
  origins: string[]
  headers: Record<string, string>
  body_paths: string[]
}

export interface Command {
  id: string
  name: string
  description: string
  argv: string[]
  cwd: string
  env: Record<string, { item: string, field: string }>
  timeout: number
}

export interface Agent {
  id: string
  name: string
  enabled: boolean
  expires_at: number | null
  grants: Record<string, ApprovalRule>
}

export interface Approval {
  id: string
  agent: string
  action: string
  target: string
  detail: string
  created: number
}

export interface AuditEntry {
  seq: number
  at: number
  actor: string
  action: string
  target: string
  detail: string
  ok: boolean
}

const STORAGE_KEY = 'aivault-session'

export function useVault() {
  // sessionStorage: survives a reload, ends with the tab, and other localhost ports cannot read it.
  const token = useState('token', () => sessionStorage.getItem(STORAGE_KEY))
  const status = useState<{ initialized: boolean, unlocked: boolean } | null>('status', () => null)

  function setToken(value: string | null) {
    token.value = value
    if (value) sessionStorage.setItem(STORAGE_KEY, value)
    else sessionStorage.removeItem(STORAGE_KEY)
  }

  async function refreshStatus() {
    status.value = await $fetch('/api/status')
  }

  async function api<T = void>(path: string, options: { method?: 'GET' | 'POST' | 'PUT' | 'DELETE', body?: object, background?: boolean } = {}): Promise<T> {
    try {
      return await $fetch<T>(`/api${path}`, {
        method: options.method,
        body: options.body as Record<string, unknown> | undefined,
        retry: 0,
        headers: { Authorization: `Bearer ${token.value}`, ...(options.background ? { 'X-Background': '1' } : {}) }
      }) as T
    } catch (error) {
      if (error instanceof FetchError && (error.status === 401 || error.status === 423)) {
        setToken(null)
        await refreshStatus()
      }
      throw error
    }
  }

  async function enter(path: '/setup' | '/unlock', password: string) {
    const answer = await $fetch<{ token: string }>(`/api${path}`, { method: 'POST', body: { password }, retry: 0 })
    setToken(answer.token)
    await refreshStatus()
  }

  async function leave(path: '/lock' | '/signout') {
    await api(path, { method: 'POST' })
    setToken(null)
    await refreshStatus()
  }

  return { token, status, refreshStatus, api, enter, leave }
}

export function errorText(error: unknown): string {
  if (error instanceof FetchError) return error.data?.detail ?? 'The vault server does not answer. Is it running?'
  return error instanceof Error ? error.message : String(error)
}

export function useNotice() {
  const toast = useToast()
  return {
    done: (title: string) => toast.add({ title, color: 'success', icon: 'i-lucide-check' }),
    failed: (error: unknown) => toast.add({ title: errorText(error), color: 'error', icon: 'i-lucide-circle-alert' })
  }
}

/** Shared lists, loaded by the pages that need them. */
export function useRecords() {
  const { api } = useVault()
  const items = useState<Item[]>('items', () => [])
  const commands = useState<Command[]>('commands', () => [])
  const agents = useState<Agent[]>('agents', () => [])

  async function load() {
    [items.value, commands.value, agents.value] = await Promise.all([
      api<Item[]>('/items'), api<Command[]>('/commands'), api<Agent[]>('/agents')
    ])
  }

  return { items, commands, agents, load }
}

export const useApprovals = () => useState<Approval[]>('approvals', () => [])

export async function copySecret(text: string) {
  await navigator.clipboard.writeText(text)
  const clear = () => {
    // Browsers only allow clipboard writes from a focused page.
    if (document.hasFocus()) navigator.clipboard.writeText('')
    else window.addEventListener('focus', clear, { once: true })
  }
  setTimeout(clear, 30_000)
}
