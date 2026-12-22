import type { ApprovalRule, ItemType } from './useVault'

export interface FieldSpec {
  name: string
  label: string
  long?: boolean
  open?: boolean
  placeholder?: string
  initial?: string
}

interface TypeSpec {
  label: string
  icon: string
  fields: FieldSpec[]
  headers?: Record<string, string>
  /** May be sent in HTTP headers. */
  http?: boolean
  /** May also be placed in a request body. */
  body?: boolean
  /** Agents see the address and user, never the password. */
  server?: boolean
}

const username: FieldSpec = { name: 'username', label: 'User name', open: true }
const password: FieldSpec = { name: 'password', label: 'Password' }

function server(label: string, icon: string, port: string, ...extra: FieldSpec[]): TypeSpec {
  return {
    label,
    icon,
    server: true,
    fields: [
      { name: 'host', label: 'Host', open: true, placeholder: '192.168.1.21' },
      { name: 'port', label: 'Port', open: true, initial: port },
      { name: 'user', label: 'User', open: true },
      password,
      ...extra
    ]
  }
}

const db = 'i-lucide-database'
const databaseName: FieldSpec = { name: 'database', label: 'Database', open: true }

export const itemTypes: Record<ItemType, TypeSpec> = {
  api_token: {
    label: 'API token',
    icon: 'i-lucide-key-round',
    fields: [{ name: 'token', label: 'Token' }],
    headers: { Authorization: 'Bearer {token}' },
    http: true
  },
  basic_auth: {
    label: 'Basic auth',
    icon: 'i-lucide-shield-user',
    fields: [username, password],
    headers: { Authorization: 'Basic {basic}' },
    http: true
  },
  login: { label: 'Login', icon: 'i-lucide-user-round', fields: [username, password], http: true, body: true },
  card: {
    label: 'Credit card',
    icon: 'i-lucide-credit-card',
    fields: [
      { name: 'holder', label: 'Name on card', open: true },
      { name: 'number', label: 'Card number' },
      { name: 'exp_month', label: 'Expiry month', open: true, placeholder: '08' },
      { name: 'exp_year', label: 'Expiry year', open: true, placeholder: '2029' },
      { name: 'cvv', label: 'CVV' }
    ],
    http: true,
    body: true
  },
  ssh: server('SSH', 'i-lucide-terminal', '22',
    { name: 'private_key', label: 'Private key', long: true }, { name: 'passphrase', label: 'Key passphrase' }),
  rdp: server('Remote desktop (RDP)', 'i-lucide-monitor', '3389', { name: 'domain', label: 'Domain', open: true }),
  postgres: server('PostgreSQL', db, '5432', databaseName),
  oracle: server('Oracle', db, '1521', { name: 'service', label: 'Service name or SID', open: true }),
  mysql: server('MySQL or MariaDB', db, '3306', databaseName),
  mssql: server('SQL Server', db, '1433', databaseName),
  mongodb: server('MongoDB', db, '27017', databaseName),
  redis: server('Redis', db, '6379', { name: 'database', label: 'Database number', open: true }),
  database: server('Other database', db, '', databaseName),
  smtp: server('Mail server (SMTP)', 'i-lucide-mail', '587'),
  note: { label: 'Secret note', icon: 'i-lucide-file-lock-2', fields: [{ name: 'text', label: 'Text', long: true }] }
}

const groups: [string, ItemType[]][] = [
  ['Web', ['api_token', 'basic_auth', 'login', 'card']],
  ['Servers', ['ssh', 'rdp', 'smtp']],
  ['Databases', ['postgres', 'oracle', 'mysql', 'mssql', 'mongodb', 'redis', 'database']],
  ['Other', ['note']]
]
interface TypeOption { type?: 'label', label: string, value?: ItemType, icon?: string }

export const typeMenu: TypeOption[][] = groups.map(([label, types]) => [
  { type: 'label', label },
  ...types.map(value => ({ value, label: itemTypes[value].label, icon: itemTypes[value].icon }))
])

export const presets: { label: string, origin: string, headers: Record<string, string> }[] = [
  { label: 'GitHub', origin: 'https://api.github.com', headers: { Authorization: 'Bearer {token}' } },
  { label: 'GitLab', origin: 'https://gitlab.com', headers: { 'PRIVATE-TOKEN': '{token}' } },
  { label: 'OpenAI', origin: 'https://api.openai.com', headers: { Authorization: 'Bearer {token}' } },
  { label: 'Anthropic', origin: 'https://api.anthropic.com', headers: { 'x-api-key': '{token}' } },
  { label: 'Stripe', origin: 'https://api.stripe.com', headers: { Authorization: 'Bearer {token}' } }
]

export const ruleLabels: Record<ApprovalRule, string> = {
  never: 'Use freely',
  writes: 'Ask before changes',
  always: 'Always ask'
}
