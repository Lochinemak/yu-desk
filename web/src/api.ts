const TOKEN_KEY = 'yd_token'
const OIDC_CODE_KEY = 'yd_oidc_code'

export interface User {
  guid: string
  name: string
  display_name: string
  email: string
  note: string
  avatar: string
  status: number
  is_admin: boolean
  has_password: boolean
  group_name: string
  control_role: string
  strategy_name: string
  admin_roles: string[]
  tfa_enabled: boolean
  tfa_enforced: boolean
  info: { email_verification: boolean }
  /** Only for the signed-in user: what they may administer. */
  permissions?: number[]
  /** Only for the signed-in user: the login may do nothing but set up two-factor sign-in. */
  tfa_required?: boolean
  /** Only for the signed-in user: whether the server can send email. */
  smtp?: boolean
}

/** Administrative permissions, as the server and `res/admin-roles.py` number them. */
export const P = {
  usersView: 0x0101,
  usersCreate: 0x0103,
  usersInvite: 0x0104,
  usersDelete: 0x0105,
  usersEnableDisable: 0x0106,
  usersManage2fa: 0x010a,
  usersForceLogout: 0x010b,
  devicesView: 0x0201,
  devicesEnableDisable: 0x0203,
  devicesDelete: 0x0204,
  devicesEditInfo: 0x0205,
  devicesAssign: 0x0206,
  devicesChangeGroup: 0x0207,
  userGroupsView: 0x0301,
  deviceGroupsView: 0x0401,
  auditsView: 0x0501,
  strategiesView: 0x0601,
  controlRolesView: 0x0801,
} as const

export function can(user: User, permission: number): boolean {
  return user.is_admin || (user.permissions ?? []).includes(permission)
}

export interface AdminRole {
  guid: string
  name: string
  note: string
  /** 1 everybody, 2 the holder's own account and devices, 3 some groups. */
  type: number
  permissions: number[]
  user_groups: string[]
  device_groups: string[]
  unassigned: boolean
  users: string[]
}

export interface PermissionInfo {
  id: number
  name: string
  /** Whether an administrator role can grant it; the others are for API tokens. */
  role: boolean
}

export interface ApiToken {
  guid: string
  name: string
  user_name: string
  permissions: number[]
  created_at: number
  expires_at: number | null
  last_used_at: number | null
  /** Only right after it was created. */
  token?: string
}

export interface SmtpSettings {
  host: string
  port: number
  security: string
  username: string
  has_password: boolean
  from: string
}

export interface Device {
  guid: string
  id: string
  device_name: string
  device_username: string
  user_name: string
  os: string
  version: string
  ip: string
  note: string
  /** 0 when an administrator disabled the device. */
  status: number
  device_group_name: string
  strategy_name: string
  is_online: boolean
  last_online: string
}

/** An address book as the server lists it; `rule` is 1 read, 2 read and write, 3 full control. */
export interface AbProfile {
  guid: string
  name: string
  owner: string
  note: string
  rule: number
  info: Record<string, unknown>
}

export interface AbPeer {
  id: string
  alias: string
  password: string
  username: string
  hostname: string
  platform: string
  tags: string[]
  note: string
}

export interface AbTag {
  name: string
  /** ARGB, as the desktop client stores colours. */
  color: number
}

export interface AbRule {
  guid: string
  /** With neither a user nor a group the rule is for everybody. */
  user: string | null
  group: string | null
  rule: number
}

/** One end of an access rule: `type` 0 is a user group, 1 a device group, 2 a user. */
export interface RuleEnd {
  type: number
  name: string
}

export interface UserGroup {
  guid: string
  name: string
  note: string
  user_count: number
  is_default: boolean
  control_role: string
  /** Who may connect to the devices of this group's users. */
  allowed_incomings: RuleEnd[]
  /** Where this group's users may connect to. */
  allowed_outgoings: RuleEnd[]
}

export interface DeviceGroup {
  guid: string
  name: string
  note: string
  device_count: number
  allowed_incomings: RuleEnd[]
}

export interface ControlRole {
  guid: string
  name: string
  note: string
  /** 1 in use, 0 disabled. */
  status: number
  /** `true` allows, `false` forbids, absent leaves it to the device's own settings. */
  permissions: Record<string, boolean>
}

export interface Strategy {
  guid: string
  name: string
  note: string
  enabled: boolean
  is_default: boolean
  options: Record<string, string>
  /** Device ids, user names and device group names it is assigned to. */
  devices: string[]
  users: string[]
  device_groups: string[]
}

export interface AccessSettings {
  require_login: boolean
  admin_only_unassigned: boolean
  require_deploy: boolean
}

export interface Page<T> {
  total: number
  data: T[]
}

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

export function getToken(): string {
  return localStorage.getItem(TOKEN_KEY) ?? ''
}

export function setToken(token: string) {
  if (token) localStorage.setItem(TOKEN_KEY, token)
  else localStorage.removeItem(TOKEN_KEY)
}

let onSignedOut: () => void = () => {}
/** Called whenever the server says the stored login is no longer valid. */
export function setSignedOutHandler(handler: () => void) {
  onSignedOut = handler
}

/**
 * Calls the API. The server reports refusals as `{"error": "..."}`, often with status 200,
 * so both the status and the body decide whether a call failed.
 */
export async function api<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {}
  const token = getToken()
  if (token) headers.Authorization = `Bearer ${token}`
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  const resp = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const text = await resp.text()
  let data: unknown
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = text
    }
  }
  if (resp.status === 401 && token) {
    setToken('')
    onSignedOut()
  }
  if (data && typeof data === 'object' && 'error' in data) {
    throw new ApiError(resp.status, String((data as { error: unknown }).error))
  }
  if (!resp.ok) throw new ApiError(resp.status, `HTTP ${resp.status}`)
  return data as T
}

/** Reads every page of a listing. */
export async function listAll<T>(path: string): Promise<T[]> {
  const pageSize = 200
  const all: T[] = []
  for (let current = 1; ; current++) {
    const sep = path.includes('?') ? '&' : '?'
    const page = await api<Page<T>>('GET', `${path}${sep}current=${current}&pageSize=${pageSize}`)
    all.push(...page.data)
    if (page.data.length < pageSize || all.length >= page.total) return all
  }
}

interface AuthBody {
  type?: string
  access_token?: string
  tfa_type?: string
  secret?: string
  user: User
}

/** A sign-in that waits for its second code. */
export interface SecondStep {
  username: string
  secret: string
  /** `tfa_check` for a code from an app, `email_check` for one sent by email. */
  kind: string
  email: string
}

async function signedIn(body: AuthBody): Promise<User> {
  setToken(body.access_token ?? '')
  // The answer to a login carries the plain user; the console also needs its permissions.
  return api<User>('POST', '/api/currentUser', {})
}

/** Returns the user, or what the second step needs. */
export async function login(username: string, password: string): Promise<User | SecondStep> {
  const body = await api<AuthBody>('POST', '/api/login', {
    username,
    password,
    type: 'account',
    deviceInfo: browserInfo(),
  })
  if (body.type === 'email_check') {
    return {
      username,
      secret: body.secret ?? '',
      kind: body.tfa_type || 'email_check',
      email: body.user?.email ?? '',
    }
  }
  return signedIn(body)
}

export async function loginWithCode(step: SecondStep, code: string): Promise<User> {
  const body = await api<AuthBody>('POST', '/api/login', {
    username: step.username,
    secret: step.secret,
    verificationCode: code,
    tfaCode: step.kind === 'tfa_check' ? code : undefined,
    type: 'email_code',
    deviceInfo: browserInfo(),
  })
  return signedIn(body)
}

export async function logout() {
  try {
    await api('POST', '/api/logout', {})
  } finally {
    setToken('')
  }
}

function browserInfo() {
  return { os: navigator.platform, type: 'browser', name: navigator.userAgent.slice(0, 120) }
}

/** Names of the single sign-on providers the server offers. */
export async function loginOptions(): Promise<string[]> {
  const options = await api<string[]>('GET', '/api/login-options')
  for (const item of options) {
    if (item.startsWith('common-oidc/')) {
      const list = JSON.parse(item.slice('common-oidc/'.length)) as { name: string }[]
      return list.map((x) => x.name)
    }
  }
  return options.filter((x) => x.startsWith('oidc/')).map((x) => x.slice('oidc/'.length))
}

/**
 * Sends the browser to the provider. The server brings it back to this page afterwards,
 * where `finishSingleSignOn` collects the login.
 */
export async function startSingleSignOn(op: string) {
  const res = await api<{ code: string; url: string }>('POST', '/api/oidc/auth', {
    op,
    id: '',
    uuid: '',
    deviceInfo: browserInfo(),
    apiDomain: location.origin,
  })
  sessionStorage.setItem(OIDC_CODE_KEY, res.code)
  location.assign(res.url)
}

/** Returns the user if this page load is the return from the provider. */
export async function finishSingleSignOn(): Promise<User | null> {
  const code = sessionStorage.getItem(OIDC_CODE_KEY)
  if (!code) return null
  sessionStorage.removeItem(OIDC_CODE_KEY)
  const body = await api<AuthBody>(
    'GET',
    `/api/oidc/auth-query?code=${encodeURIComponent(code)}&id=&uuid=`,
  )
  return signedIn(body)
}
