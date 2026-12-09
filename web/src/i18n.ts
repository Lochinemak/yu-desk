import { useSyncExternalStore } from 'react'

const zh = {
  signIn: '登录',
  signInWith: '使用 {name} 登录',
  signOut: '退出登录',
  username: '用户名',
  password: '密码',
  or: '或',
  devices: '设备',
  users: '用户',
  refresh: '刷新',
  loading: '加载中…',
  online: '在线',
  offline: '离线',
  id: 'ID',
  deviceName: '设备名',
  owner: '归属用户',
  system: '系统',
  version: '版本',
  address: 'IP',
  lastOnline: '最后在线',
  note: '备注',
  actions: '操作',
  edit: '编辑',
  delete: '删除',
  save: '保存',
  cancel: '取消',
  unassigned: '未分配',
  noDevices: '还没有设备。把客户端的 ID 服务器指向本服务器后，设备会自动出现在这里。',
  noOwnDevices: '你名下还没有设备。在客户端里登录这个账户后，该设备会归到你名下。',
  deleteDeviceConfirm: '删除设备 {id}？如果它仍在运行，会重新注册并再次出现。',
  editDevice: '编辑设备 {id}',
  newUser: '新建用户',
  editUser: '编辑用户 {name}',
  displayName: '显示名',
  email: '邮箱',
  admin: '管理员',
  role: '角色',
  member: '成员',
  status: '状态',
  enabled: '正常',
  disabled: '已禁用',
  enable: '启用',
  disable: '禁用',
  newPassword: '新密码',
  newPasswordOptional: '新密码（留空则不修改）',
  passwordHint: '至少 8 个字符',
  deleteUserConfirm: '删除用户 {name}？其名下设备将变为未分配。',
  changePassword: '修改密码',
  currentPassword: '当前密码',
  passwordChanged: '密码已修改，其他地方的登录已退出。',
  signInMethod: '登录方式',
  passwordAndSso: '密码',
  ssoOnly: '单点登录',
  you: '（你）',
  language: 'English',
}

type Key = keyof typeof zh

const en: Record<Key, string> = {
  signIn: 'Sign in',
  signInWith: 'Continue with {name}',
  signOut: 'Sign out',
  username: 'User name',
  password: 'Password',
  or: 'or',
  devices: 'Devices',
  users: 'Users',
  refresh: 'Refresh',
  loading: 'Loading…',
  online: 'Online',
  offline: 'Offline',
  id: 'ID',
  deviceName: 'Name',
  owner: 'Owner',
  system: 'System',
  version: 'Version',
  address: 'IP',
  lastOnline: 'Last online',
  note: 'Note',
  actions: 'Actions',
  edit: 'Edit',
  delete: 'Delete',
  save: 'Save',
  cancel: 'Cancel',
  unassigned: 'Unassigned',
  noDevices: 'No devices yet. Point a client at this server and it will show up here.',
  noOwnDevices: 'You have no devices yet. Sign in to this account in the client to claim one.',
  deleteDeviceConfirm: 'Delete device {id}? If it is still running it will register again.',
  editDevice: 'Edit device {id}',
  newUser: 'New user',
  editUser: 'Edit user {name}',
  displayName: 'Display name',
  email: 'Email',
  admin: 'Administrator',
  role: 'Role',
  member: 'Member',
  status: 'Status',
  enabled: 'Active',
  disabled: 'Disabled',
  enable: 'Enable',
  disable: 'Disable',
  newPassword: 'New password',
  newPasswordOptional: 'New password (leave empty to keep)',
  passwordHint: 'At least 8 characters',
  deleteUserConfirm: 'Delete user {name}? Their devices become unassigned.',
  changePassword: 'Change password',
  currentPassword: 'Current password',
  passwordChanged: 'Password changed. Other logins were signed out.',
  signInMethod: 'Sign-in',
  passwordAndSso: 'Password',
  ssoOnly: 'Single sign-on',
  you: ' (you)',
  language: '中文',
}

/** What the server says, in Chinese. Anything not listed is shown as sent. */
const serverMessagesZh: Record<string, string> = {
  'Wrong credentials': '用户名或密码错误',
  'Too many attempts, please try again later': '尝试次数过多，请稍后再试',
  'This account is disabled': '该账户已被禁用',
  'Admin required!': '需要管理员权限',
  'Please log in again': '请重新登录',
  'User not found': '用户不存在',
  'Device not found': '设备不存在',
  'This user name is taken': '用户名已被占用',
  'This is the only administrator': '这是唯一的管理员，不能这样操作',
  'You cannot disable your own account': '不能禁用自己的账户',
  'You cannot delete your own account': '不能删除自己的账户',
  'The current password is wrong': '当前密码不正确',
  'Password must be at least 8 characters': '密码至少需要 8 个字符',
  'Password is too long': '密码过长',
  'The user name may contain letters, digits and _ - . @ (at most 64 characters)':
    '用户名只能包含字母、数字和 _ - . @，最多 64 个字符',
  'Cannot reach the sign-on provider': '无法连接单点登录服务',
  'The sign-in request has expired, please try again': '登录请求已过期，请重试',
  'The sign-in was cancelled or refused by the provider': '登录被取消或被单点登录服务拒绝',
  'Could not confirm your identity with the provider': '无法向单点登录服务确认你的身份',
  'No account for you here yet. Ask the administrator to create one.':
    '这里还没有你的账户，请联系管理员创建',
  'Server error': '服务器错误',
}

type Lang = 'zh' | 'en'
const LANG_KEY = 'yd_lang'
let lang: Lang =
  (localStorage.getItem(LANG_KEY) as Lang | null) ??
  (navigator.language.toLowerCase().startsWith('zh') ? 'zh' : 'en')
const listeners = new Set<() => void>()

export function toggleLang() {
  lang = lang === 'zh' ? 'en' : 'zh'
  localStorage.setItem(LANG_KEY, lang)
  document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en'
  listeners.forEach((f) => f())
}

export function t(key: Key, vars?: Record<string, string>): string {
  let text = (lang === 'zh' ? zh : en)[key]
  for (const [k, v] of Object.entries(vars ?? {})) text = text.replace(`{${k}}`, v)
  return text
}

export function errorText(err: unknown): string {
  const message = err instanceof Error ? err.message : String(err)
  return lang === 'zh' ? (serverMessagesZh[message] ?? message) : message
}

/** Re-renders the calling component when the language changes. */
export function useLang(): Lang {
  return useSyncExternalStore(
    (onChange) => {
      listeners.add(onChange)
      return () => listeners.delete(onChange)
    },
    () => lang,
  )
}
