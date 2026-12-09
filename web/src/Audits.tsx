import { useEffect, useRef, useState } from 'react'
import { api, getToken, ApiError, type Page } from './api'
import { errorText, t, useLang, type Key } from './i18n'
import { useLoader } from './useLoader'

type Kind = 'conn' | 'file' | 'alarm' | 'console'

const PAGE_SIZE = 50

interface ConnRecord {
  guid: string
  id: string
  device_name: string
  remote: string
  remote_name: string
  ip: string
  user_name: string
  conn_type?: number
  primary_auth?: number | null
  two_factor?: number | null
  note: string
  created_at: number
  end_time: number | null
  is_active: boolean
}

interface FileRecord {
  guid: string
  id: string
  device_name: string
  remote: string
  remote_name: string
  ip: string
  type: number
  path: string
  is_file: boolean
  num: number
  files: [string, number][]
  created_at: number
}

interface AlarmRecord {
  guid: string
  id: string
  device_name: string
  typ: number
  ip: string
  user_name: string
  info: Record<string, unknown>
  created_at: number
}

interface ConsoleRecord {
  guid: string
  operator: string
  typ: number
  iop: number
  target: string
  ip: string
  info: Record<string, unknown>
  created_at: number
}

/** Names of the codes devices and the server put in the records. */
const CODES = {
  zh: {
    connType: ['远程桌面', '文件传输', '端口转发', '查看摄像头', '终端'],
    primaryAuth: ['', '对方点击接受', '临时密码', '固定密码', '主被控切换'],
    twoFactor: ['', '两步验证', '受信任设备'],
    fileType: ['对方发送', '对方接收'],
    alarm: {
      0: '来自 IP 白名单以外的访问',
      1: '连续 30 次以上尝试',
      2: '一分钟内多次尝试',
      6: '同一 IPv6 前缀尝试过多',
      7: '终端系统登录失败过多',
      8: '终端系统登录并发过多',
      9: '会话越权操作',
      10: '来自 ID 白名单以外的访问',
    } as Record<number, string>,
    consoleType: ['分组', '用户', '设备', '地址簿', '策略', '设置'],
    consoleOp: [
      '登录', '新建组', '新建用户', '新建设备', '删除组', '断开设备连接', '启用用户',
      '禁用用户', '启用设备', '禁用设备', '修改组', '修改用户', '修改设备', '删除用户',
      '删除设备', '新建地址簿', '删除地址簿', '修改地址簿', '清除地址簿回收站中的设备',
      '清空地址簿回收站', '添加地址簿共享', '删除地址簿共享', '修改地址簿共享', '新建策略',
      '修改策略', '删除策略', '分配策略', '修改设置',
    ],
  },
  en: {
    connType: ['Remote desktop', 'File transfer', 'Port forwarding', 'View camera', 'Terminal'],
    primaryAuth: ['', 'Accepted by click', 'One-time password', 'Permanent password', 'Switched sides'],
    twoFactor: ['', '2FA', 'Trusted device'],
    fileType: ['Sent by the other side', 'Received by the other side'],
    alarm: {
      0: 'Access from outside the IP whitelist',
      1: 'Over 30 consecutive attempts',
      2: 'Several attempts within a minute',
      6: 'Too many attempts from one IPv6 prefix',
      7: 'Too many failed terminal OS logins',
      8: 'Too many concurrent terminal OS logins',
      9: 'Action outside the session scope',
      10: 'Access from outside the ID whitelist',
    } as Record<number, string>,
    consoleType: ['Groups', 'Users', 'Devices', 'Address books', 'Strategies', 'Settings'],
    consoleOp: [
      'Sign in', 'Add group', 'Add user', 'Add device', 'Delete group', 'Disconnect device',
      'Enable user', 'Disable user', 'Enable device', 'Disable device', 'Update group',
      'Update user', 'Update device', 'Delete user', 'Delete device', 'Add address book',
      'Delete address book', 'Update address book', 'Remove from recycle bin',
      'Empty recycle bin', 'Add sharing rule', 'Delete sharing rule', 'Update sharing rule',
      'Add strategy', 'Update strategy', 'Delete strategy', 'Assign strategy', 'Change settings',
    ],
  },
}

function time(ts: number | null | undefined): string {
  return ts ? new Date(ts * 1000).toLocaleString() : ''
}

function Who(props: { id: string; name: string }) {
  if (!props.id && !props.name) return <span className="muted">—</span>
  return (
    <>
      <span className="mono">{props.id}</span>
      {props.name && <span className="muted"> · {props.name}</span>}
    </>
  )
}

function Info(props: { info: Record<string, unknown> }) {
  const entries = Object.entries(props.info ?? {}).filter(([, v]) => v !== '' && v !== null)
  if (entries.length === 0) return null
  return (
    <span className="muted small">
      {entries.map(([k, v]) => `${k}: ${typeof v === 'string' ? v : JSON.stringify(v)}`).join(', ')}
    </span>
  )
}

const TABS: [Kind, Key][] = [
  ['conn', 'auditConn'],
  ['file', 'auditFile'],
  ['alarm', 'auditAlarm'],
  ['console', 'auditConsole'],
]

export function Audits() {
  const lang = useLang()
  const codes = CODES[lang]
  const [kind, setKind] = useState<Kind>('conn')
  const [page, setPage] = useState(1)
  const [device, setDevice] = useState('')
  const [remote, setRemote] = useState('')
  const [since, setSince] = useState('')
  const [activeOnly, setActiveOnly] = useState(false)
  // What the listing shows: the filters as they were when Search was pressed.
  const [query, setQuery] = useState('')
  const [actionError, setActionError] = useState('')

  // Each page remembers its kind: until the next one arrives, the old rows must not be
  // drawn in the new kind's table.
  const { data, error, loading, reload } = useLoader(async () => ({
    kind,
    ...(await api<Page<unknown>>(
      'GET',
      `/api/audits/${kind}?current=${page}&pageSize=${PAGE_SIZE}${query}`,
    )),
  }))

  function buildQuery(): string {
    const p = new URLSearchParams()
    const like = (v: string) => (v.includes('%') ? v : `%${v}%`)
    if (device.trim()) p.set(kind === 'console' ? 'target' : 'device', like(device.trim()))
    if (remote.trim()) p.set(kind === 'console' ? 'operator' : 'remote', like(remote.trim()))
    // The date picker gives a local day; the server wants a Unix time.
    if (since) p.set('since', String(Math.floor(new Date(`${since}T00:00:00`).getTime() / 1000)))
    if (kind === 'conn' && activeOnly) p.set('active', '1')
    const s = p.toString()
    return s ? `&${s}` : ''
  }

  function show(next: { kind?: Kind; page?: number; query?: string }) {
    if (next.kind !== undefined) setKind(next.kind)
    if (next.page !== undefined) setPage(next.page)
    if (next.query !== undefined) setQuery(next.query)
  }

  // Load again whenever what to show changes; the first load is the loader's own.
  const key = `${kind}|${page}|${query}`
  const shownKey = useRef(key)
  useEffect(() => {
    if (shownKey.current === key) return
    shownKey.current = key
    void reload()
  }, [key, reload])

  async function exportCsv() {
    try {
      const resp = await fetch(`/api/audits/${kind}?format=csv${buildQuery()}`, {
        headers: { Authorization: `Bearer ${getToken()}` },
      })
      if (!resp.ok) throw new ApiError(resp.status, `HTTP ${resp.status}`)
      const blob = await resp.blob()
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `${kind}-audit.csv`
      a.click()
      URL.revokeObjectURL(url)
      setActionError('')
    } catch (err) {
      setActionError(errorText(err))
    }
  }

  async function disconnect(r: ConnRecord) {
    if (!confirm(t('disconnectConfirm', { id: r.id }))) return
    try {
      await api('POST', `/api/audits/conn/${r.guid}/disconnect`)
      setActionError('')
      alert(t('disconnectSent'))
    } catch (err) {
      setActionError(errorText(err))
    }
  }

  const current = data?.kind === kind ? data : undefined
  const rows = (current?.data ?? []) as never[]
  const total = current?.total ?? 0
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE))
  return (
    <section>
      <div className="toolbar">
        <h2>{t('audit')}</h2>
        <button type="button" onClick={() => void reload()} disabled={loading}>
          {t('refresh')}
        </button>
        <button type="button" onClick={() => void exportCsv()}>
          {t('exportCsv')}
        </button>
      </div>
      <div className="subtabs">
        {TABS.map(([k, label]) => (
          <button
            key={k}
            type="button"
            className={kind === k ? 'tab active' : 'tab'}
            onClick={() => show({ kind: k, page: 1 })}
          >
            {t(label)}
          </button>
        ))}
      </div>
      <form
        className="inline-form filters"
        onSubmit={(e) => {
          e.preventDefault()
          show({ page: 1, query: buildQuery() })
        }}
      >
        <input
          placeholder={kind === 'console' ? t('filterTarget') : t('filterDevice')}
          value={device}
          onChange={(e) => setDevice(e.target.value)}
        />
        {kind !== 'alarm' && (
          <input
            placeholder={kind === 'console' ? t('filterOperator') : t('filterRemote')}
            value={remote}
            onChange={(e) => setRemote(e.target.value)}
          />
        )}
        <label className="check">
          {t('since')}
          <input type="date" value={since} onChange={(e) => setSince(e.target.value)} />
        </label>
        {kind === 'conn' && (
          <label className="check">
            <input
              type="checkbox"
              checked={activeOnly}
              onChange={(e) => setActiveOnly(e.target.checked)}
            />
            {t('activeOnly')}
          </label>
        )}
        <button type="submit">{t('search')}</button>
      </form>
      {(error || actionError) && (
        <p className="error" role="alert">
          {error || actionError}
        </p>
      )}
      {!current && loading && <p className="muted">{t('loading')}</p>}
      {current && rows.length === 0 && <p className="muted">{t('noRecords')}</p>}
      {rows.length > 0 && (
        <div className="table-wrap">
          <table>
            {kind === 'conn' && (
              <>
                <thead>
                  <tr>
                    <th>{t('startedAt')}</th>
                    <th>{t('endedAt')}</th>
                    <th>{t('controlledDevice')}</th>
                    <th>{t('fromDevice')}</th>
                    <th>{t('account')}</th>
                    <th>IP</th>
                    <th>{t('connType')}</th>
                    <th>{t('authMethod')}</th>
                    <th>{t('note')}</th>
                    <th>{t('actions')}</th>
                  </tr>
                </thead>
                <tbody>
                  {(rows as ConnRecord[]).map((r) => (
                    <tr key={r.guid}>
                      <td>{time(r.created_at)}</td>
                      <td>
                        {r.is_active ? (
                          <span className="badge on">{t('ongoing')}</span>
                        ) : (
                          time(r.end_time)
                        )}
                      </td>
                      <td>
                        <Who id={r.id} name={r.device_name} />
                      </td>
                      <td>
                        <Who id={r.remote} name={r.remote_name} />
                      </td>
                      <td>{r.user_name}</td>
                      <td className="mono">{r.ip}</td>
                      <td>
                        {r.conn_type === undefined ? (
                          <span className="muted">{t('notLoggedIn')}</span>
                        ) : (
                          (codes.connType[r.conn_type] ?? r.conn_type)
                        )}
                      </td>
                      <td>
                        {[codes.primaryAuth[r.primary_auth ?? 0], codes.twoFactor[r.two_factor ?? 0]]
                          .filter(Boolean)
                          .join(' + ')}
                      </td>
                      <td className="wrap">{r.note}</td>
                      <td className="row-actions">
                        {r.is_active && (
                          <button type="button" className="danger" onClick={() => void disconnect(r)}>
                            {t('disconnect')}
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </>
            )}
            {kind === 'file' && (
              <>
                <thead>
                  <tr>
                    <th>{t('time')}</th>
                    <th>{t('controlledDevice')}</th>
                    <th>{t('fromDevice')}</th>
                    <th>IP</th>
                    <th>{t('direction')}</th>
                    <th>{t('path')}</th>
                    <th>{t('files')}</th>
                  </tr>
                </thead>
                <tbody>
                  {(rows as FileRecord[]).map((r) => (
                    <tr key={r.guid}>
                      <td>{time(r.created_at)}</td>
                      <td>
                        <Who id={r.id} name={r.device_name} />
                      </td>
                      <td>
                        <Who id={r.remote} name={r.remote_name} />
                      </td>
                      <td className="mono">{r.ip}</td>
                      <td>{codes.fileType[r.type] ?? r.type}</td>
                      <td className="wrap mono">{r.path}</td>
                      <td className="wrap">
                        {t('fileCount', { n: String(r.num) })}
                        {r.files.length > 0 && (
                          <span className="muted small">
                            {' '}
                            {r.files
                              .map(([name]) => name)
                              .filter(Boolean)
                              .join(', ')}
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </>
            )}
            {kind === 'alarm' && (
              <>
                <thead>
                  <tr>
                    <th>{t('time')}</th>
                    <th>{t('device')}</th>
                    <th>{t('alarmType')}</th>
                    <th>IP</th>
                    <th>{t('account')}</th>
                    <th>{t('details')}</th>
                  </tr>
                </thead>
                <tbody>
                  {(rows as AlarmRecord[]).map((r) => (
                    <tr key={r.guid}>
                      <td>{time(r.created_at)}</td>
                      <td>
                        <Who id={r.id} name={r.device_name} />
                      </td>
                      <td>{codes.alarm[r.typ] ?? r.typ}</td>
                      <td className="mono">{r.ip}</td>
                      <td>{r.user_name}</td>
                      <td className="wrap">
                        <Info info={r.info} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </>
            )}
            {kind === 'console' && (
              <>
                <thead>
                  <tr>
                    <th>{t('time')}</th>
                    <th>{t('operator')}</th>
                    <th>{t('category')}</th>
                    <th>{t('operation')}</th>
                    <th>{t('target')}</th>
                    <th>IP</th>
                    <th>{t('details')}</th>
                  </tr>
                </thead>
                <tbody>
                  {(rows as ConsoleRecord[]).map((r) => (
                    <tr key={r.guid}>
                      <td>{time(r.created_at)}</td>
                      <td>{r.operator}</td>
                      <td>{codes.consoleType[r.typ] ?? r.typ}</td>
                      <td>{codes.consoleOp[r.iop] ?? r.iop}</td>
                      <td className="mono">{r.target}</td>
                      <td className="mono">{r.ip}</td>
                      <td className="wrap">
                        <Info info={r.info} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </>
            )}
          </table>
        </div>
      )}
      {total > PAGE_SIZE && (
        <div className="pager">
          <button type="button" disabled={page <= 1} onClick={() => show({ page: page - 1 })}>
            {t('previous')}
          </button>
          <span className="muted">
            {t('pageOf', { page: String(page), pages: String(pages), total: String(total) })}
          </span>
          <button type="button" disabled={page >= pages} onClick={() => show({ page: page + 1 })}>
            {t('next')}
          </button>
        </div>
      )}
      <Retention />
    </section>
  )
}

function Retention() {
  const { data, reload } = useLoader(() =>
    api<{ retention_days: number }>('GET', '/api/settings/audit'),
  )
  const [days, setDays] = useState<string>()
  const [message, setMessage] = useState('')
  const shown = days ?? String(data?.retention_days ?? '')
  return (
    <form
      className="inline-form retention"
      onSubmit={(e) => {
        e.preventDefault()
        void (async () => {
          try {
            await api('PUT', '/api/settings/audit', { retention_days: Number(shown) || 0 })
            setDays(undefined)
            setMessage(t('saved'))
            await reload()
          } catch (err) {
            setMessage(errorText(err))
          }
        })()
      }}
    >
      <label className="check">
        {t('retention')}
        <input
          type="number"
          min={0}
          max={36500}
          value={shown}
          onChange={(e) => setDays(e.target.value)}
          className="narrow"
        />
        {t('retentionDays')}
      </label>
      <button type="submit">{t('save')}</button>
      {message && <span className="muted">{message}</span>}
    </form>
  )
}
