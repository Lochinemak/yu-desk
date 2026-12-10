import { useEffect, useRef, useState } from 'react'
import { api, getToken, ApiError, type Page } from './api'
import { errorText, t, useLang, type Key } from './i18n'
import { RefreshCwIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import {
  CheckField,
  confirmDialog,
  DataTable,
  dateTime,
  Empty,
  ErrorText,
  Loading,
  Notice,
  PageHeader,
  Row,
  RowActions,
  StateBadge,
} from './ui'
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
  return ts ? dateTime(new Date(ts * 1000)) : ''
}

function Who(props: { id: string; name: string }) {
  if (!props.id && !props.name) return <span className="text-muted-foreground">—</span>
  return (
    <>
      <span className="font-mono">{props.id}</span>
      {props.name && <span className="text-muted-foreground"> · {props.name}</span>}
    </>
  )
}

function Info(props: { info: Record<string, unknown> }) {
  const entries = Object.entries(props.info ?? {}).filter(([, v]) => v !== '' && v !== null)
  if (entries.length === 0) return null
  return (
    <span className="text-xs text-muted-foreground">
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
  const [notice, setNotice] = useState('')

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
    if (!(await confirmDialog(t('disconnectConfirm', { id: r.id })))) return
    try {
      await api('POST', `/api/audits/conn/${r.guid}/disconnect`)
      setActionError('')
      setNotice(t('disconnectSent'))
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
      <PageHeader title={t('audit')}>
        <Button variant="outline" onClick={() => void reload()} disabled={loading}>
          <RefreshCwIcon />
          {t('refresh')}
        </Button>
        <Button variant="outline" onClick={() => void exportCsv()}>
          {t('exportCsv')}
        </Button>
      </PageHeader>
      <Tabs className="mb-4" value={kind} onValueChange={(k) => show({ kind: k as Kind, page: 1 })}>
        <TabsList>
          {TABS.map(([k, label]) => (
            <TabsTrigger key={k} value={k}>
              {t(label)}
            </TabsTrigger>
          ))}
        </TabsList>
      </Tabs>
      <form
        className="mb-4 flex flex-wrap items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault()
          show({ page: 1, query: buildQuery() })
        }}
      >
        <Input
          className="w-44"
          placeholder={kind === 'console' ? t('filterTarget') : t('filterDevice')}
          value={device}
          onChange={(e) => setDevice(e.target.value)}
        />
        {kind !== 'alarm' && (
          <Input
            className="w-44"
            placeholder={kind === 'console' ? t('filterOperator') : t('filterRemote')}
            value={remote}
            onChange={(e) => setRemote(e.target.value)}
          />
        )}
        <label className="flex items-center gap-2 text-sm">
          {t('since')}
          <Input className="w-40" type="date" value={since} onChange={(e) => setSince(e.target.value)} />
        </label>
        {kind === 'conn' && (
          <CheckField
            className="items-center"
            label={t('activeOnly')}
            checked={activeOnly}
            onChange={setActiveOnly}
          />
        )}
        <Button type="submit">{t('search')}</Button>
      </form>
      {notice && <Notice>{notice}</Notice>}
      <ErrorText className="mb-3">{error || actionError}</ErrorText>
      {!current && loading && <Loading />}
      {current && rows.length === 0 && <Empty>{t('noRecords')}</Empty>}
      {rows.length > 0 && (
        <DataTable actions={kind === 'conn'}>
          {kind === 'conn' && (
            <>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('startedAt')}</TableHead>
                  <TableHead>{t('endedAt')}</TableHead>
                  <TableHead>{t('controlledDevice')}</TableHead>
                  <TableHead>{t('fromDevice')}</TableHead>
                  <TableHead>{t('account')}</TableHead>
                  <TableHead>IP</TableHead>
                  <TableHead>{t('connType')}</TableHead>
                  <TableHead>{t('authMethod')}</TableHead>
                  <TableHead>{t('note')}</TableHead>
                  <TableHead className="text-right">{t('actions')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {(rows as ConnRecord[]).map((r) => (
                  <TableRow key={r.guid}>
                    <TableCell>{time(r.created_at)}</TableCell>
                    <TableCell>
                      {r.is_active ? <StateBadge on>{t('ongoing')}</StateBadge> : time(r.end_time)}
                    </TableCell>
                    <TableCell>
                      <Who id={r.id} name={r.device_name} />
                    </TableCell>
                    <TableCell>
                      <Who id={r.remote} name={r.remote_name} />
                    </TableCell>
                    <TableCell>{r.user_name}</TableCell>
                    <TableCell className="font-mono">{r.ip}</TableCell>
                    <TableCell>
                      {r.conn_type === undefined ? (
                        <span className="text-muted-foreground">{t('notLoggedIn')}</span>
                      ) : (
                        (codes.connType[r.conn_type] ?? r.conn_type)
                      )}
                    </TableCell>
                    <TableCell>
                      {[codes.primaryAuth[r.primary_auth ?? 0], codes.twoFactor[r.two_factor ?? 0]]
                        .filter(Boolean)
                        .join(' + ')}
                    </TableCell>
                    <TableCell className="max-w-64 min-w-32 whitespace-normal">{r.note}</TableCell>
                    <TableCell>
                      <RowActions>
                        {r.is_active && (
                          <Button variant="destructive" size="sm" onClick={() => void disconnect(r)}>
                            {t('disconnect')}
                          </Button>
                        )}
                      </RowActions>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </>
          )}
          {kind === 'file' && (
            <>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('time')}</TableHead>
                  <TableHead>{t('controlledDevice')}</TableHead>
                  <TableHead>{t('fromDevice')}</TableHead>
                  <TableHead>IP</TableHead>
                  <TableHead>{t('direction')}</TableHead>
                  <TableHead>{t('path')}</TableHead>
                  <TableHead>{t('files')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {(rows as FileRecord[]).map((r) => (
                  <TableRow key={r.guid}>
                    <TableCell>{time(r.created_at)}</TableCell>
                    <TableCell>
                      <Who id={r.id} name={r.device_name} />
                    </TableCell>
                    <TableCell>
                      <Who id={r.remote} name={r.remote_name} />
                    </TableCell>
                    <TableCell className="font-mono">{r.ip}</TableCell>
                    <TableCell>{codes.fileType[r.type] ?? r.type}</TableCell>
                    <TableCell className="max-w-64 min-w-32 font-mono break-all whitespace-normal">
                      {r.path}
                    </TableCell>
                    <TableCell className="max-w-64 min-w-32 whitespace-normal">
                      {t('fileCount', { n: String(r.num) })}
                      {r.files.length > 0 && (
                        <span className="text-xs text-muted-foreground">
                          {' '}
                          {r.files
                            .map(([name]) => name)
                            .filter(Boolean)
                            .join(', ')}
                        </span>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </>
          )}
          {kind === 'alarm' && (
            <>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('time')}</TableHead>
                  <TableHead>{t('device')}</TableHead>
                  <TableHead>{t('alarmType')}</TableHead>
                  <TableHead>IP</TableHead>
                  <TableHead>{t('account')}</TableHead>
                  <TableHead>{t('details')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {(rows as AlarmRecord[]).map((r) => (
                  <TableRow key={r.guid}>
                    <TableCell>{time(r.created_at)}</TableCell>
                    <TableCell>
                      <Who id={r.id} name={r.device_name} />
                    </TableCell>
                    <TableCell>{codes.alarm[r.typ] ?? r.typ}</TableCell>
                    <TableCell className="font-mono">{r.ip}</TableCell>
                    <TableCell>{r.user_name}</TableCell>
                    <TableCell className="max-w-64 min-w-32 whitespace-normal">
                      <Info info={r.info} />
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </>
          )}
          {kind === 'console' && (
            <>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('time')}</TableHead>
                  <TableHead>{t('operator')}</TableHead>
                  <TableHead>{t('category')}</TableHead>
                  <TableHead>{t('operation')}</TableHead>
                  <TableHead>{t('target')}</TableHead>
                  <TableHead>IP</TableHead>
                  <TableHead>{t('details')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {(rows as ConsoleRecord[]).map((r) => (
                  <TableRow key={r.guid}>
                    <TableCell>{time(r.created_at)}</TableCell>
                    <TableCell>{r.operator}</TableCell>
                    <TableCell>{codes.consoleType[r.typ] ?? r.typ}</TableCell>
                    <TableCell>{codes.consoleOp[r.iop] ?? r.iop}</TableCell>
                    <TableCell className="font-mono">{r.target}</TableCell>
                    <TableCell className="font-mono">{r.ip}</TableCell>
                    <TableCell className="max-w-64 min-w-32 whitespace-normal">
                      <Info info={r.info} />
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </>
          )}
        </DataTable>
      )}
      {total > PAGE_SIZE && (
        <Row className="mt-3 gap-3">
          <Button variant="outline" disabled={page <= 1} onClick={() => show({ page: page - 1 })}>
            {t('previous')}
          </Button>
          <span className="text-sm text-muted-foreground">
            {t('pageOf', { page: String(page), pages: String(pages), total: String(total) })}
          </span>
          <Button variant="outline" disabled={page >= pages} onClick={() => show({ page: page + 1 })}>
            {t('next')}
          </Button>
        </Row>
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
      className="mt-6 flex flex-wrap items-center gap-2"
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
      <label className="flex items-center gap-2 text-sm">
        {t('retention')}
        <Input
          type="number"
          min={0}
          max={36500}
          value={shown}
          onChange={(e) => setDays(e.target.value)}
          className="w-24"
        />
        {t('retentionDays')}
      </label>
      <Button type="submit" variant="outline">
        {t('save')}
      </Button>
      {message && <span className="text-sm text-muted-foreground">{message}</span>}
    </form>
  )
}
