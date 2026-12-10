import { useEffect, useState } from 'react'
import { api } from './api'
import { errorText, t } from './i18n'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import {
  CheckField,
  DataTable,
  Empty,
  ErrorText,
  Field,
  FormDialog,
  Muted,
  Notice,
  Panel,
  Row,
  Section,
  StateBadge,
  WarnBadge,
} from './ui'
import { useLoader } from './useLoader'

interface Place {
  lat: number
  lon: number
  label: string
}

interface RelayEntry {
  host: string
  note: string
  enabled: boolean
  lat: number | null
  lon: number | null
}

interface RelayStatus extends RelayEntry {
  online: boolean | null
  latency_ms: number | null
  ip: string | null
  place: Place | null
  place_from: '' | 'manual' | 'geoip'
}

interface RelayList {
  source: 'console' | 'args'
  relays: RelayStatus[]
}

interface GeoStatus {
  file: string
  auto: boolean
  loaded: boolean
  source: 'file' | 'db-ip' | null
  path: string | null
  database_type: string | null
  built_at: number | null
  updating: boolean
  last_error: string
}

interface TestResult {
  a: Place | null
  b: Place | null
  relay: string | null
  reason: 'only' | 'nearest' | 'rotation'
  km: number | null
}

function placeText(p: Place | null): string {
  if (!p) return t('unknownPlace')
  return p.label || `${p.lat.toFixed(2)}, ${p.lon.toFixed(2)}`
}

export function Relays() {
  const list = useLoader(() => api<RelayList>('GET', '/api/relays'))
  const [editing, setEditing] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function checkNow() {
    setBusy(true)
    try {
      await api('POST', '/api/relays/check', {})
      await list.reload()
      setError('')
    } catch (err) {
      setError(errorText(err))
    }
    setBusy(false)
  }

  const data = list.data
  return (
    <Section
      title={t('relays')}
      actions={
        <>
          <Button variant="outline" onClick={() => void checkNow()} disabled={busy}>
            {t('checkNow')}
          </Button>
          <Button onClick={() => setEditing(true)} disabled={!data}>
            {t('editList')}
          </Button>
        </>
      }
    >
      <Muted className="mb-3">{t('relaysIntro')}</Muted>
      <ErrorText className="mb-3">{list.error || error}</ErrorText>
      {data?.source === 'args' && <Notice>{t('relaysFromArgs')}</Notice>}
      {data && data.relays.length === 0 && <Empty>{t('noRelays')}</Empty>}
      {data && data.relays.length > 0 && (
        <DataTable>
          <TableHeader>
            <TableRow>
              <TableHead>{t('relayAddress')}</TableHead>
              <TableHead>{t('status')}</TableHead>
              <TableHead>IP</TableHead>
              <TableHead>{t('location')}</TableHead>
              <TableHead>{t('note')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {data.relays.map((r) => (
              <TableRow key={r.host}>
                <TableCell className="font-mono">{r.host}</TableCell>
                <TableCell>
                  {!r.enabled ? (
                    <StateBadge on={false}>{t('disabled')}</StateBadge>
                  ) : r.online === null ? (
                    <StateBadge on={false}>{t('notChecked')}</StateBadge>
                  ) : r.online ? (
                    <StateBadge on>
                      {t('relayUp')} {r.latency_ms ?? 0} ms
                    </StateBadge>
                  ) : (
                    <WarnBadge>{t('relayDown')}</WarnBadge>
                  )}
                </TableCell>
                <TableCell className="font-mono">{r.ip ?? ''}</TableCell>
                <TableCell>
                  {placeText(r.place)}
                  {r.place_from && (
                    <span className="text-xs text-muted-foreground">
                      {' '}
                      ({r.place_from === 'manual' ? t('placeManual') : t('placeGeoip')})
                    </span>
                  )}
                </TableCell>
                <TableCell className="max-w-64 min-w-32 whitespace-normal">{r.note}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </DataTable>
      )}
      <GeoIp />
      {editing && data && (
        <EditRelays
          relays={data.relays}
          onClose={() => {
            setEditing(false)
            void list.reload()
          }}
        />
      )}
    </Section>
  )
}

function numberOrNull(s: string): number | null {
  const v = s.trim()
  return v === '' ? null : Number(v)
}

function EditRelays(props: { relays: RelayEntry[]; onClose: () => void }) {
  const [rows, setRows] = useState(
    props.relays.map((r) => ({
      host: r.host,
      note: r.note,
      enabled: r.enabled,
      lat: r.lat === null ? '' : String(r.lat),
      lon: r.lon === null ? '' : String(r.lon),
    })),
  )
  type Row = (typeof rows)[number]
  const change = (i: number, patch: Partial<Row>) =>
    setRows(rows.map((r, j) => (j === i ? { ...r, ...patch } : r)))

  async function save() {
    await api('PUT', '/api/relays', {
      relays: rows
        .filter((r) => r.host.trim())
        .map((r) => ({
          host: r.host.trim(),
          note: r.note,
          enabled: r.enabled,
          lat: numberOrNull(r.lat),
          lon: numberOrNull(r.lon),
        })),
    })
  }

  return (
    <FormDialog title={t('relays')} wide onSubmit={save} onClose={props.onClose}>
      <Muted className="text-xs">{t('relaysEditHint')}</Muted>
      {rows.map((r, i) => (
        <div key={i} className="grid grid-cols-4 items-center gap-1.5 border-b border-dashed pb-4">
          <Input
            value={r.host}
            onChange={(e) => change(i, { host: e.target.value })}
            placeholder="relay.example.com:21117"
            aria-label={t('relayAddress')}
            className="col-span-2"
          />
          <Input
            value={r.note}
            onChange={(e) => change(i, { note: e.target.value })}
            placeholder={t('note')}
            aria-label={t('note')}
            className="col-span-2"
          />
          <Input
            value={r.lat}
            onChange={(e) => change(i, { lat: e.target.value })}
            placeholder={t('latitude')}
            aria-label={t('latitude')}
            inputMode="decimal"
          />
          <Input
            value={r.lon}
            onChange={(e) => change(i, { lon: e.target.value })}
            placeholder={t('longitude')}
            aria-label={t('longitude')}
            inputMode="decimal"
          />
          <CheckField
            label={t('enable')}
            checked={r.enabled}
            onChange={(checked) => change(i, { enabled: checked })}
          />
          <Button
            type="button"
            variant="destructive"
            size="sm"
            className="justify-self-end"
            onClick={() => setRows(rows.filter((_, j) => j !== i))}
          >
            {t('delete')}
          </Button>
        </div>
      ))}
      <Button
        type="button"
        variant="outline"
        className="self-start"
        onClick={() => setRows([...rows, { host: '', note: '', enabled: true, lat: '', lon: '' }])}
      >
        {t('addRelay')}
      </Button>
    </FormDialog>
  )
}

function GeoIp() {
  const status = useLoader(() => api<GeoStatus>('GET', '/api/settings/geoip'))
  const [error, setError] = useState('')
  const s = status.data
  const { reload } = status

  // A download takes a while; follow it.
  useEffect(() => {
    if (!s?.updating) return
    const timer = setInterval(() => void reload(), 3000)
    return () => clearInterval(timer)
  }, [s?.updating, reload])

  async function act(run: () => Promise<unknown>) {
    try {
      await run()
      setError('')
    } catch (err) {
      setError(errorText(err))
    }
    await reload()
  }

  return (
    <Panel title={t('geoip')} className="mt-4">
      <Muted>{t('geoipIntro')}</Muted>
      <ErrorText>{status.error || error}</ErrorText>
      {s && (
        <>
          {s.file ? (
            <p className="text-sm">{t('geoipFromFile', { path: s.file })}</p>
          ) : (
            <CheckField
              label={t('geoipAuto')}
              checked={s.auto}
              onChange={(auto) => {
                void act(() => api('PUT', '/api/settings/geoip', { auto }))
              }}
            />
          )}
          <Row>
            {s.updating ? (
              <StateBadge on={false}>{t('geoipUpdating')}</StateBadge>
            ) : s.loaded ? (
              <StateBadge on>{t('geoipLoaded')}</StateBadge>
            ) : (
              <StateBadge on={false}>{t('geoipNone')}</StateBadge>
            )}
            {s.loaded && (
              <span className="text-xs text-muted-foreground">
                {s.database_type}
                {s.built_at ? ` · ${new Date(s.built_at * 1000).toLocaleDateString()}` : ''}
              </span>
            )}
          </Row>
          {s.last_error && <ErrorText className="text-xs">{s.last_error}</ErrorText>}
          {(s.auto || s.file) && (
            <Button
              type="button"
              variant="outline"
              className="self-start"
              disabled={s.updating}
              onClick={() => void act(() => api('POST', '/api/settings/geoip/update', {}))}
            >
              {t('geoipUpdate')}
            </Button>
          )}
          {s.source === 'db-ip' && (
            <Muted className="text-xs">
              <a
                href="https://db-ip.com"
                target="_blank"
                rel="noreferrer"
                className="underline underline-offset-4 hover:text-foreground"
              >
                IP Geolocation by DB-IP
              </a>{' '}
              (CC BY 4.0)
            </Muted>
          )}
        </>
      )}
      <RelayTest />
    </Panel>
  )
}

function RelayTest() {
  const [a, setA] = useState('')
  const [b, setB] = useState('')
  const [result, setResult] = useState<TestResult>()
  const [error, setError] = useState('')

  async function run() {
    try {
      setResult(await api<TestResult>('POST', '/api/relays/test', { a, b }))
      setError('')
    } catch (err) {
      setError(errorText(err))
      setResult(undefined)
    }
  }

  return (
    <form
      className="flex flex-col gap-3 border-t pt-4"
      onSubmit={(e) => {
        e.preventDefault()
        void run()
      }}
    >
      <h3 className="text-base font-semibold">{t('relayTest')}</h3>
      <Row>
        <Input
          className="w-52"
          value={a}
          onChange={(e) => setA(e.target.value)}
          placeholder={t('relayTestA')}
          required
        />
        <Input
          className="w-52"
          value={b}
          onChange={(e) => setB(e.target.value)}
          placeholder={t('relayTestB')}
          required
        />
        <Button type="submit" variant="outline">
          {t('relayTestRun')}
        </Button>
      </Row>
      <ErrorText>{error}</ErrorText>
      {result && (
        <p className="text-sm">
          {placeText(result.a)} ↔ {placeText(result.b)}:{' '}
          {result.relay ? <strong className="font-mono">{result.relay}</strong> : t('noRelays')}
          <span className="text-xs text-muted-foreground">
            {' '}
            (
            {result.reason === 'nearest'
              ? t('relayNearest', { km: String(result.km ?? 0) })
              : result.reason === 'rotation'
                ? t('relayRotation')
                : t('relayOnly')}
            )
          </span>
        </p>
      )}
    </form>
  )
}

interface CorsSettings {
  public: boolean
  origins: string[]
}

export function WebClient() {
  const { data, error, reload } = useLoader(() => api<CorsSettings>('GET', '/api/settings/web-client'))
  return (
    <Section title={t('webClient')}>
      <ErrorText className="mb-3">{error}</ErrorText>
      {data && <WebClientForm key={JSON.stringify(data)} settings={data} onSaved={() => void reload()} />}
    </Section>
  )
}

function WebClientForm(props: { settings: CorsSettings; onSaved: () => void }) {
  const [pub, setPub] = useState(props.settings.public)
  const [origins, setOrigins] = useState(props.settings.origins.join('\n'))
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const host = location.host

  async function save() {
    try {
      await api('PUT', '/api/settings/web-client', {
        public: pub,
        origins: origins.split(/\s+/).filter(Boolean),
      })
      setError('')
      setMessage(t('saved'))
      props.onSaved()
    } catch (err) {
      setError(errorText(err))
      setMessage('')
    }
  }

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void save()
      }}
    >
      <Panel>
        <Muted>{t('webClientIntro')}</Muted>
        <CheckField label={t('webClientPublic')} checked={pub} onChange={setPub} />
        <ol className="list-decimal pl-5 text-xs text-muted-foreground">
          <li>{t('webClientStep1')}</li>
          <li>{t('webClientStep2', { host })}</li>
          <li>{t('webClientStep3')}</li>
        </ol>
        <Field label={t('webClientOrigins')} hint={t('webClientOriginsHint')}>
          <Textarea
            rows={3}
            value={origins}
            onChange={(e) => setOrigins(e.target.value)}
            placeholder="https://desk.example.org"
          />
        </Field>
        <Button type="submit" className="self-start">
          {t('save')}
        </Button>
        {message && <Notice className="mb-0">{message}</Notice>}
        <ErrorText>{error}</ErrorText>
      </Panel>
    </form>
  )
}
