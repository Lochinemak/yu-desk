import { useEffect, useState } from 'react'
import { api } from './api'
import { errorText, t } from './i18n'
import { Field, FormDialog } from './ui'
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
    <>
      <div className="toolbar spaced">
        <h2>{t('relays')}</h2>
        <button type="button" onClick={() => void checkNow()} disabled={busy}>
          {t('checkNow')}
        </button>
        <button type="button" className="primary" onClick={() => setEditing(true)} disabled={!data}>
          {t('editList')}
        </button>
      </div>
      <p className="muted">{t('relaysIntro')}</p>
      {(list.error || error) && <p className="error">{list.error || error}</p>}
      {data?.source === 'args' && <p className="notice">{t('relaysFromArgs')}</p>}
      {data && data.relays.length === 0 && <p className="muted">{t('noRelays')}</p>}
      {data && data.relays.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t('relayAddress')}</th>
                <th>{t('status')}</th>
                <th>IP</th>
                <th>{t('location')}</th>
                <th>{t('note')}</th>
              </tr>
            </thead>
            <tbody>
              {data.relays.map((r) => (
                <tr key={r.host}>
                  <td className="mono">{r.host}</td>
                  <td>
                    {!r.enabled ? (
                      <span className="badge">{t('disabled')}</span>
                    ) : r.online === null ? (
                      <span className="badge">{t('notChecked')}</span>
                    ) : r.online ? (
                      <span className="badge on">
                        {t('relayUp')} {r.latency_ms ?? 0} ms
                      </span>
                    ) : (
                      <span className="badge off-danger">{t('relayDown')}</span>
                    )}
                  </td>
                  <td className="mono">{r.ip ?? ''}</td>
                  <td>
                    {placeText(r.place)}
                    {r.place_from && (
                      <span className="muted small">
                        {' '}
                        ({r.place_from === 'manual' ? t('placeManual') : t('placeGeoip')})
                      </span>
                    )}
                  </td>
                  <td>{r.note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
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
    </>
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
    <FormDialog title={t('relays')} onSubmit={save} onClose={props.onClose}>
      <p className="muted small">{t('relaysEditHint')}</p>
      {rows.map((r, i) => (
        <div key={i} className="relay-row">
          <input
            value={r.host}
            onChange={(e) => change(i, { host: e.target.value })}
            placeholder="relay.example.com:21117"
            aria-label={t('relayAddress')}
            className="span2"
          />
          <input
            value={r.note}
            onChange={(e) => change(i, { note: e.target.value })}
            placeholder={t('note')}
            aria-label={t('note')}
            className="span2"
          />
          <input
            value={r.lat}
            onChange={(e) => change(i, { lat: e.target.value })}
            placeholder={t('latitude')}
            aria-label={t('latitude')}
            inputMode="decimal"
          />
          <input
            value={r.lon}
            onChange={(e) => change(i, { lon: e.target.value })}
            placeholder={t('longitude')}
            aria-label={t('longitude')}
            inputMode="decimal"
          />
          <label className="check">
            <input
              type="checkbox"
              checked={r.enabled}
              onChange={(e) => change(i, { enabled: e.target.checked })}
            />
            {t('enable')}
          </label>
          <button
            type="button"
            className="danger"
            onClick={() => setRows(rows.filter((_, j) => j !== i))}
          >
            {t('delete')}
          </button>
        </div>
      ))}
      <button
        type="button"
        onClick={() => setRows([...rows, { host: '', note: '', enabled: true, lat: '', lon: '' }])}
      >
        {t('addRelay')}
      </button>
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
    <div className="panel-box">
      <h3>{t('geoip')}</h3>
      <p className="muted">{t('geoipIntro')}</p>
      {(status.error || error) && <p className="error">{status.error || error}</p>}
      {s && (
        <>
          {s.file ? (
            <p>{t('geoipFromFile', { path: s.file })}</p>
          ) : (
            <label className="check">
              <input
                type="checkbox"
                checked={s.auto}
                onChange={(e) => {
                  const auto = e.target.checked
                  void act(() => api('PUT', '/api/settings/geoip', { auto }))
                }}
              />
              {t('geoipAuto')}
            </label>
          )}
          <p>
            {s.updating ? (
              <span className="badge">{t('geoipUpdating')}</span>
            ) : s.loaded ? (
              <span className="badge on">{t('geoipLoaded')}</span>
            ) : (
              <span className="badge">{t('geoipNone')}</span>
            )}{' '}
            {s.loaded && (
              <span className="muted small">
                {s.database_type}
                {s.built_at ? ` · ${new Date(s.built_at * 1000).toLocaleDateString()}` : ''}
              </span>
            )}
          </p>
          {s.last_error && <p className="error small">{s.last_error}</p>}
          {(s.auto || s.file) && (
            <button
              type="button"
              disabled={s.updating}
              onClick={() => void act(() => api('POST', '/api/settings/geoip/update', {}))}
            >
              {t('geoipUpdate')}
            </button>
          )}
          {s.source === 'db-ip' && (
            <p className="muted small">
              <a href="https://db-ip.com" target="_blank" rel="noreferrer">
                IP Geolocation by DB-IP
              </a>{' '}
              (CC BY 4.0)
            </p>
          )}
        </>
      )}
      <RelayTest />
    </div>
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
      className="relay-test"
      onSubmit={(e) => {
        e.preventDefault()
        void run()
      }}
    >
      <h3>{t('relayTest')}</h3>
      <div className="row-actions">
        <input value={a} onChange={(e) => setA(e.target.value)} placeholder={t('relayTestA')} required />
        <input value={b} onChange={(e) => setB(e.target.value)} placeholder={t('relayTestB')} required />
        <button type="submit">{t('relayTestRun')}</button>
      </div>
      {error && <p className="error">{error}</p>}
      {result && (
        <p>
          {placeText(result.a)} ↔ {placeText(result.b)}:{' '}
          {result.relay ? <strong className="mono">{result.relay}</strong> : t('noRelays')}
          <span className="muted small">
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
    <>
      <div className="toolbar spaced">
        <h2>{t('webClient')}</h2>
      </div>
      {error && <p className="error">{error}</p>}
      {data && <WebClientForm key={JSON.stringify(data)} settings={data} onSaved={() => void reload()} />}
    </>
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
      className="panel-box"
      onSubmit={(e) => {
        e.preventDefault()
        void save()
      }}
    >
      <p className="muted">{t('webClientIntro')}</p>
      <label className="check">
        <input type="checkbox" checked={pub} onChange={(e) => setPub(e.target.checked)} />
        {t('webClientPublic')}
      </label>
      <ol className="muted small steps">
        <li>{t('webClientStep1')}</li>
        <li>{t('webClientStep2', { host })}</li>
        <li>{t('webClientStep3')}</li>
      </ol>
      <Field label={t('webClientOrigins')} hint={t('webClientOriginsHint')}>
        <textarea
          rows={3}
          value={origins}
          onChange={(e) => setOrigins(e.target.value)}
          placeholder="https://desk.example.org"
        />
      </Field>
      <div className="row-actions">
        <button type="submit" className="primary">
          {t('save')}
        </button>
      </div>
      {message && <p className="notice">{message}</p>}
      {error && <p className="error">{error}</p>}
    </form>
  )
}
