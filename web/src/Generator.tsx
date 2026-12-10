import { useEffect, useState } from 'react'
import { api } from './api'
import { errorText, t, type Key } from './i18n'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { NativeSelect, NativeSelectOption } from '@/components/ui/native-select'
import { TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Textarea } from '@/components/ui/textarea'
import {
  CheckField,
  confirmDialog,
  DataTable,
  dateTime,
  ErrorText,
  Field,
  FieldGrid,
  Muted,
  Notice,
  PageHeader,
  Panel,
  Row,
  RowActions,
  Section,
  StateBadge,
  WarnBadge,
} from './ui'
import { useLoader } from './useLoader'

interface GenSettings {
  app_name: string
  android_package: string
  transport: string
  remote_config: boolean
  audio: boolean
  image_quality: string
  hide_powered_by: boolean
  default_settings: Record<string, string>
  override_settings: Record<string, string>
}

interface BuildFile {
  platform: string
  name: string
  size: number
  sha256: string
  url: string
}

interface Build {
  id: string
  created_at: number
  created_by: string
  app_name: string
  platforms: string[]
  status: 'starting' | 'building' | 'collecting' | 'done' | 'failed' | 'cancelled'
  run_url: string
  message: string
  files: BuildFile[]
  finished_at: number
}

interface Overview {
  configured: boolean
  repo?: string
  settings: GenSettings
  server: { host: string; relay: string; api: string; has_key: boolean }
  platforms: string[]
  builds: Build[]
}

const platformLabels: Record<string, string> = {
  'windows-x64': 'Windows x64',
  'macos-arm64': 'macOS (Apple silicon)',
  'macos-x64': 'macOS (Intel)',
  'android-arm64': 'Android arm64',
}

const statusKeys: Record<Build['status'], Key> = {
  starting: 'genStarting',
  building: 'genBuilding',
  collecting: 'genCollecting',
  done: 'genDone',
  failed: 'genFailed',
  cancelled: 'genCancelled',
}

function active(b: Build) {
  return b.status === 'starting' || b.status === 'building' || b.status === 'collecting'
}

function time(ts: number) {
  return ts ? dateTime(new Date(ts * 1000)) : '—'
}

function size(n: number) {
  return n >= 1 << 20 ? `${(n / (1 << 20)).toFixed(1)} MB` : `${Math.ceil(n / 1024)} KB`
}

function toLines(map: Record<string, string>) {
  return Object.entries(map)
    .map(([k, v]) => `${k}=${v}`)
    .join('\n')
}

function fromLines(text: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const line of text.split('\n')) {
    const trimmed = line.trim()
    if (!trimmed) continue
    const at = trimmed.indexOf('=')
    if (at < 0) throw new Error(t('genBadLine', { line: trimmed }))
    out[trimmed.slice(0, at).trim()] = trimmed.slice(at + 1).trim()
  }
  return out
}

/** Builds the official client with this server built in, on the administrator's fork. */
export function Generator() {
  const { data, error, reload } = useLoader(() => api<Overview>('GET', '/api/generator'))
  const running = data?.builds.some(active) ?? false

  useEffect(() => {
    if (!running) return
    const timer = setInterval(() => void reload(), 20000)
    return () => clearInterval(timer)
  }, [running, reload])

  return (
    <section>
      <PageHeader title={t('generator')} />
      <Muted className="mb-4">{t('genIntro')}</Muted>
      <ErrorText className="mb-3">{error}</ErrorText>
      {data && !data.configured && <Notice>{t('genNotConfigured')}</Notice>}
      {data && (
        <>
          <GenForm data={data} onSaved={() => void reload()} />
          {data.configured && <NewBuild data={data} running={running} onStarted={() => void reload()} />}
          {data.builds.length > 0 && <Builds builds={data.builds} onChanged={() => void reload()} />}
        </>
      )}
    </section>
  )
}

function GenForm(props: { data: Overview; onSaved: () => void }) {
  const s = props.data.settings
  const [appName, setAppName] = useState(s.app_name)
  const [androidPackage, setAndroidPackage] = useState(s.android_package)
  const [transport, setTransport] = useState(s.transport)
  const [remoteConfig, setRemoteConfig] = useState(s.remote_config)
  const [audio, setAudio] = useState(s.audio)
  const [quality, setQuality] = useState(s.image_quality)
  const [hidePoweredBy, setHidePoweredBy] = useState(s.hide_powered_by)
  const [defaults, setDefaults] = useState(toLines(s.default_settings))
  const [overrides, setOverrides] = useState(toLines(s.override_settings))
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const server = props.data.server

  async function save() {
    try {
      await api('PUT', '/api/generator/settings', {
        app_name: appName,
        android_package: androidPackage,
        transport,
        remote_config: remoteConfig,
        audio,
        image_quality: quality,
        hide_powered_by: hidePoweredBy,
        default_settings: fromLines(defaults),
        override_settings: fromLines(overrides),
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
    <Panel title={t('genSettings')}>
      <form
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault()
          void save()
        }}
      >
        <Muted>{t('genServerHint', { host: server.host || '—', api: server.api || '—' })}</Muted>
        <FieldGrid>
          <Field label={t('genAppName')} hint={t('genAppNameHint')}>
            <Input value={appName} onChange={(e) => setAppName(e.target.value)} required maxLength={40} />
          </Field>
          <Field label={t('genAndroidPackage')} hint={t('genAndroidPackageHint')}>
            <Input
              value={androidPackage}
              onChange={(e) => setAndroidPackage(e.target.value)}
              placeholder="com.example.desk"
            />
          </Field>
        </FieldGrid>
        <FieldGrid>
          <Field label={t('genTransport')} hint={t('genTransportHint')}>
            <NativeSelect className="w-full" value={transport} onChange={(e) => setTransport(e.target.value)}>
              <NativeSelectOption value="tcp">{t('genTransportTcp')}</NativeSelectOption>
              <NativeSelectOption value="udp">{t('genTransportUdp')}</NativeSelectOption>
              <NativeSelectOption value="websocket">{t('genTransportWs')}</NativeSelectOption>
            </NativeSelect>
          </Field>
          <Field label={t('genImageQuality')}>
            <NativeSelect className="w-full" value={quality} onChange={(e) => setQuality(e.target.value)}>
              <NativeSelectOption value="low">{t('genQualityLow')}</NativeSelectOption>
              <NativeSelectOption value="balanced">{t('genQualityBalanced')}</NativeSelectOption>
              <NativeSelectOption value="best">{t('genQualityBest')}</NativeSelectOption>
            </NativeSelect>
          </Field>
        </FieldGrid>
        <CheckField label={t('genRemoteConfig')} checked={remoteConfig} onChange={setRemoteConfig} />
        <CheckField label={t('genAudio')} checked={audio} onChange={setAudio} />
        <CheckField label={t('genHidePoweredBy')} checked={hidePoweredBy} onChange={setHidePoweredBy} />
        <FieldGrid>
          <Field label={t('genDefaults')} hint={t('genDefaultsHint')}>
            <Textarea
              className="font-mono"
              rows={4}
              value={defaults}
              onChange={(e) => setDefaults(e.target.value)}
              placeholder="view-style=adaptive"
            />
          </Field>
          <Field label={t('genOverrides')} hint={t('genOverridesHint')}>
            <Textarea
              className="font-mono"
              rows={4}
              value={overrides}
              onChange={(e) => setOverrides(e.target.value)}
              placeholder="enable-clipboard=N"
            />
          </Field>
        </FieldGrid>
        <Row>
          <Button type="submit">{t('save')}</Button>
        </Row>
        {message && <Notice className="mb-0">{message}</Notice>}
        <ErrorText>{error}</ErrorText>
      </form>
    </Panel>
  )
}

function NewBuild(props: { data: Overview; running: boolean; onStarted: () => void }) {
  const [chosen, setChosen] = useState<string[]>(props.data.platforms)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function start() {
    setBusy(true)
    try {
      await api('POST', '/api/generator/builds', { platforms: chosen })
      setError('')
      props.onStarted()
    } catch (err) {
      setError(errorText(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Panel title={t('genBuild')}>
      <Muted>{t('genBuildHint', { repo: props.data.repo ?? '' })}</Muted>
      <Row className="gap-x-6 gap-y-2">
        {props.data.platforms.map((p) => (
          <CheckField
            key={p}
            label={platformLabels[p] ?? p}
            checked={chosen.includes(p)}
            onChange={(checked) =>
              setChosen(checked ? [...chosen, p] : chosen.filter((x) => x !== p))
            }
          />
        ))}
      </Row>
      <Row>
        <Button
          type="button"
          disabled={busy || props.running || chosen.length === 0}
          onClick={() => void start()}
        >
          {props.running ? t('genRunning') : t('genStart')}
        </Button>
      </Row>
      <ErrorText>{error}</ErrorText>
    </Panel>
  )
}

/** A build's state as a badge: green when done, red when it failed, grey while it runs. */
function BuildStatus(props: { status: Build['status'] }) {
  const label = t(statusKeys[props.status] ?? 'genFailed')
  if (props.status === 'done') return <StateBadge on>{label}</StateBadge>
  if (props.status === 'starting' || props.status === 'building' || props.status === 'collecting') {
    return <Badge variant="secondary">{label}</Badge>
  }
  return <WarnBadge>{label}</WarnBadge>
}

function Builds(props: { builds: Build[]; onChanged: () => void }) {
  const [error, setError] = useState('')

  async function remove(b: Build) {
    if (!(await confirmDialog(t(active(b) ? 'genCancelConfirm' : 'genDeleteConfirm')))) return
    try {
      await api('DELETE', `/api/generator/builds/${b.id}`)
      setError('')
      props.onChanged()
    } catch (err) {
      setError(errorText(err))
    }
  }

  return (
    <Section title={t('genBuilds')}>
      <ErrorText className="mb-3">{error}</ErrorText>
      <DataTable actions>
        <TableHeader>
          <TableRow>
            <TableHead>{t('genStartedAt')}</TableHead>
            <TableHead>{t('genAppName')}</TableHead>
            <TableHead>{t('status')}</TableHead>
            <TableHead>{t('genFiles')}</TableHead>
            <TableHead className="text-right">{t('actions')}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {props.builds.map((b) => (
            <TableRow key={b.id}>
              <TableCell className="align-top">
                {time(b.created_at)}
                <div className="text-xs text-muted-foreground">{b.created_by}</div>
              </TableCell>
              <TableCell className="align-top">{b.app_name}</TableCell>
              <TableCell className="min-w-48 align-top whitespace-normal">
                <div className="flex flex-wrap items-center gap-2">
                  <BuildStatus status={b.status} />
                  {b.run_url && (
                    <a
                      className="text-primary hover:underline"
                      href={b.run_url}
                      target="_blank"
                      rel="noreferrer"
                    >
                      {t('genRun')}
                    </a>
                  )}
                </div>
                {b.message &&
                  b.message.split('; ').map((note) => (
                    <div key={note} className="mt-1 text-xs break-all text-muted-foreground">
                      {errorText(note)}
                    </div>
                  ))}
              </TableCell>
              <TableCell className="min-w-48 align-top whitespace-normal">
                {b.files.length === 0
                  ? active(b)
                    ? b.platforms.map((p) => platformLabels[p] ?? p).join(', ')
                    : '—'
                  : b.files.map((f) => (
                      <div key={f.name}>
                        <a className="text-primary hover:underline" href={f.url} download={f.name}>
                          {f.name}
                        </a>{' '}
                        <span className="text-xs text-muted-foreground">{size(f.size)}</span>
                      </div>
                    ))}
              </TableCell>
              <TableCell className="align-top">
                <RowActions>
                  <Button variant="destructive" size="sm" onClick={() => void remove(b)}>
                    {active(b) ? t('cancel') : t('delete')}
                  </Button>
                </RowActions>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </DataTable>
      <Muted className="mt-3">{t('genLinksHint')}</Muted>
    </Section>
  )
}
