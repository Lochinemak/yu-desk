import { useState } from 'react'
import { api, type User } from './api'
import { errorText, t } from './i18n'
import { LanguageMenu } from './menus'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { CheckField, ErrorText, Field, FieldGrid, Muted, Notice, PageHeader, Panel, Row } from './ui'
import { useLoader } from './useLoader'

interface ClientConfig {
  host: string
  relay: string
  api: string
  key: string
  /** Settings as base64url JSON, reversed: what the client imports. */
  config: string
  file_name: string
  file_name_ok: boolean
  /** QR code of `config=<config>`, as SVG. */
  qr: string
}

interface ClientSettings {
  settings: { host: string; relay: string; api: string; public: boolean }
  default_host: string
  default_api: string
}

const DOWNLOADS = 'https://github.com/rustdesk/rustdesk/releases/latest'

function Copy(props: { text: string }) {
  const [done, setDone] = useState(false)
  return (
    <Button
      type="button"
      variant="outline"
      size="sm"
      onClick={() =>
        void navigator.clipboard.writeText(props.text).then(() => {
          setDone(true)
          setTimeout(() => setDone(false), 1500)
        })
      }
    >
      {done ? t('copied') : t('copy')}
    </Button>
  )
}

/** A value to copy, shown in a box with its copy button beside it. */
function Code(props: { text: string; children?: string }) {
  return (
    <div className="flex items-center gap-2">
      <code className="min-w-0 flex-1 rounded-md bg-muted px-2 py-1.5 font-mono text-sm break-all select-all">
        {props.children ?? props.text}
      </code>
      <Copy text={props.text} />
    </div>
  )
}

function Value(props: { label: string; value: string }) {
  return (
    <div className="flex items-center gap-2">
      <span className="w-24 shrink-0 text-sm text-muted-foreground">{props.label}</span>
      <code className="min-w-0 flex-1 rounded-md bg-muted px-2 py-1.5 font-mono text-sm break-all">
        {props.value || '—'}
      </code>
      {props.value && <Copy text={props.value} />}
    </div>
  )
}

/** How to point the official client at this server. With `me`, for a signed-in user. */
export function ClientSetup(props: { me?: User }) {
  const path = props.me ? '/api/client-config' : '/api/client-config/public'
  const { data, error, reload } = useLoader(() => api<ClientConfig>('GET', path))
  const c = data

  return (
    <section>
      <PageHeader title={t('clientSetup')} />
      {props.me?.is_admin && <SetupSettings onSaved={() => void reload()} />}
      <ErrorText className="mb-3">{error}</ErrorText>
      {c && !c.host && <Notice>{t('setupNoHost')}</Notice>}
      {c && c.host && (
        <>
          <Muted className="mb-4">
            {t('setupIntro')}{' '}
            <a className="text-primary hover:underline" href={DOWNLOADS} target="_blank" rel="noreferrer">
              {t('setupDownload')}
            </a>
          </Muted>

          <Panel title={t('setupWindows')}>
            <p className="text-sm">{t('setupWindowsText')}</p>
            {c.file_name_ok ? (
              <Code text={c.file_name} />
            ) : (
              <Notice className="mb-0">{t('setupNameTooLong')}</Notice>
            )}
          </Panel>

          <Panel>
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div className="flex min-w-0 flex-1 basis-64 flex-col gap-3">
                <h3 className="text-base font-semibold">{t('setupPhone')}</h3>
                <p className="text-sm">{t('setupPhoneText')}</p>
              </div>
              {c.qr && (
                <img
                  className="rounded-md bg-white p-2"
                  alt={t('setupPhone')}
                  width="200"
                  height="200"
                  src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(c.qr)}`}
                />
              )}
            </div>
          </Panel>

          <Panel title={t('setupDesktop')}>
            <p className="text-sm">{t('setupDesktopText')}</p>
            <Code text={c.config} />
            <Muted>{t('setupCommandLine')}</Muted>
            <Code text={`rustdesk --config ${c.config}`} />
          </Panel>

          <Panel title={t('setupManual')}>
            <p className="text-sm">{t('setupManualText')}</p>
            <div className="flex flex-col gap-2">
              <Value label={t('idServer')} value={c.host} />
              <Value label={t('relayServer')} value={c.relay} />
              <Value label={t('apiServer')} value={c.api} />
              <Value label="Key" value={c.key} />
            </div>
          </Panel>
        </>
      )}
    </section>
  )
}

function SetupSettings(props: { onSaved: () => void }) {
  const { data, error, reload } = useLoader(() => api<ClientSettings>('GET', '/api/settings/client-config'))
  return (
    <>
      <ErrorText className="mb-3">{error}</ErrorText>
      {data && (
        <SetupForm
          key={JSON.stringify(data)}
          data={data}
          onSaved={() => {
            void reload()
            props.onSaved()
          }}
        />
      )}
    </>
  )
}

function SetupForm(props: { data: ClientSettings; onSaved: () => void }) {
  const s = props.data.settings
  const [host, setHost] = useState(s.host)
  const [relay, setRelay] = useState(s.relay)
  const [apiServer, setApiServer] = useState(s.api)
  const [shared, setShared] = useState(s.public)
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')

  async function save() {
    try {
      await api('PUT', '/api/settings/client-config', {
        host,
        relay,
        api: apiServer,
        public: shared,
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
    <Panel title={t('setupSettings')}>
      <form
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault()
          void save()
        }}
      >
        <Muted>{t('setupSettingsHint')}</Muted>
        <FieldGrid>
          <Field label={t('idServer')}>
            <Input value={host} onChange={(e) => setHost(e.target.value)} placeholder={props.data.default_host} />
          </Field>
          <Field label={t('relayServer')} hint={t('setupRelayHint')}>
            <Input value={relay} onChange={(e) => setRelay(e.target.value)} />
          </Field>
          <Field label={t('apiServer')}>
            <Input
              value={apiServer}
              onChange={(e) => setApiServer(e.target.value)}
              placeholder={props.data.default_api}
            />
          </Field>
        </FieldGrid>
        <CheckField label={t('setupPublic')} checked={shared} onChange={setShared} />
        <Row>
          <Button type="submit">{t('save')}</Button>
        </Row>
        {message && <Notice className="mb-0">{message}</Notice>}
        <ErrorText>{error}</ErrorText>
      </form>
    </Panel>
  )
}

/** The same, for people not signed in, when the administrator shares it. */
export function PublicSetup() {
  return (
    <main className="mx-auto max-w-3xl px-4 py-6 sm:px-6">
      <Row className="mb-4 justify-end">
        <Button type="button" variant="ghost" size="sm" onClick={() => location.assign(location.pathname)}>
          {t('toSignIn')}
        </Button>
        <LanguageMenu />
      </Row>
      <ClientSetup />
    </main>
  )
}
