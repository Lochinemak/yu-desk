import { useState } from 'react'
import { api, type User } from './api'
import { errorText, t, toggleLang } from './i18n'
import { Field } from './ui'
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
    <button
      type="button"
      className="small-button"
      onClick={() =>
        void navigator.clipboard.writeText(props.text).then(() => {
          setDone(true)
          setTimeout(() => setDone(false), 1500)
        })
      }
    >
      {done ? t('copied') : t('copy')}
    </button>
  )
}

function Value(props: { label: string; value: string }) {
  return (
    <div className="setup-value">
      <span className="muted">{props.label}</span>
      <code>{props.value || '—'}</code>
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
    <section className="setup">
      <div className="toolbar">
        <h2>{t('clientSetup')}</h2>
      </div>
      {props.me?.is_admin && <SetupSettings onSaved={() => void reload()} />}
      {error && <p className="error">{error}</p>}
      {c && !c.host && <p className="notice">{t('setupNoHost')}</p>}
      {c && c.host && (
        <>
          <p className="muted">
            {t('setupIntro')}{' '}
            <a href={DOWNLOADS} target="_blank" rel="noreferrer">
              {t('setupDownload')}
            </a>
          </p>

          <div className="panel-box">
            <h3>{t('setupWindows')}</h3>
            <p>{t('setupWindowsText')}</p>
            {c.file_name_ok ? (
              <div className="setup-value">
                <code className="wrap-all">{c.file_name}</code>
                <Copy text={c.file_name} />
              </div>
            ) : (
              <p className="notice">{t('setupNameTooLong')}</p>
            )}
          </div>

          <div className="panel-box setup-phone">
            <div>
              <h3>{t('setupPhone')}</h3>
              <p>{t('setupPhoneText')}</p>
            </div>
            {c.qr && (
              <img
                className="qr"
                alt={t('setupPhone')}
                width="200"
                height="200"
                src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(c.qr)}`}
              />
            )}
          </div>

          <div className="panel-box">
            <h3>{t('setupDesktop')}</h3>
            <p>{t('setupDesktopText')}</p>
            <div className="setup-value">
              <code className="wrap-all">{c.config}</code>
              <Copy text={c.config} />
            </div>
            <p className="muted small">{t('setupCommandLine')}</p>
            <div className="setup-value">
              <code className="wrap-all">rustdesk --config {c.config}</code>
              <Copy text={`rustdesk --config ${c.config}`} />
            </div>
          </div>

          <div className="panel-box">
            <h3>{t('setupManual')}</h3>
            <p>{t('setupManualText')}</p>
            <Value label={t('idServer')} value={c.host} />
            <Value label={t('relayServer')} value={c.relay} />
            <Value label={t('apiServer')} value={c.api} />
            <Value label="Key" value={c.key} />
          </div>
        </>
      )}
    </section>
  )
}

function SetupSettings(props: { onSaved: () => void }) {
  const { data, error, reload } = useLoader(() => api<ClientSettings>('GET', '/api/settings/client-config'))
  return (
    <>
      {error && <p className="error">{error}</p>}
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
    <form
      className="panel-box"
      onSubmit={(e) => {
        e.preventDefault()
        void save()
      }}
    >
      <h3>{t('setupSettings')}</h3>
      <p className="muted small">{t('setupSettingsHint')}</p>
      <div className="form-grid">
        <Field label={t('idServer')}>
          <input value={host} onChange={(e) => setHost(e.target.value)} placeholder={props.data.default_host} />
        </Field>
        <Field label={t('relayServer')} hint={t('setupRelayHint')}>
          <input value={relay} onChange={(e) => setRelay(e.target.value)} />
        </Field>
        <Field label={t('apiServer')}>
          <input
            value={apiServer}
            onChange={(e) => setApiServer(e.target.value)}
            placeholder={props.data.default_api}
          />
        </Field>
      </div>
      <label className="check">
        <input type="checkbox" checked={shared} onChange={(e) => setShared(e.target.checked)} />
        {t('setupPublic')}
      </label>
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

/** The same, for people not signed in, when the administrator shares it. */
export function PublicSetup() {
  return (
    <main className="public-page">
      <ClientSetup />
      <p className="row-actions">
        <button type="button" className="link" onClick={() => location.assign(location.pathname)}>
          {t('toSignIn')}
        </button>
        <button type="button" className="link" onClick={toggleLang}>
          {t('language')}
        </button>
      </p>
    </main>
  )
}
