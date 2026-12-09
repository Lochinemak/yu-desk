import { useState } from 'react'
import { api, type ApiToken, type PermissionInfo, type User } from './api'
import { errorText, t } from './i18n'
import { Field, FormDialog, PanelDialog } from './ui'
import { useLoader } from './useLoader'

interface TfaStatus {
  totp: boolean
  enforced: boolean
  backup_codes: number
  email_verification: boolean
  email: string
  smtp: boolean
}

/** Address book permissions every user may give a token of their own. */
const BOOK_PERMISSIONS: PermissionInfo[] = [
  { id: 0x0901, name: 'address_books.view', role: false },
  { id: 0x0902, name: 'address_books.edit', role: false },
]

/**
 * The signed-in user's own security settings. With `forced`, only setting up two-factor
 * sign-in, which the administrator requires before anything else.
 */
export function Account(props: { me: User; forced?: boolean; onChanged: () => void }) {
  const status = useLoader(() => api<TfaStatus>('GET', '/api/user/tfa'))
  const [error, setError] = useState('')
  const [dialog, setDialog] = useState<'setup' | 'disable' | 'codes'>()
  const [codes, setCodes] = useState<string[]>()

  async function act(run: () => Promise<unknown>) {
    try {
      await run()
      setError('')
    } catch (err) {
      setError(errorText(err))
    }
    await status.reload()
    props.onChanged()
  }

  const s = status.data
  return (
    <section>
      <div className="toolbar">
        <h2>{props.forced ? t('tfaRequiredTitle') : t('security')}</h2>
      </div>
      {props.forced && <p className="notice">{t('tfaRequiredText')}</p>}
      {(status.error || error) && (
        <p className="error" role="alert">
          {status.error || error}
        </p>
      )}
      {!s && status.loading && <p className="muted">{t('loading')}</p>}
      {s && (
        <div className="panel-box">
          <h3>{t('tfaApp')}</h3>
          <p className="muted">{t('tfaAppIntro')}</p>
          {s.totp ? (
            <>
              <p>
                <span className="badge on">{t('tfaOn')}</span>{' '}
                {t('backupCodesLeft', { n: String(s.backup_codes) })}
              </p>
              <div className="row-actions">
                <button type="button" onClick={() => setDialog('codes')}>
                  {t('newBackupCodes')}
                </button>
                <button
                  type="button"
                  className="danger"
                  disabled={s.enforced}
                  title={s.enforced ? t('tfaEnforcedHint') : undefined}
                  onClick={() => setDialog('disable')}
                >
                  {t('tfaTurnOff')}
                </button>
              </div>
            </>
          ) : (
            <button type="button" className="primary" onClick={() => setDialog('setup')}>
              {t('tfaSetUp')}
            </button>
          )}
        </div>
      )}
      {s && !props.forced && (
        <div className="panel-box">
          <h3>{t('emailCodes')}</h3>
          <label className="check">
            <input
              type="checkbox"
              checked={s.email_verification}
              disabled={!s.email_verification && (!s.email || !s.smtp)}
              onChange={(e) => {
                const enabled = e.target.checked
                void act(() => api('PUT', '/api/user/tfa/email', { enabled }))
              }}
            />
            {t('emailCodesOn')}
          </label>
          <p className="muted small">
            {!s.email ? t('emailCodesNoEmail') : !s.smtp ? t('emailCodesNoSmtp') : t('emailCodesHint')}
          </p>
        </div>
      )}
      {!props.forced && <Tokens me={props.me} />}

      {dialog === 'setup' && (
        <SetUpApp
          onClose={() => setDialog(undefined)}
          onDone={(list) => {
            setCodes(list)
            void status.reload()
            props.onChanged()
          }}
        />
      )}
      {dialog === 'disable' && (
        <CodeDialog
          title={t('tfaTurnOff')}
          submitLabel={t('tfaTurnOff')}
          onClose={() => setDialog(undefined)}
          onSubmit={async (code) => {
            await api('POST', '/api/user/tfa/totp/disable', { code })
            await status.reload()
            props.onChanged()
          }}
        />
      )}
      {dialog === 'codes' && (
        <CodeDialog
          title={t('newBackupCodes')}
          onClose={() => setDialog(undefined)}
          onSubmit={async (code) => {
            const res = await api<{ backup_codes: string[] }>('POST', '/api/user/tfa/backup-codes', {
              code,
            })
            setCodes(res.backup_codes)
            await status.reload()
          }}
        />
      )}
      {codes && <BackupCodes codes={codes} onClose={() => setCodes(undefined)} />}
    </section>
  )
}

function SetUpApp(props: { onClose: () => void; onDone: (codes: string[]) => void }) {
  const setup = useLoader(() =>
    api<{ secret: string; url: string; qr: string }>('POST', '/api/user/tfa/totp/setup', {}),
  )
  const [code, setCode] = useState('')

  async function enable() {
    const res = await api<{ backup_codes: string[] }>('POST', '/api/user/tfa/totp/enable', {
      code: code.trim(),
    })
    props.onDone(res.backup_codes)
  }

  const s = setup.data
  return (
    <FormDialog title={t('tfaSetUp')} submitLabel={t('tfaTurnOn')} onSubmit={enable} onClose={props.onClose}>
      {setup.error && <p className="error">{setup.error}</p>}
      {s && (
        <>
          <p className="muted">{t('tfaScan')}</p>
          {s.qr && (
            <img
              className="qr"
              alt={s.url}
              width="200"
              height="200"
              src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(s.qr)}`}
            />
          )}
          <Field label={t('tfaSecret')}>
            <input value={s.secret} readOnly onFocus={(e) => e.target.select()} />
          </Field>
          <Field label={t('verificationCode')} hint={t('tfaEnterFirst')}>
            <input
              value={code}
              onChange={(e) => setCode(e.target.value)}
              inputMode="numeric"
              autoComplete="one-time-code"
              pattern="[0-9]{6}"
              required
            />
          </Field>
        </>
      )}
    </FormDialog>
  )
}

function CodeDialog(props: {
  title: string
  submitLabel?: string
  onClose: () => void
  onSubmit: (code: string) => Promise<void>
}) {
  const [code, setCode] = useState('')
  return (
    <FormDialog
      title={props.title}
      submitLabel={props.submitLabel}
      onSubmit={() => props.onSubmit(code.trim())}
      onClose={props.onClose}
    >
      <Field label={t('verificationCode')} hint={t('appOrBackupCode')}>
        <input value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" required />
      </Field>
    </FormDialog>
  )
}

function BackupCodes(props: { codes: string[]; onClose: () => void }) {
  return (
    <PanelDialog title={t('backupCodes')} onClose={props.onClose}>
      <p className="muted">{t('backupCodesText')}</p>
      <pre className="codes">{props.codes.join('\n')}</pre>
    </PanelDialog>
  )
}

function date(ts: number | null): string {
  return ts ? new Date(ts * 1000).toLocaleString() : '—'
}

function Tokens(props: { me: User }) {
  const { data, error, reload } = useLoader(() =>
    api<{ total: number; data: ApiToken[] }>('GET', '/api/tokens'),
  )
  const [creating, setCreating] = useState(false)
  const [created, setCreated] = useState<string>()
  const [actionError, setActionError] = useState('')

  const tokens = data?.data ?? []
  return (
    <div className="panel-box">
      <div className="toolbar">
        <h3>{t('apiTokens')}</h3>
        <button type="button" onClick={() => setCreating(true)}>
          {t('newToken')}
        </button>
      </div>
      <p className="muted small">{t('apiTokensHint')}</p>
      {(error || actionError) && <p className="error">{error || actionError}</p>}
      {tokens.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t('name')}</th>
                {props.me.is_admin && <th>{t('owner')}</th>}
                <th>{t('permissions')}</th>
                <th>{t('expires')}</th>
                <th>{t('lastUsed')}</th>
                <th>{t('actions')}</th>
              </tr>
            </thead>
            <tbody>
              {tokens.map((tk) => (
                <tr key={tk.guid}>
                  <td>{tk.name}</td>
                  {props.me.is_admin && <td>{tk.user_name}</td>}
                  <td className="wrap small">{tk.permissions.map(permName).join(', ')}</td>
                  <td>{tk.expires_at ? date(tk.expires_at) : t('never')}</td>
                  <td>{date(tk.last_used_at)}</td>
                  <td className="row-actions">
                    <button
                      type="button"
                      className="danger"
                      onClick={() => {
                        if (!confirm(t('deleteNamedConfirm', { name: tk.name }))) return
                        void api('DELETE', `/api/tokens/${tk.guid}`).then(
                          () => setActionError(''),
                          (err) => setActionError(errorText(err)),
                        ).finally(() => void reload())
                      }}
                    >
                      {t('delete')}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {creating && (
        <NewToken
          me={props.me}
          onClose={() => setCreating(false)}
          onCreated={(token) => {
            setCreated(token)
            void reload()
          }}
        />
      )}
      {created && (
        <PanelDialog title={t('tokenCreated')} onClose={() => setCreated(undefined)}>
          <p className="muted">{t('tokenCreatedText')}</p>
          <pre className="codes">{created}</pre>
        </PanelDialog>
      )}
    </div>
  )
}

let catalog: PermissionInfo[] = []

function permName(id: number): string {
  return catalog.find((p) => p.id === id)?.name ??
    BOOK_PERMISSIONS.find((p) => p.id === id)?.name ??
    `0x${id.toString(16).padStart(4, '0')}`
}

function NewToken(props: { me: User; onClose: () => void; onCreated: (token: string) => void }) {
  const perms = useLoader(async () => {
    try {
      catalog = await api<PermissionInfo[]>('GET', '/api/permissions')
    } catch {
      catalog = []
    }
    // Full administrators may give a token anything, including the token-only permissions.
    if (props.me.is_admin && catalog.length) return catalog
    const mine = catalog.filter((p) => (props.me.permissions ?? []).includes(p.id))
    return [...mine, ...BOOK_PERMISSIONS]
  })
  const [name, setName] = useState('')
  const [days, setDays] = useState('90')
  const [chosen, setChosen] = useState<number[]>([])

  async function save() {
    const res = await api<ApiToken>('POST', '/api/tokens', {
      name: name.trim(),
      permissions: chosen,
      expires_days: days ? Number(days) : null,
    })
    props.onCreated(res.token ?? '')
  }

  return (
    <FormDialog title={t('newToken')} onSubmit={save} onClose={props.onClose}>
      <Field label={t('name')}>
        <input value={name} onChange={(e) => setName(e.target.value)} maxLength={64} required />
      </Field>
      <Field label={t('expiresDays')} hint={t('expiresDaysHint')}>
        <input
          type="number"
          min={1}
          max={3650}
          value={days}
          onChange={(e) => setDays(e.target.value)}
          className="narrow"
        />
      </Field>
      <fieldset className="checks">
        <legend>{t('permissions')}</legend>
        {(perms.data ?? []).map((p) => (
          <label key={p.id} className="check">
            <input
              type="checkbox"
              checked={chosen.includes(p.id)}
              onChange={(e) =>
                setChosen(e.target.checked ? [...chosen, p.id] : chosen.filter((x) => x !== p.id))
              }
            />
            <code>{p.name}</code>
          </label>
        ))}
      </fieldset>
    </FormDialog>
  )
}
