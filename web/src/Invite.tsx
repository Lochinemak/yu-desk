import { useState, type FormEvent } from 'react'
import { api } from './api'
import { errorText, t, toggleLang } from './i18n'
import { useLoader } from './useLoader'

/** Where the link in an invitation email leads: the new user chooses a password. */
export function Invite(props: { token: string }) {
  const invite = useLoader(() =>
    api<{ name: string; email: string }>('GET', `/api/invite?token=${encodeURIComponent(props.token)}`),
  )
  const [password, setPassword] = useState('')
  const [repeat, setRepeat] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [done, setDone] = useState(false)

  async function submit(e: FormEvent) {
    e.preventDefault()
    if (password !== repeat) {
      setError(t('passwordsDiffer'))
      return
    }
    setBusy(true)
    setError('')
    try {
      await api('POST', '/api/invite', { token: props.token, password })
      setDone(true)
    } catch (err) {
      setError(errorText(err))
    }
    setBusy(false)
  }

  const toConsole = () => location.assign(location.pathname)
  return (
    <main className="login">
      <form className="card" onSubmit={submit}>
        <h1>
          <img src="/favicon.svg" alt="" width="28" height="28" />
          yu-desk
        </h1>
        {invite.loading && !invite.data && <p className="muted">{t('loading')}</p>}
        {invite.error && (
          <>
            <p className="error" role="alert">
              {invite.error}
            </p>
            <button type="button" className="wide" onClick={toConsole}>
              {t('toSignIn')}
            </button>
          </>
        )}
        {invite.data && done && (
          <>
            <p className="notice">{t('inviteDone', { name: invite.data.name })}</p>
            <button type="button" className="primary wide" onClick={toConsole}>
              {t('toSignIn')}
            </button>
          </>
        )}
        {invite.data && !done && (
          <>
            <p className="muted">{t('inviteWelcome', { name: invite.data.name })}</p>
            <label className="field">
              <span>{t('newPassword')}</span>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="new-password"
                minLength={8}
                required
              />
              <small>{t('passwordHint')}</small>
            </label>
            <label className="field">
              <span>{t('repeatPassword')}</span>
              <input
                type="password"
                value={repeat}
                onChange={(e) => setRepeat(e.target.value)}
                autoComplete="new-password"
                required
              />
            </label>
            {error && (
              <p className="error" role="alert">
                {error}
              </p>
            )}
            <button type="submit" className="primary wide" disabled={busy}>
              {t('setPassword')}
            </button>
          </>
        )}
      </form>
      <button type="button" className="link" onClick={toggleLang}>
        {t('language')}
      </button>
    </main>
  )
}
