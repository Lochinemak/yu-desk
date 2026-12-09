import { useEffect, useState, type FormEvent } from 'react'
import {
  api,
  login,
  loginOptions,
  loginWithCode,
  startSingleSignOn,
  type SecondStep,
  type User,
} from './api'
import { errorText, t, toggleLang } from './i18n'

export function Login(props: { onSignedIn: (user: User) => void; initialError: string }) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState(props.initialError)
  const [busy, setBusy] = useState(false)
  const [providers, setProviders] = useState<string[]>([])
  const [setupShared, setSetupShared] = useState(false)
  const [step, setStep] = useState<SecondStep>()
  const [code, setCode] = useState('')

  useEffect(() => {
    loginOptions().then(setProviders, () => setProviders([]))
    api('GET', '/api/client-config/public').then(
      () => setSetupShared(true),
      () => setSetupShared(false),
    )
  }, [])

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      if (step) {
        props.onSignedIn(await loginWithCode(step, code.trim()))
        return
      }
      const res = await login(username.trim(), password)
      if ('secret' in res) {
        setStep(res)
        setCode('')
        setBusy(false)
        return
      }
      props.onSignedIn(res)
    } catch (err) {
      setError(errorText(err))
      setBusy(false)
    }
  }

  if (step) {
    const app = step.kind === 'tfa_check'
    return (
      <main className="login">
        <form className="card" onSubmit={submit}>
          <h1>
            <img src="/favicon.svg" alt="" width="28" height="28" />
            {t('verificationCode')}
          </h1>
          <p className="muted">
            {app ? t('enterAppCode') : t('enterEmailCode', { email: step.email })}
          </p>
          <label className="field">
            <span>{t('verificationCode')}</span>
            <input
              value={code}
              onChange={(e) => setCode(e.target.value)}
              autoComplete="one-time-code"
              inputMode={app ? 'text' : 'numeric'}
              autoFocus
              required
            />
            {app && <small>{t('backupCodeHint')}</small>}
          </label>
          {error && (
            <p className="error" role="alert">
              {error}
            </p>
          )}
          <button type="submit" className="primary wide" disabled={busy}>
            {t('verify')}
          </button>
          <button
            type="button"
            className="link"
            onClick={() => {
              setStep(undefined)
              setError('')
            }}
          >
            {t('back')}
          </button>
        </form>
      </main>
    )
  }

  async function singleSignOn(name: string) {
    setBusy(true)
    setError('')
    try {
      await startSingleSignOn(name)
    } catch (err) {
      setError(errorText(err))
      setBusy(false)
    }
  }

  return (
    <main className="login">
      <form className="card" onSubmit={submit}>
        <h1>
          <img src="/favicon.svg" alt="" width="28" height="28" />
          yu-desk
        </h1>
        {providers.map((name) => (
          <button
            key={name}
            type="button"
            className="primary wide"
            disabled={busy}
            onClick={() => singleSignOn(name)}
          >
            {t('signInWith', { name })}
          </button>
        ))}
        {providers.length > 0 && <div className="divider">{t('or')}</div>}
        <label className="field">
          <span>{t('username')}</span>
          <input
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
            autoFocus={providers.length === 0}
            required
          />
        </label>
        <label className="field">
          <span>{t('password')}</span>
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
            required
          />
        </label>
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        <button
          type="submit"
          className={providers.length > 0 ? 'wide' : 'primary wide'}
          disabled={busy}
        >
          {t('signIn')}
        </button>
      </form>
      {setupShared && (
        <a className="link" href="?setup">
          {t('setupLink')}
        </a>
      )}
      <button type="button" className="link" onClick={toggleLang}>
        {t('language')}
      </button>
    </main>
  )
}
