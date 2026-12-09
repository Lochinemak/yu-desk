import { useEffect, useState, type FormEvent } from 'react'
import { login, loginOptions, startSingleSignOn, type User } from './api'
import { errorText, t, toggleLang } from './i18n'

export function Login(props: { onSignedIn: (user: User) => void; initialError: string }) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState(props.initialError)
  const [busy, setBusy] = useState(false)
  const [providers, setProviders] = useState<string[]>([])

  useEffect(() => {
    loginOptions().then(setProviders, () => setProviders([]))
  }, [])

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      props.onSignedIn(await login(username.trim(), password))
    } catch (err) {
      setError(errorText(err))
      setBusy(false)
    }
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
      <button type="button" className="link" onClick={toggleLang}>
        {t('language')}
      </button>
    </main>
  )
}
