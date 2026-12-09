import { useEffect, useState } from 'react'
import { Access } from './Access'
import { AddressBooks } from './AddressBooks'
import { Audits } from './Audits'
import {
  api,
  finishSingleSignOn,
  getToken,
  logout,
  setSignedOutHandler,
  type User,
} from './api'
import { Devices } from './Devices'
import { errorText, t, toggleLang, useLang } from './i18n'
import { Login } from './Login'
import { Field, FormDialog } from './ui'
import { Strategies } from './Strategies'
import { Users } from './Users'

type Tab = 'devices' | 'books' | 'users' | 'access' | 'strategies' | 'audit'

export default function App() {
  useLang()
  // undefined while the stored login is being checked, null when nobody is signed in.
  const [me, setMe] = useState<User | null>()
  const [loginError, setLoginError] = useState('')
  const [tab, setTab] = useState<Tab>('devices')
  const [changingPassword, setChangingPassword] = useState(false)
  const [notice, setNotice] = useState('')

  useEffect(() => {
    setSignedOutHandler(() => setMe(null))
    void (async () => {
      try {
        // Coming back from the single sign-on provider takes precedence over a stored login.
        const user = await finishSingleSignOn()
        if (user) return setMe(user)
      } catch (err) {
        setLoginError(errorText(err))
      }
      if (!getToken()) return setMe(null)
      try {
        setMe(await api<User>('POST', '/api/currentUser', {}))
      } catch {
        setMe(null)
      }
    })()
  }, [])

  if (me === undefined) return <p className="muted center">{t('loading')}</p>
  if (me === null) {
    return (
      <Login
        initialError={loginError}
        onSignedIn={(user) => {
          setLoginError('')
          setMe(user)
        }}
      />
    )
  }

  return (
    <>
      <header>
        <strong className="brand">
          <img src="/favicon.svg" alt="" width="22" height="22" />
          yu-desk
        </strong>
        <nav>
          <button
            type="button"
            className={tab === 'devices' ? 'tab active' : 'tab'}
            onClick={() => setTab('devices')}
          >
            {t('devices')}
          </button>
          <button
            type="button"
            className={tab === 'books' ? 'tab active' : 'tab'}
            onClick={() => setTab('books')}
          >
            {t('addressBooks')}
          </button>
          {me.is_admin && (
            <button
              type="button"
              className={tab === 'users' ? 'tab active' : 'tab'}
              onClick={() => setTab('users')}
            >
              {t('users')}
            </button>
          )}
          {me.is_admin && (
            <button
              type="button"
              className={tab === 'access' ? 'tab active' : 'tab'}
              onClick={() => setTab('access')}
            >
              {t('accessControl')}
            </button>
          )}
          {me.is_admin && (
            <button
              type="button"
              className={tab === 'strategies' ? 'tab active' : 'tab'}
              onClick={() => setTab('strategies')}
            >
              {t('strategies')}
            </button>
          )}
          {me.is_admin && (
            <button
              type="button"
              className={tab === 'audit' ? 'tab active' : 'tab'}
              onClick={() => setTab('audit')}
            >
              {t('audit')}
            </button>
          )}
        </nav>
        <span className="spacer" />
        <span className="muted">{me.display_name || me.name}</span>
        <button type="button" className="link" onClick={() => setChangingPassword(true)}>
          {t('changePassword')}
        </button>
        <button type="button" className="link" onClick={toggleLang}>
          {t('language')}
        </button>
        <button
          type="button"
          className="link"
          onClick={() => void logout().finally(() => setMe(null))}
        >
          {t('signOut')}
        </button>
      </header>
      <main className="content">
        {notice && (
          <p className="notice" role="status">
            {notice}
          </p>
        )}
        {tab === 'users' && me.is_admin ? (
          <Users me={me} />
        ) : tab === 'access' && me.is_admin ? (
          <Access />
        ) : tab === 'strategies' && me.is_admin ? (
          <Strategies />
        ) : tab === 'audit' && me.is_admin ? (
          <Audits />
        ) : tab === 'books' ? (
          <AddressBooks me={me} />
        ) : (
          <Devices me={me} />
        )}
      </main>
      {changingPassword && (
        <ChangePassword
          me={me}
          onClose={() => setChangingPassword(false)}
          onChanged={() => {
            setMe({ ...me, has_password: true })
            setNotice(t('passwordChanged'))
          }}
        />
      )}
    </>
  )
}

function ChangePassword(props: { me: User; onClose: () => void; onChanged: () => void }) {
  const [oldPassword, setOldPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')

  async function save() {
    await api('PUT', '/api/user/password', {
      old_password: oldPassword,
      new_password: newPassword,
    })
    props.onChanged()
  }

  return (
    <FormDialog title={t('changePassword')} onSubmit={save} onClose={props.onClose}>
      {/* Somebody who only ever used single sign-on has no password to confirm yet. */}
      {props.me.has_password && (
        <Field label={t('currentPassword')}>
          <input
            type="password"
            value={oldPassword}
            onChange={(e) => setOldPassword(e.target.value)}
            autoComplete="current-password"
            required
          />
        </Field>
      )}
      <Field label={t('newPassword')} hint={t('passwordHint')}>
        <input
          type="password"
          value={newPassword}
          onChange={(e) => setNewPassword(e.target.value)}
          autoComplete="new-password"
          minLength={8}
          required
        />
      </Field>
    </FormDialog>
  )
}
