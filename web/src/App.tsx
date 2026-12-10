import { useEffect, useState } from 'react'
import { Access } from './Access'
import { Account } from './Account'
import { AddressBooks } from './AddressBooks'
import { Audits } from './Audits'
import { ClientSetup, PublicSetup } from './ClientSetup'
import {
  api,
  can,
  finishSingleSignOn,
  getToken,
  logout,
  P,
  setSignedOutHandler,
  type User,
} from './api'
import { Devices } from './Devices'
import { Generator } from './Generator'
import { errorText, t, toggleLang, useLang, type Key } from './i18n'
import { Login } from './Login'
import { Field, FormDialog } from './ui'
import { Invite } from './Invite'
import { Settings } from './Settings'
import { Strategies } from './Strategies'
import { Users } from './Users'

type Tab =
  | 'devices'
  | 'books'
  | 'users'
  | 'access'
  | 'strategies'
  | 'audit'
  | 'account'
  | 'settings'
  | 'client'
  | 'generator'

/** The invitation a link in an email brought the browser here with. */
const inviteToken = new URLSearchParams(location.search).get('invite')
/** The client setup, opened from the login page. */
const setupPage = new URLSearchParams(location.search).has('setup')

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

  const refreshMe = () => {
    void api<User>('POST', '/api/currentUser', {}).then(setMe, () => {})
  }

  if (inviteToken) return <Invite token={inviteToken} />
  if (setupPage) return <PublicSetup />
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
          {!me.tfa_required &&
            visibleTabs(me).map(([key, label]) => (
              <button
                key={key}
                type="button"
                className={tab === key ? 'tab active' : 'tab'}
                onClick={() => setTab(key)}
              >
                {t(label)}
              </button>
            ))}
        </nav>
        <span className="spacer" />
        <span className="muted">{me.display_name || me.name}</span>
        {!me.tfa_required && (
          <button type="button" className="link" onClick={() => setChangingPassword(true)}>
            {t('changePassword')}
          </button>
        )}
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
        {me.tfa_required ? (
          <Account me={me} forced onChanged={refreshMe} />
        ) : !visibleTabs(me).some(([key]) => key === tab) ? (
          <Devices me={me} />
        ) : tab === 'users' ? (
          <Users me={me} />
        ) : tab === 'access' ? (
          <Access />
        ) : tab === 'strategies' ? (
          <Strategies />
        ) : tab === 'audit' ? (
          <Audits />
        ) : tab === 'account' ? (
          <Account me={me} onChanged={refreshMe} />
        ) : tab === 'settings' ? (
          <Settings />
        ) : tab === 'client' ? (
          <ClientSetup me={me} />
        ) : tab === 'generator' ? (
          <Generator />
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

/** The tabs this user has a use for, with their labels. */
function visibleTabs(me: User): [Tab, Key][] {
  const tabs: [Tab, Key, boolean][] = [
    ['devices', 'devices', true],
    ['books', 'addressBooks', true],
    ['users', 'users', can(me, P.usersView)],
    ['access', 'accessControl', me.is_admin],
    ['strategies', 'strategies', can(me, P.strategiesView)],
    ['audit', 'audit', can(me, P.auditsView)],
    ['client', 'clientSetup', true],
    ['generator', 'generator', me.is_admin],
    ['account', 'security', true],
    ['settings', 'settings', me.is_admin],
  ]
  return tabs.filter(([, , show]) => show).map(([key, label]) => [key, label])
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
