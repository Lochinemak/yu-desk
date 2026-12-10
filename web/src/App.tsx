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
import { errorText, t, useLang, type Key } from './i18n'
import { Login } from './Login'
import { Input } from '@/components/ui/input'
import { LanguageMenu, UserMenu } from './menus'
import { AskHost, Field, FormDialog, Notice } from './ui'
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

const tabs: Tab[] = [
  'devices',
  'books',
  'users',
  'access',
  'strategies',
  'audit',
  'account',
  'settings',
  'client',
  'generator',
]

/** The tab the address names, as in `/generator`, so a reload or a bookmark keeps it. */
function tabFromPath(): Tab {
  const name = location.pathname.replace(/^\/+|\/+$/g, '')
  return (tabs as string[]).includes(name) ? (name as Tab) : 'devices'
}

/** The invitation a link in an email brought the browser here with. */
const inviteToken = new URLSearchParams(location.search).get('invite')
/** The client setup, opened from the login page. */
const setupPage = new URLSearchParams(location.search).has('setup')

export default function App() {
  useLang()
  // undefined while the stored login is being checked, null when nobody is signed in.
  const [me, setMe] = useState<User | null>()
  const [loginError, setLoginError] = useState('')
  const [tab, setTabState] = useState<Tab>(tabFromPath)
  const [changingPassword, setChangingPassword] = useState(false)
  const [notice, setNotice] = useState('')

  useEffect(() => {
    setSignedOutHandler(() => setMe(null))
    const onPop = () => setTabState(tabFromPath())
    addEventListener('popstate', onPop)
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
    return () => removeEventListener('popstate', onPop)
  }, [])

  const setTab = (key: Tab) => {
    if (key !== tab) history.pushState(null, '', `/${key}`)
    setTabState(key)
  }

  const refreshMe = () => {
    void api<User>('POST', '/api/currentUser', {}).then(setMe, () => {})
  }

  if (inviteToken) return <Invite token={inviteToken} />
  if (setupPage) return <PublicSetup />
  if (me === undefined) {
    return <p className="mt-[20vh] text-center text-muted-foreground">{t('loading')}</p>
  }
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

  // A tab this user may not open, from an address someone shared, shows the devices.
  const shown = visibleTabs(me)
  const current = shown.some(([key]) => key === tab) ? tab : 'devices'

  return (
    <>
      <header className="sticky top-0 z-20 border-b bg-card/95 backdrop-blur">
        <div className="mx-auto flex max-w-screen-xl flex-wrap items-center gap-x-2 px-4 sm:px-6">
          <strong className="flex h-14 items-center gap-2 text-base font-semibold">
            <img src="/favicon.svg" alt="" width="22" height="22" />
            yu-desk
          </strong>
          <div className="ml-auto flex items-center gap-1">
            <LanguageMenu />
            <UserMenu
              name={me.display_name || me.name}
              detail={me.display_name && me.display_name !== me.name ? me.name : undefined}
              onChangePassword={me.tfa_required ? undefined : () => setChangingPassword(true)}
              onSignOut={() => void logout().finally(() => setMe(null))}
            />
          </div>
          {!me.tfa_required && (
            <nav className="-mx-2 flex w-full flex-wrap">
              {shown.map(([key, label]) => (
                <a
                  key={key}
                  href={`/${key}`}
                  aria-current={current === key ? 'page' : undefined}
                  className="relative px-3 py-2.5 text-sm text-muted-foreground transition-colors hover:text-foreground aria-[current=page]:text-foreground after:absolute after:inset-x-2 after:-bottom-px after:h-0.5 after:rounded-full aria-[current=page]:after:bg-primary"
                  onClick={(e) => {
                    // A plain click switches in place; with a modifier it opens elsewhere.
                    if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return
                    e.preventDefault()
                    setTab(key)
                  }}
                >
                  {t(label)}
                </a>
              ))}
            </nav>
          )}
        </div>
      </header>
      <main className="mx-auto max-w-screen-xl px-4 py-6 sm:px-6">
        {notice && <Notice>{notice}</Notice>}
        {me.tfa_required ? (
          <Account me={me} forced onChanged={refreshMe} />
        ) : current === 'users' ? (
          <Users me={me} />
        ) : current === 'access' ? (
          <Access />
        ) : current === 'strategies' ? (
          <Strategies />
        ) : current === 'audit' ? (
          <Audits />
        ) : current === 'account' ? (
          <Account me={me} onChanged={refreshMe} />
        ) : current === 'settings' ? (
          <Settings />
        ) : current === 'client' ? (
          <ClientSetup me={me} />
        ) : current === 'generator' ? (
          <Generator />
        ) : current === 'books' ? (
          <AddressBooks me={me} />
        ) : (
          <Devices me={me} />
        )}
      </main>
      <AskHost />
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
          <Input
            type="password"
            value={oldPassword}
            onChange={(e) => setOldPassword(e.target.value)}
            autoComplete="current-password"
            required
          />
        </Field>
      )}
      <Field label={t('newPassword')} hint={t('passwordHint')}>
        <Input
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
