import { useState } from 'react'
import { RoleSelect } from './Access'
import { api, can, listAll, P, type ControlRole, type User, type UserGroup } from './api'
import { errorText, t } from './i18n'
import { Field, FormDialog } from './ui'
import { useLoader } from './useLoader'

function statusLabel(status: number): string {
  if (status === 1) return t('enabled')
  if (status === 2) return t('notActivated')
  return t('disabled')
}

export function Users(props: { me: User }) {
  const { me } = props
  const { data, error, loading, reload } = useLoader(() => listAll<User>('/api/users'))
  const [editing, setEditing] = useState<User | 'new'>()
  const [inviting, setInviting] = useState(false)
  const [actionError, setActionError] = useState('')
  const manage2fa = can(me, P.usersManage2fa)

  async function act(run: () => Promise<unknown>) {
    try {
      await run()
      setActionError('')
    } catch (err) {
      setActionError(errorText(err))
    }
    await reload()
  }

  const users = data ?? []
  return (
    <section>
      <div className="toolbar">
        <h2>
          {t('users')} <span className="count">{data ? users.length : ''}</span>
        </h2>
        <button type="button" onClick={() => void reload()} disabled={loading}>
          {t('refresh')}
        </button>
        {can(me, P.usersInvite) && (
          <button
            type="button"
            onClick={() => setInviting(true)}
            disabled={!me.smtp}
            title={me.smtp ? undefined : t('emailCodesNoSmtp')}
          >
            {t('inviteUser')}
          </button>
        )}
        {can(me, P.usersCreate) && (
          <button type="button" className="primary" onClick={() => setEditing('new')}>
            {t('newUser')}
          </button>
        )}
      </div>
      {(error || actionError) && (
        <p className="error" role="alert">
          {error || actionError}
        </p>
      )}
      {!data && loading && <p className="muted">{t('loading')}</p>}
      {users.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t('username')}</th>
                <th>{t('displayName')}</th>
                <th>{t('email')}</th>
                <th>{t('role')}</th>
                <th>{t('userGroup')}</th>
                <th>{t('controlRole')}</th>
                <th>{t('signInMethod')}</th>
                <th>{t('tfaShort')}</th>
                <th>{t('adminRoles')}</th>
                <th>{t('status')}</th>
                <th>{t('note')}</th>
                <th>{t('actions')}</th>
              </tr>
            </thead>
            <tbody>
              {users.map((u) => {
                const self = u.guid === props.me.guid
                return (
                  <tr key={u.guid}>
                    <td>
                      {u.name}
                      {self && <span className="muted">{t('you')}</span>}
                    </td>
                    <td>{u.display_name}</td>
                    <td>{u.email}</td>
                    <td>{u.is_admin ? t('admin') : t('member')}</td>
                    <td>{u.group_name}</td>
                    <td>{u.control_role}</td>
                    <td>{u.has_password ? t('passwordAndSso') : t('ssoOnly')}</td>
                    <td>
                      {u.tfa_enabled && <span className="badge on">{t('tfaApp')}</span>}
                      {u.info?.email_verification && <span className="badge on">{t('tfaEmail')}</span>}
                      {u.tfa_enforced && !u.tfa_enabled && (
                        <span className="badge">{t('tfaPending')}</span>
                      )}
                    </td>
                    <td>{(u.admin_roles ?? []).join('、')}</td>
                    <td>
                      <span className={u.status === 1 ? 'badge on' : 'badge'}>
                        {statusLabel(u.status)}
                      </span>
                    </td>
                    <td>{u.note}</td>
                    <td className="row-actions">
                      <button type="button" onClick={() => setEditing(u)}>
                        {t('edit')}
                      </button>
                      {manage2fa && (
                        <button
                          type="button"
                          onClick={() =>
                            void act(() =>
                              api('PUT', '/api/users/tfa/totp/enforce', {
                                user_guids: [u.guid],
                                enforce: !u.tfa_enforced,
                                url: location.origin,
                              }),
                            )
                          }
                        >
                          {u.tfa_enforced ? t('tfaUnenforce') : t('tfaEnforce')}
                        </button>
                      )}
                      {manage2fa && (u.tfa_enabled || u.info?.email_verification) && (
                        <button
                          type="button"
                          onClick={() => {
                            if (!confirm(t('tfaResetConfirm', { name: u.name }))) return
                            void act(async () => {
                              if (u.tfa_enabled) {
                                await api('PUT', '/api/users/disable_login_verification', {
                                  user_guids: [u.guid],
                                  type: '2fa',
                                })
                              }
                              if (u.info?.email_verification) {
                                await api('PUT', '/api/users/disable_login_verification', {
                                  user_guids: [u.guid],
                                  type: 'email',
                                })
                              }
                            })
                          }}
                        >
                          {t('tfaReset')}
                        </button>
                      )}
                      {can(me, P.usersForceLogout) && !self && (
                        <button
                          type="button"
                          onClick={() =>
                            void act(() => api('POST', '/api/users/force-logout', { user_guids: [u.guid] }))
                          }
                        >
                          {t('forceLogout')}
                        </button>
                      )}
                      {!self && (
                        <>
                          <button
                            type="button"
                            onClick={() =>
                              void act(() =>
                                api(
                                  'POST',
                                  `/api/users/${u.guid}/${u.status === 1 ? 'disable' : 'enable'}`,
                                ),
                              )
                            }
                          >
                            {u.status === 1 ? t('disable') : t('enable')}
                          </button>
                          <button
                            type="button"
                            className="danger"
                            onClick={() => {
                              if (confirm(t('deleteUserConfirm', { name: u.name }))) {
                                void act(() => api('DELETE', `/api/users/${u.guid}`))
                              }
                            }}
                          >
                            {t('delete')}
                          </button>
                        </>
                      )}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
      {inviting && (
        <InviteUser
          onClose={() => {
            setInviting(false)
            void reload()
          }}
        />
      )}
      {editing && (
        <EditUser
          user={editing === 'new' ? undefined : editing}
          onClose={() => {
            setEditing(undefined)
            void reload()
          }}
        />
      )}
    </section>
  )
}

function EditUser(props: { user?: User; onClose: () => void }) {
  const { user } = props
  const [name, setName] = useState('')
  const [displayName, setDisplayName] = useState(user?.display_name ?? '')
  const [email, setEmail] = useState(user?.email ?? '')
  const [note, setNote] = useState(user?.note ?? '')
  const [password, setPassword] = useState('')
  const [isAdmin, setIsAdmin] = useState(user?.is_admin ?? false)
  const [group, setGroup] = useState(user?.group_name ?? '')
  const [role, setRole] = useState(user?.control_role ?? '')
  const groups = useLoader(() => listAll<UserGroup>('/api/user-groups'))
  const roles = useLoader(() => listAll<ControlRole>('/api/control-roles'))

  async function save() {
    const fields = {
      display_name: displayName,
      email,
      note,
      is_admin: isAdmin,
      group_name: group,
    }
    if (user) {
      await api('PUT', `/api/users/${user.guid}`, {
        ...fields,
        control_role: role,
        password: password || undefined,
      })
    } else {
      const created = await api<User>('POST', '/api/users', {
        ...fields,
        name: name.trim(),
        password,
      })
      if (role) await api('PUT', `/api/users/${created.guid}`, { control_role: role })
    }
  }

  return (
    <FormDialog
      title={user ? t('editUser', { name: user.name }) : t('newUser')}
      onSubmit={save}
      onClose={props.onClose}
    >
      {!user && (
        <Field label={t('username')}>
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            maxLength={64}
            autoComplete="off"
            required
          />
        </Field>
      )}
      <Field label={user ? t('newPasswordOptional') : t('password')} hint={t('passwordHint')}>
        <input
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoComplete="new-password"
          minLength={8}
          required={!user}
        />
      </Field>
      <Field label={t('displayName')}>
        <input value={displayName} onChange={(e) => setDisplayName(e.target.value)} maxLength={64} />
      </Field>
      <Field label={t('email')}>
        <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
      </Field>
      <Field label={t('userGroup')}>
        <select value={group} onChange={(e) => setGroup(e.target.value)}>
          {(groups.data ?? []).map((g) => (
            <option key={g.guid} value={g.name}>
              {g.name}
            </option>
          ))}
          {/* Keep the current group selectable while the list is still loading. */}
          {group && !groups.data?.some((g) => g.name === group) && (
            <option value={group}>{group}</option>
          )}
        </select>
      </Field>
      <Field label={t('controlRole')} hint={t('userRoleHint')}>
        <RoleSelect roles={roles.data ?? []} value={role} onChange={setRole} />
      </Field>
      <Field label={t('note')}>
        <input value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} />
      </Field>
      <label className="check">
        <input type="checkbox" checked={isAdmin} onChange={(e) => setIsAdmin(e.target.checked)} />
        {t('admin')}
      </label>
    </FormDialog>
  )
}

function InviteUser(props: { onClose: () => void }) {
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [group, setGroup] = useState('')
  const [note, setNote] = useState('')
  const groups = useLoader(() => listAll<UserGroup>('/api/user-groups'))

  async function save() {
    await api('POST', '/api/users/invite', {
      name: name.trim(),
      email: email.trim(),
      group_name: group || undefined,
      note,
    })
  }

  return (
    <FormDialog title={t('inviteUser')} submitLabel={t('sendInvite')} onSubmit={save} onClose={props.onClose}>
      <p className="muted">{t('inviteHint')}</p>
      <Field label={t('username')}>
        <input value={name} onChange={(e) => setName(e.target.value)} maxLength={64} required />
      </Field>
      <Field label={t('email')}>
        <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
      </Field>
      <Field label={t('userGroup')}>
        <select value={group} onChange={(e) => setGroup(e.target.value)}>
          <option value="">{t('defaultGroup')}</option>
          {(groups.data ?? []).map((g) => (
            <option key={g.guid} value={g.name}>
              {g.name}
            </option>
          ))}
        </select>
      </Field>
      <Field label={t('note')}>
        <input value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} />
      </Field>
    </FormDialog>
  )
}
