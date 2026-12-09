import { useState } from 'react'
import { RoleSelect } from './Access'
import { api, listAll, type ControlRole, type User, type UserGroup } from './api'
import { errorText, t } from './i18n'
import { Field, FormDialog } from './ui'
import { useLoader } from './useLoader'

export function Users(props: { me: User }) {
  const { data, error, loading, reload } = useLoader(() => listAll<User>('/api/users'))
  const [editing, setEditing] = useState<User | 'new'>()
  const [actionError, setActionError] = useState('')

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
        <button type="button" className="primary" onClick={() => setEditing('new')}>
          {t('newUser')}
        </button>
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
                      <span className={u.status === 1 ? 'badge on' : 'badge'}>
                        {u.status === 1 ? t('enabled') : t('disabled')}
                      </span>
                    </td>
                    <td>{u.note}</td>
                    <td className="row-actions">
                      <button type="button" onClick={() => setEditing(u)}>
                        {t('edit')}
                      </button>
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
