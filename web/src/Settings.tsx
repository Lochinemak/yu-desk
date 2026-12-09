import { useState } from 'react'
import {
  api,
  listAll,
  type AdminRole,
  type DeviceGroup,
  type PermissionInfo,
  type SmtpSettings,
  type User,
  type UserGroup,
} from './api'
import { errorText, t } from './i18n'
import { Field, FormDialog } from './ui'
import { Relays, WebClient } from './Network'
import { useLoader } from './useLoader'

/** Server-wide settings, for full administrators. */
export function Settings() {
  return (
    <section>
      <Smtp />
      <AdminRoles />
      <Relays />
      <WebClient />
    </section>
  )
}

function Smtp() {
  const { data, error, reload } = useLoader(() => api<SmtpSettings>('GET', '/api/settings/smtp'))
  return (
    <>
      <div className="toolbar">
        <h2>{t('mailServer')}</h2>
      </div>
      {error && <p className="error">{error}</p>}
      {data && <SmtpForm key={JSON.stringify(data)} settings={data} onSaved={() => void reload()} />}
    </>
  )
}

function SmtpForm(props: { settings: SmtpSettings; onSaved: () => void }) {
  const s = props.settings
  const [host, setHost] = useState(s.host)
  const [port, setPort] = useState(s.port ? String(s.port) : '')
  const [security, setSecurity] = useState(s.security || 'tls')
  const [username, setUsername] = useState(s.username)
  const [password, setPassword] = useState('')
  const [from, setFrom] = useState(s.from)
  const [to, setTo] = useState('')
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function run(work: () => Promise<void>, done: string) {
    setBusy(true)
    setError('')
    setMessage('')
    try {
      await work()
      setMessage(done)
    } catch (err) {
      setError(errorText(err))
    }
    setBusy(false)
  }

  const save = () =>
    run(async () => {
      await api('PUT', '/api/settings/smtp', {
        host: host.trim(),
        port: port ? Number(port) : 0,
        security,
        username: username.trim(),
        // Left empty, the stored password stays.
        password: password || undefined,
        from: from.trim(),
      })
      props.onSaved()
    }, t('saved'))

  return (
    <form
      className="panel-box"
      onSubmit={(e) => {
        e.preventDefault()
        void save()
      }}
    >
      <p className="muted">{t('mailServerIntro')}</p>
      <div className="form-grid">
        <Field label={t('smtpHost')}>
          <input value={host} onChange={(e) => setHost(e.target.value)} placeholder="smtp.example.com" />
        </Field>
        <Field label={t('smtpSecurity')}>
          <select value={security} onChange={(e) => setSecurity(e.target.value)}>
            <option value="tls">TLS (465)</option>
            <option value="starttls">STARTTLS (587)</option>
            <option value="none">{t('smtpNone')}</option>
          </select>
        </Field>
        <Field label={t('smtpPort')} hint={t('smtpPortHint')}>
          <input
            type="number"
            min={0}
            max={65535}
            value={port}
            onChange={(e) => setPort(e.target.value)}
          />
        </Field>
        <Field label={t('smtpUser')}>
          <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="off" />
        </Field>
        <Field label={t('password')} hint={s.has_password ? t('smtpPasswordKept') : undefined}>
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="new-password"
          />
        </Field>
        <Field label={t('smtpFrom')}>
          <input value={from} onChange={(e) => setFrom(e.target.value)} placeholder="yu-desk <desk@example.com>" />
        </Field>
      </div>
      <div className="row-actions">
        <button type="submit" className="primary" disabled={busy}>
          {t('save')}
        </button>
        <input
          type="email"
          className="test-to"
          value={to}
          onChange={(e) => setTo(e.target.value)}
          placeholder={t('smtpTestTo')}
        />
        <button
          type="button"
          disabled={busy}
          onClick={() => void run(() => api('POST', '/api/settings/smtp/test', { to }), t('smtpTestSent'))}
        >
          {t('smtpTest')}
        </button>
      </div>
      {message && <p className="notice">{message}</p>}
      {error && <p className="error">{error}</p>}
    </form>
  )
}

const TYPES: Record<number, 'roleGlobal' | 'roleIndividual' | 'roleGroup'> = {
  1: 'roleGlobal',
  2: 'roleIndividual',
  3: 'roleGroup',
}

function AdminRoles() {
  const { data, error, loading, reload } = useLoader(async () => ({
    roles: await listAll<AdminRole>('/api/admin-roles'),
    catalog: (await api<PermissionInfo[]>('GET', '/api/permissions')).filter((p) => p.role),
    users: await listAll<User>('/api/users'),
    userGroups: await listAll<UserGroup>('/api/user-groups'),
    deviceGroups: await listAll<DeviceGroup>('/api/device-groups'),
  }))
  const [editing, setEditing] = useState<AdminRole | 'new'>()
  const [actionError, setActionError] = useState('')

  return (
    <>
      <div className="toolbar">
        <h2>{t('adminRoles')}</h2>
        <button type="button" onClick={() => void reload()} disabled={loading}>
          {t('refresh')}
        </button>
        <button type="button" className="primary" onClick={() => setEditing('new')}>
          {t('newRole')}
        </button>
      </div>
      <p className="muted">{t('adminRolesIntro')}</p>
      {(error || actionError) && <p className="error">{error || actionError}</p>}
      {data && data.roles.length === 0 && <p className="muted">{t('noAdminRoles')}</p>}
      {data && data.roles.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t('name')}</th>
                <th>{t('roleScope')}</th>
                <th>{t('permissions')}</th>
                <th>{t('users')}</th>
                <th>{t('note')}</th>
                <th>{t('actions')}</th>
              </tr>
            </thead>
            <tbody>
              {data.roles.map((r) => (
                <tr key={r.guid}>
                  <td>{r.name}</td>
                  <td className="wrap">
                    {t(TYPES[r.type] ?? 'roleGlobal')}
                    {r.type === 3 && (
                      <span className="muted small">
                        {' '}
                        {[...r.user_groups, ...r.device_groups].join('、')}
                        {r.unassigned ? `、${t('unassigned')}` : ''}
                      </span>
                    )}
                  </td>
                  <td className="wrap small">
                    {r.permissions
                      .map((id) => data.catalog.find((p) => p.id === id)?.name ?? id)
                      .join(', ')}
                  </td>
                  <td>{r.users.join('、')}</td>
                  <td>{r.note}</td>
                  <td className="row-actions">
                    <button type="button" onClick={() => setEditing(r)}>
                      {t('edit')}
                    </button>
                    <button
                      type="button"
                      className="danger"
                      onClick={() => {
                        if (!confirm(t('deleteNamedConfirm', { name: r.name }))) return
                        void api('DELETE', '/api/admin-roles', { guids: [r.guid] })
                          .then(
                            () => setActionError(''),
                            (err) => setActionError(errorText(err)),
                          )
                          .finally(() => void reload())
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
      {editing && data && (
        <EditAdminRole
          role={editing === 'new' ? undefined : editing}
          catalog={data.catalog}
          users={data.users.filter((u) => !u.is_admin)}
          userGroups={data.userGroups}
          deviceGroups={data.deviceGroups}
          onClose={() => {
            setEditing(undefined)
            void reload()
          }}
        />
      )}
    </>
  )
}

function toggle<T>(list: T[], item: T, on: boolean): T[] {
  return on ? [...list, item] : list.filter((x) => x !== item)
}

function EditAdminRole(props: {
  role?: AdminRole
  catalog: PermissionInfo[]
  users: User[]
  userGroups: UserGroup[]
  deviceGroups: DeviceGroup[]
  onClose: () => void
}) {
  const r = props.role
  const [name, setName] = useState(r?.name ?? '')
  const [note, setNote] = useState(r?.note ?? '')
  const [type, setType] = useState(r?.type ?? 1)
  const [perms, setPerms] = useState<number[]>(r?.permissions ?? [])
  const [userGroups, setUserGroups] = useState<string[]>(r?.user_groups ?? [])
  const [deviceGroups, setDeviceGroups] = useState<string[]>(r?.device_groups ?? [])
  const [unassigned, setUnassigned] = useState(r?.unassigned ?? false)
  const [members, setMembers] = useState<string[]>(r?.users ?? [])

  async function save() {
    const body = {
      name: name.trim(),
      note,
      type,
      permissions: perms,
      user_groups: type === 3 ? userGroups : [],
      device_groups: type === 3 ? deviceGroups : [],
      unassigned: type === 3 && unassigned,
    }
    let guid = r?.guid
    if (guid) {
      await api('PUT', `/api/admin-roles/${guid}`, body)
    } else {
      guid = (await api<AdminRole>('POST', '/api/admin-roles', body)).guid
    }
    const before = r?.users ?? []
    const added = members.filter((m) => !before.includes(m))
    const removed = before.filter((m) => !members.includes(m))
    if (added.length) await api('POST', `/api/admin-roles/${guid}/users`, { users: added })
    if (removed.length) await api('DELETE', `/api/admin-roles/${guid}/users`, { users: removed })
  }

  const groupsOf = (prefix: string) => props.catalog.filter((p) => p.name.startsWith(prefix))
  const sections = ['users.', 'devices.', 'user_groups.', 'device_groups.', 'audits.', 'strategies.', 'control_roles.']
  return (
    <FormDialog
      title={r ? t('editNamed', { name: r.name }) : t('newRole')}
      onSubmit={save}
      onClose={props.onClose}
    >
      <Field label={t('name')}>
        <input value={name} onChange={(e) => setName(e.target.value)} maxLength={64} required />
      </Field>
      <Field label={t('roleScope')}>
        <select value={type} onChange={(e) => setType(Number(e.target.value))}>
          {[1, 2, 3].map((x) => (
            <option key={x} value={x}>
              {t(TYPES[x])}
            </option>
          ))}
        </select>
      </Field>
      {type === 3 && (
        <fieldset className="checks">
          <legend>{t('roleGroupsCovered')}</legend>
          {props.userGroups.map((g) => (
            <label key={g.guid} className="check">
              <input
                type="checkbox"
                checked={userGroups.includes(g.name)}
                onChange={(e) => setUserGroups(toggle(userGroups, g.name, e.target.checked))}
              />
              {t('endUserGroup', { name: g.name })}
            </label>
          ))}
          {props.deviceGroups.map((g) => (
            <label key={g.guid} className="check">
              <input
                type="checkbox"
                checked={deviceGroups.includes(g.name)}
                onChange={(e) => setDeviceGroups(toggle(deviceGroups, g.name, e.target.checked))}
              />
              {t('endDeviceGroup', { name: g.name })}
            </label>
          ))}
          <label className="check">
            <input type="checkbox" checked={unassigned} onChange={(e) => setUnassigned(e.target.checked)} />
            {t('roleUnassignedDevices')}
          </label>
        </fieldset>
      )}
      <fieldset className="checks">
        <legend>{t('permissions')}</legend>
        {sections.map((prefix) => (
          <div key={prefix} className="check-row">
            {groupsOf(prefix).map((p) => (
              <label key={p.id} className="check">
                <input
                  type="checkbox"
                  checked={perms.includes(p.id)}
                  onChange={(e) => setPerms(toggle(perms, p.id, e.target.checked))}
                />
                <code>{p.name}</code>
              </label>
            ))}
          </div>
        ))}
      </fieldset>
      <fieldset className="checks">
        <legend>{t('users')}</legend>
        {props.users.map((u) => (
          <label key={u.guid} className="check">
            <input
              type="checkbox"
              checked={members.includes(u.name)}
              onChange={(e) => setMembers(toggle(members, u.name, e.target.checked))}
            />
            {u.name}
          </label>
        ))}
      </fieldset>
      <Field label={t('note')}>
        <input value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} />
      </Field>
    </FormDialog>
  )
}
