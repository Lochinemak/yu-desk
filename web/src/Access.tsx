import { useState } from 'react'
import {
  api,
  listAll,
  type AccessSettings,
  type ControlRole,
  type DeviceGroup,
  type RuleEnd,
  type User,
  type UserGroup,
} from './api'
import { errorText, t, type Key } from './i18n'
import { Field, FormDialog } from './ui'
import { useLoader } from './useLoader'

// Kinds of rule ends, as the server numbers them.
const USER_GROUP = 0
const DEVICE_GROUP = 1
const USER = 2

/** What a control role can switch on or off, in the order the client lists them. */
const PERMISSIONS: [string, Key][] = [
  ['keyboard', 'permKeyboard'],
  ['clipboard', 'permClipboard'],
  ['file', 'permFile'],
  ['audio', 'permAudio'],
  ['camera', 'permCamera'],
  ['terminal', 'permTerminal'],
  ['tunnel', 'permTunnel'],
  ['restart', 'permRestart'],
  ['recording', 'permRecording'],
  ['block_input', 'permBlockInput'],
  ['remote_printer', 'permPrinter'],
  ['remote_modify', 'permRemoteModify'],
  ['privacy_mode', 'permPrivacy'],
]

function endLabel(end: RuleEnd): string {
  if (end.type === USER) return t('endUser', { name: end.name })
  if (end.type === DEVICE_GROUP) return t('endDeviceGroup', { name: end.name })
  return t('endUserGroup', { name: end.name })
}

function Ends(props: { ends: RuleEnd[] }) {
  if (props.ends.length === 0) return <span className="muted">—</span>
  return (
    <>
      {props.ends.map((end) => (
        <span key={`${end.type}:${end.name}`} className="chip">
          {endLabel(end)}
        </span>
      ))}
    </>
  )
}

export function Access() {
  const { data, error, loading, reload } = useLoader(async () => ({
    settings: await api<AccessSettings>('GET', '/api/settings/access'),
    userGroups: await listAll<UserGroup>('/api/user-groups'),
    deviceGroups: await listAll<DeviceGroup>('/api/device-groups'),
    roles: await listAll<ControlRole>('/api/control-roles'),
    users: await listAll<User>('/api/users'),
  }))
  const [dialog, setDialog] = useState<
    | { kind: 'userGroup'; group?: UserGroup }
    | { kind: 'deviceGroup'; group?: DeviceGroup }
    | { kind: 'role'; role?: ControlRole }
  >()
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

  function remove(path: string, name: string) {
    if (confirm(t('deleteNamedConfirm', { name }))) void act(() => api('DELETE', path))
  }

  if (!data) {
    return (
      <section>
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        {loading && <p className="muted">{t('loading')}</p>}
      </section>
    )
  }
  const close = () => {
    setDialog(undefined)
    void reload()
  }
  return (
    <section>
      {(error || actionError) && (
        <p className="error" role="alert">
          {error || actionError}
        </p>
      )}
      <div className="toolbar">
        <h2>{t('accessControl')}</h2>
        <button type="button" onClick={() => void reload()} disabled={loading}>
          {t('refresh')}
        </button>
      </div>
      <div className="panel-box">
        <p className="muted">{t('accessIntro')}</p>
        <label className="check">
          <input
            type="checkbox"
            checked={data.settings.require_login}
            onChange={(e) => {
              const value = e.target.checked
              void act(() => api('PUT', '/api/settings/access', { require_login: value }))
            }}
          />
          {t('requireLogin')}
        </label>
        <label className="check">
          <input
            type="checkbox"
            checked={data.settings.admin_only_unassigned}
            onChange={(e) => {
              const value = e.target.checked
              void act(() => api('PUT', '/api/settings/access', { admin_only_unassigned: value }))
            }}
          />
          {t('adminOnlyUnassigned')}
        </label>
        <label className="check">
          <input
            type="checkbox"
            checked={data.settings.require_deploy}
            onChange={(e) => {
              const value = e.target.checked
              if (value && !confirm(t('requireDeployConfirm'))) return
              void act(() => api('PUT', '/api/settings/access', { require_deploy: value }))
            }}
          />
          {t('requireDeploy')}
        </label>
        <p className="muted small">{t('requireDeployHint')}</p>
      </div>

      <div className="toolbar">
        <h3>{t('userGroups')}</h3>
        <button type="button" onClick={() => setDialog({ kind: 'userGroup' })}>
          {t('newGroup')}
        </button>
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t('name')}</th>
              <th>{t('members')}</th>
              <th>{t('controlRole')}</th>
              <th>{t('accessibleFrom')}</th>
              <th>{t('canAccess')}</th>
              <th>{t('note')}</th>
              <th>{t('actions')}</th>
            </tr>
          </thead>
          <tbody>
            {data.userGroups.map((g) => (
              <tr key={g.guid}>
                <td>{g.name}</td>
                <td>{g.user_count}</td>
                <td>{g.control_role}</td>
                <td>
                  <Ends ends={g.allowed_incomings} />
                </td>
                <td>
                  <Ends ends={g.allowed_outgoings} />
                </td>
                <td>{g.note}</td>
                <td className="row-actions">
                  <button type="button" onClick={() => setDialog({ kind: 'userGroup', group: g })}>
                    {t('edit')}
                  </button>
                  {!g.is_default && (
                    <button
                      type="button"
                      className="danger"
                      onClick={() => remove(`/api/user-groups/${g.guid}`, g.name)}
                    >
                      {t('delete')}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="toolbar spaced">
        <h3>{t('deviceGroups')}</h3>
        <button type="button" onClick={() => setDialog({ kind: 'deviceGroup' })}>
          {t('newGroup')}
        </button>
      </div>
      {data.deviceGroups.length === 0 ? (
        <p className="muted">{t('noDeviceGroups')}</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t('name')}</th>
                <th>{t('devices')}</th>
                <th>{t('accessibleFrom')}</th>
                <th>{t('note')}</th>
                <th>{t('actions')}</th>
              </tr>
            </thead>
            <tbody>
              {data.deviceGroups.map((g) => (
                <tr key={g.guid}>
                  <td>{g.name}</td>
                  <td>{g.device_count}</td>
                  <td>
                    <Ends ends={g.allowed_incomings} />
                  </td>
                  <td>{g.note}</td>
                  <td className="row-actions">
                    <button
                      type="button"
                      onClick={() => setDialog({ kind: 'deviceGroup', group: g })}
                    >
                      {t('edit')}
                    </button>
                    <button
                      type="button"
                      className="danger"
                      onClick={() => remove(`/api/device-groups/${g.guid}`, g.name)}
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

      <div className="toolbar spaced">
        <h3>{t('controlRoles')}</h3>
        <button type="button" onClick={() => setDialog({ kind: 'role' })}>
          {t('newRole')}
        </button>
      </div>
      {data.roles.length === 0 ? (
        <p className="muted">{t('noRoles')}</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t('name')}</th>
                <th>{t('roleAllows')}</th>
                <th>{t('roleDenies')}</th>
                <th>{t('status')}</th>
                <th>{t('note')}</th>
                <th>{t('actions')}</th>
              </tr>
            </thead>
            <tbody>
              {data.roles.map((role) => {
                const list = (value: boolean) =>
                  PERMISSIONS.filter(([name]) => role.permissions[name] === value)
                    .map(([, key]) => t(key))
                    .join('、')
                return (
                  <tr key={role.guid}>
                    <td>{role.name}</td>
                    <td className="wrap">{list(true)}</td>
                    <td className="wrap">{list(false)}</td>
                    <td>
                      <span className={role.status === 1 ? 'badge on' : 'badge'}>
                        {role.status === 1 ? t('strategyOn') : t('strategyOff')}
                      </span>
                    </td>
                    <td>{role.note}</td>
                    <td className="row-actions">
                      <button type="button" onClick={() => setDialog({ kind: 'role', role })}>
                        {t('edit')}
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          void act(() =>
                            api('PUT', '/api/control-roles/enable', {
                              guids: [role.guid],
                              disable: role.status === 1,
                            }),
                          )
                        }
                      >
                        {role.status === 1 ? t('disable') : t('enable')}
                      </button>
                      <button
                        type="button"
                        className="danger"
                        onClick={() => remove(`/api/control-roles/${role.guid}`, role.name)}
                      >
                        {t('delete')}
                      </button>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}

      {dialog?.kind === 'userGroup' && (
        <EditUserGroup
          group={dialog.group}
          userGroups={data.userGroups}
          deviceGroups={data.deviceGroups}
          users={data.users}
          roles={data.roles}
          onClose={close}
        />
      )}
      {dialog?.kind === 'deviceGroup' && (
        <EditDeviceGroup
          group={dialog.group}
          userGroups={data.userGroups}
          users={data.users}
          onClose={close}
        />
      )}
      {dialog?.kind === 'role' && <EditRole role={dialog.role} onClose={close} />}
    </section>
  )
}

/** A set of rule ends being edited, keyed so that kinds do not mix up equal names. */
function useEnds(initial: RuleEnd[]) {
  const key = (end: RuleEnd) => `${end.type}:${end.name}`
  const [ends, setEnds] = useState(initial)
  return {
    ends,
    has: (end: RuleEnd) => ends.some((x) => key(x) === key(end)),
    toggle: (end: RuleEnd) =>
      setEnds((old) =>
        old.some((x) => key(x) === key(end))
          ? old.filter((x) => key(x) !== key(end))
          : [...old, end],
      ),
  }
}

function EndChoices(props: {
  legend: string
  options: RuleEnd[]
  state: ReturnType<typeof useEnds>
}) {
  if (props.options.length === 0) return null
  return (
    <fieldset className="choices">
      <legend>{props.legend}</legend>
      {props.options.map((end) => (
        <label key={`${end.type}:${end.name}`}>
          <input
            type="checkbox"
            checked={props.state.has(end)}
            onChange={() => props.state.toggle(end)}
          />
          {endLabel(end)}
        </label>
      ))}
    </fieldset>
  )
}

function EditUserGroup(props: {
  group?: UserGroup
  userGroups: UserGroup[]
  deviceGroups: DeviceGroup[]
  users: User[]
  roles: ControlRole[]
  onClose: () => void
}) {
  const { group } = props
  const [name, setName] = useState(group?.name ?? '')
  const [note, setNote] = useState(group?.note ?? '')
  const [role, setRole] = useState(group?.control_role ?? '')
  const incomings = useEnds(group?.allowed_incomings ?? [])
  const outgoings = useEnds(group?.allowed_outgoings ?? [])

  async function save() {
    const body = {
      name: name.trim(),
      note,
      control_role: role,
      allowed_incomings: incomings.ends,
      allowed_outgoings: outgoings.ends,
    }
    if (group) await api('PATCH', `/api/user-groups/${group.guid}`, body)
    else await api('POST', '/api/user-groups', body)
  }

  // A group needs no rule for itself: its members reach each other anyway.
  const otherGroups = props.userGroups
    .filter((g) => g.guid !== group?.guid)
    .map((g) => ({ type: USER_GROUP, name: g.name }))
  const users = props.users.map((u) => ({ type: USER, name: u.name }))
  const deviceGroups = props.deviceGroups.map((g) => ({ type: DEVICE_GROUP, name: g.name }))
  return (
    <FormDialog
      title={group ? t('editNamed', { name: group.name }) : t('newGroup')}
      onSubmit={save}
      onClose={props.onClose}
    >
      <Field label={t('name')}>
        <input value={name} onChange={(e) => setName(e.target.value)} maxLength={64} required />
      </Field>
      <Field label={t('controlRole')} hint={t('groupRoleHint')}>
        <RoleSelect roles={props.roles} value={role} onChange={setRole} />
      </Field>
      <EndChoices
        legend={t('accessibleFrom')}
        options={[...otherGroups, ...users]}
        state={incomings}
      />
      <EndChoices
        legend={t('canAccess')}
        options={[...otherGroups, ...deviceGroups]}
        state={outgoings}
      />
      <Field label={t('note')}>
        <input value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} />
      </Field>
    </FormDialog>
  )
}

function EditDeviceGroup(props: {
  group?: DeviceGroup
  userGroups: UserGroup[]
  users: User[]
  onClose: () => void
}) {
  const { group } = props
  const [name, setName] = useState(group?.name ?? '')
  const [note, setNote] = useState(group?.note ?? '')
  const incomings = useEnds(group?.allowed_incomings ?? [])

  async function save() {
    const body = { name: name.trim(), note, allowed_incomings: incomings.ends }
    if (group) await api('PATCH', `/api/device-groups/${group.guid}`, body)
    else await api('POST', '/api/device-groups', body)
  }

  const options = [
    ...props.userGroups.map((g) => ({ type: USER_GROUP, name: g.name })),
    ...props.users.map((u) => ({ type: USER, name: u.name })),
  ]
  return (
    <FormDialog
      title={group ? t('editNamed', { name: group.name }) : t('newGroup')}
      onSubmit={save}
      onClose={props.onClose}
    >
      <Field label={t('name')} hint={group ? undefined : t('deviceGroupHint')}>
        <input value={name} onChange={(e) => setName(e.target.value)} maxLength={64} required />
      </Field>
      <EndChoices legend={t('accessibleFrom')} options={options} state={incomings} />
      <Field label={t('note')}>
        <input value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} />
      </Field>
    </FormDialog>
  )
}

export function RoleSelect(props: {
  roles: ControlRole[]
  value: string
  onChange: (value: string) => void
}) {
  return (
    <select value={props.value} onChange={(e) => props.onChange(e.target.value)}>
      <option value="">{t('noRole')}</option>
      {props.roles.map((role) => (
        <option key={role.guid} value={role.name}>
          {role.name}
        </option>
      ))}
    </select>
  )
}

function EditRole(props: { role?: ControlRole; onClose: () => void }) {
  const { role } = props
  const [name, setName] = useState(role?.name ?? '')
  const [note, setNote] = useState(role?.note ?? '')
  const [permissions, setPermissions] = useState<Record<string, boolean>>(
    role?.permissions ?? {},
  )

  async function save() {
    const body = { name: name.trim(), note, permissions }
    if (role) await api('PUT', `/api/control-roles/${role.guid}`, body)
    else await api('POST', '/api/control-roles', body)
  }

  function choose(permission: string, value: string) {
    setPermissions((old) => {
      const next = { ...old }
      if (value === '') delete next[permission]
      else next[permission] = value === 'on'
      return next
    })
  }

  return (
    <FormDialog
      title={role ? t('editNamed', { name: role.name }) : t('newRole')}
      onSubmit={save}
      onClose={props.onClose}
    >
      <Field label={t('name')}>
        <input value={name} onChange={(e) => setName(e.target.value)} maxLength={64} required />
      </Field>
      <p className="muted">{t('roleHint')}</p>
      <div className="grid-2">
        {PERMISSIONS.map(([permission, key]) => {
          const value = permissions[permission]
          return (
            <label key={permission} className="field">
              <span>{t(key)}</span>
              <select
                value={value === undefined ? '' : value ? 'on' : 'off'}
                onChange={(e) => choose(permission, e.target.value)}
              >
                <option value="">{t('permDefault')}</option>
                <option value="on">{t('permAllow')}</option>
                <option value="off">{t('permDeny')}</option>
              </select>
            </label>
          )
        })}
      </div>
      <Field label={t('note')}>
        <input value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} />
      </Field>
    </FormDialog>
  )
}
