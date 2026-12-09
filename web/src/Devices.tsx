import { useEffect, useState } from 'react'
import { api, can, listAll, P, type Device, type DeviceGroup, type User } from './api'
import { errorText, t } from './i18n'
import { Field, FormDialog } from './ui'
import { useLoader } from './useLoader'

function localTime(iso: string): string {
  if (!iso) return ''
  // The server sends UTC without a zone suffix.
  const date = new Date(iso.endsWith('Z') ? iso : `${iso}Z`)
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString()
}

export function Devices(props: { me: User }) {
  const me = props.me
  const admin = can(me, P.devicesView)
  const canEdit =
    can(me, P.devicesEditInfo) || can(me, P.devicesAssign) || can(me, P.devicesChangeGroup)
  const canToggle = can(me, P.devicesEnableDisable)
  const canDelete = can(me, P.devicesDelete)
  const anyAction = canEdit || canToggle || canDelete
  const { data, error, loading, reload } = useLoader(() => listAll<Device>('/api/devices'))
  const [editing, setEditing] = useState<Device>()
  const [actionError, setActionError] = useState('')

  // Online status changes by itself, so keep the list fresh while the page is open.
  useEffect(() => {
    const timer = setInterval(() => void reload(), 15000)
    return () => clearInterval(timer)
  }, [reload])

  async function remove(device: Device) {
    if (!confirm(t('deleteDeviceConfirm', { id: device.id }))) return
    try {
      await api('DELETE', `/api/devices/${device.guid}`)
      setActionError('')
    } catch (err) {
      setActionError(errorText(err))
    }
    await reload()
  }

  async function setEnabled(device: Device, on: boolean) {
    try {
      await api('POST', `/api/devices/${device.guid}/${on ? 'enable' : 'disable'}`)
      setActionError('')
    } catch (err) {
      setActionError(errorText(err))
    }
    await reload()
  }

  const devices = data ?? []
  return (
    <section>
      <div className="toolbar">
        <h2>
          {t('devices')} <span className="count">{data ? devices.length : ''}</span>
        </h2>
        <button type="button" onClick={() => void reload()} disabled={loading}>
          {t('refresh')}
        </button>
      </div>
      {(error || actionError) && (
        <p className="error" role="alert">
          {error || actionError}
        </p>
      )}
      {!data && loading && <p className="muted">{t('loading')}</p>}
      {data && devices.length === 0 && (
        <p className="empty">{admin ? t('noDevices') : t('noOwnDevices')}</p>
      )}
      {devices.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t('status')}</th>
                <th>{t('id')}</th>
                <th>{t('deviceName')}</th>
                <th>{t('owner')}</th>
                <th>{t('deviceGroup')}</th>
                <th>{t('strategy')}</th>
                <th>{t('system')}</th>
                <th>{t('version')}</th>
                <th>{t('address')}</th>
                <th>{t('lastOnline')}</th>
                <th>{t('note')}</th>
                {anyAction && <th>{t('actions')}</th>}
              </tr>
            </thead>
            <tbody>
              {devices.map((d) => (
                <tr key={d.guid}>
                  <td>
                    <span className={d.is_online ? 'badge on' : 'badge'}>
                      {d.is_online ? t('online') : t('offline')}
                    </span>
                    {d.status === 0 && <span className="badge off">{t('disabled')}</span>}
                  </td>
                  <td className="mono">{d.id}</td>
                  <td>
                    {d.device_name}
                    {d.device_username && <span className="muted"> · {d.device_username}</span>}
                  </td>
                  <td>{d.user_name || <span className="muted">{t('unassigned')}</span>}</td>
                  <td>{d.device_group_name}</td>
                  <td>{d.strategy_name}</td>
                  <td>{d.os}</td>
                  <td>{d.version}</td>
                  <td className="mono">{d.ip}</td>
                  <td>{localTime(d.last_online)}</td>
                  <td>{d.note}</td>
                  {anyAction && (
                    <td className="row-actions">
                      {canEdit && (
                        <button type="button" onClick={() => setEditing(d)}>
                          {t('edit')}
                        </button>
                      )}
                      {canToggle && (
                        <button type="button" onClick={() => void setEnabled(d, d.status === 0)}>
                          {d.status === 0 ? t('enable') : t('disable')}
                        </button>
                      )}
                      {canDelete && (
                        <button type="button" className="danger" onClick={() => void remove(d)}>
                          {t('delete')}
                        </button>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {editing && (
        <EditDevice
          device={editing}
          onClose={() => {
            setEditing(undefined)
            void reload()
          }}
        />
      )}
    </section>
  )
}

function EditDevice(props: { device: Device; onClose: () => void }) {
  const { device } = props
  const [owner, setOwner] = useState(device.user_name)
  const [note, setNote] = useState(device.note)
  const [group, setGroup] = useState(device.device_group_name)
  const users = useLoader(() => listAll<User>('/api/users'))
  const groups = useLoader(() => listAll<DeviceGroup>('/api/device-groups'))

  async function save() {
    const assign = (type: string, value: string) =>
      api('POST', `/api/devices/${device.guid}/assign`, { type, value })
    if (owner !== device.user_name) await assign('user_name', owner)
    if (group !== device.device_group_name) await assign('device_group_name', group)
    if (note !== device.note) await assign('note', note)
  }

  return (
    <FormDialog
      title={t('editDevice', { id: device.id })}
      onSubmit={save}
      onClose={props.onClose}
    >
      <Field label={t('owner')}>
        <select value={owner} onChange={(e) => setOwner(e.target.value)}>
          <option value="">{t('unassigned')}</option>
          {(users.data ?? []).map((u) => (
            <option key={u.guid} value={u.name}>
              {u.name}
            </option>
          ))}
          {/* Keep the current owner selectable while the list is still loading. */}
          {owner && !users.data?.some((u) => u.name === owner) && (
            <option value={owner}>{owner}</option>
          )}
        </select>
      </Field>
      <Field label={t('deviceGroup')}>
        <select value={group} onChange={(e) => setGroup(e.target.value)}>
          <option value="">{t('noDeviceGroup')}</option>
          {(groups.data ?? []).map((g) => (
            <option key={g.guid} value={g.name}>
              {g.name}
            </option>
          ))}
          {group && !groups.data?.some((g) => g.name === group) && (
            <option value={group}>{group}</option>
          )}
        </select>
      </Field>
      <Field label={t('note')}>
        <input value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} />
      </Field>
    </FormDialog>
  )
}
