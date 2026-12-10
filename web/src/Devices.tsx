import { useEffect, useState } from 'react'
import { api, can, listAll, P, type Device, type DeviceGroup, type User } from './api'
import { errorText, t } from './i18n'
import { RefreshCwIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { NativeSelect, NativeSelectOption } from '@/components/ui/native-select'
import { TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import {
  confirmDialog,
  DataTable,
  dateTime,
  Empty,
  ErrorText,
  Field,
  FormDialog,
  Loading,
  PageHeader,
  RowActions,
  StateBadge,
  WarnBadge,
} from './ui'
import { useLoader } from './useLoader'

function localTime(iso: string): string {
  if (!iso) return ''
  // The server sends UTC without a zone suffix.
  const date = new Date(iso.endsWith('Z') ? iso : `${iso}Z`)
  return Number.isNaN(date.getTime()) ? iso : dateTime(date)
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
    if (!(await confirmDialog(t('deleteDeviceConfirm', { id: device.id })))) return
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
      <PageHeader title={t('devices')} count={data ? devices.length : undefined}>
        <Button variant="outline" onClick={() => void reload()} disabled={loading}>
          <RefreshCwIcon />
          {t('refresh')}
        </Button>
      </PageHeader>
      <ErrorText className="mb-3">{error || actionError}</ErrorText>
      {!data && loading && <Loading />}
      {data && devices.length === 0 && <Empty>{admin ? t('noDevices') : t('noOwnDevices')}</Empty>}
      {devices.length > 0 && (
        <DataTable actions={anyAction}>
          <TableHeader>
            <TableRow>
              <TableHead>{t('id')}</TableHead>
              <TableHead>{t('status')}</TableHead>
              <TableHead>{t('deviceName')}</TableHead>
              <TableHead>{t('owner')}</TableHead>
              <TableHead>{t('deviceGroup')}</TableHead>
              <TableHead>{t('strategy')}</TableHead>
              <TableHead>{t('system')}</TableHead>
              <TableHead>{t('version')}</TableHead>
              <TableHead>{t('address')}</TableHead>
              <TableHead>{t('lastOnline')}</TableHead>
              <TableHead>{t('note')}</TableHead>
              {anyAction && <TableHead className="text-right">{t('actions')}</TableHead>}
            </TableRow>
          </TableHeader>
          <TableBody>
            {devices.map((d) => (
              <TableRow key={d.guid}>
                <TableCell className="font-mono">{d.id}</TableCell>
                <TableCell>
                  <div className="flex gap-1">
                    <StateBadge on={d.is_online}>{d.is_online ? t('online') : t('offline')}</StateBadge>
                    {d.status === 0 && <WarnBadge>{t('disabled')}</WarnBadge>}
                  </div>
                </TableCell>
                <TableCell>
                  {d.device_name}
                  {d.device_username && (
                    <span className="text-muted-foreground"> · {d.device_username}</span>
                  )}
                </TableCell>
                <TableCell>
                  {d.user_name || <span className="text-muted-foreground">{t('unassigned')}</span>}
                </TableCell>
                <TableCell>{d.device_group_name}</TableCell>
                <TableCell>{d.strategy_name}</TableCell>
                <TableCell>{d.os}</TableCell>
                <TableCell>{d.version}</TableCell>
                <TableCell className="font-mono">{d.ip}</TableCell>
                <TableCell>{localTime(d.last_online)}</TableCell>
                <TableCell className="max-w-64 min-w-32 whitespace-normal">{d.note}</TableCell>
                {anyAction && (
                  <TableCell>
                    <RowActions>
                      {canEdit && (
                        <Button variant="outline" size="sm" onClick={() => setEditing(d)}>
                          {t('edit')}
                        </Button>
                      )}
                      {canToggle && (
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => void setEnabled(d, d.status === 0)}
                        >
                          {d.status === 0 ? t('enable') : t('disable')}
                        </Button>
                      )}
                      {canDelete && (
                        <Button variant="destructive" size="sm" onClick={() => void remove(d)}>
                          {t('delete')}
                        </Button>
                      )}
                    </RowActions>
                  </TableCell>
                )}
              </TableRow>
            ))}
          </TableBody>
        </DataTable>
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
        <NativeSelect className="w-full" value={owner} onChange={(e) => setOwner(e.target.value)}>
          <NativeSelectOption value="">{t('unassigned')}</NativeSelectOption>
          {(users.data ?? []).map((u) => (
            <NativeSelectOption key={u.guid} value={u.name}>
              {u.name}
            </NativeSelectOption>
          ))}
          {/* Keep the current owner selectable while the list is still loading. */}
          {owner && !users.data?.some((u) => u.name === owner) && (
            <NativeSelectOption value={owner}>{owner}</NativeSelectOption>
          )}
        </NativeSelect>
      </Field>
      <Field label={t('deviceGroup')}>
        <NativeSelect className="w-full" value={group} onChange={(e) => setGroup(e.target.value)}>
          <NativeSelectOption value="">{t('noDeviceGroup')}</NativeSelectOption>
          {(groups.data ?? []).map((g) => (
            <NativeSelectOption key={g.guid} value={g.name}>
              {g.name}
            </NativeSelectOption>
          ))}
          {group && !groups.data?.some((g) => g.name === group) && (
            <NativeSelectOption value={group}>{group}</NativeSelectOption>
          )}
        </NativeSelect>
      </Field>
      <Field label={t('note')}>
        <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} />
      </Field>
    </FormDialog>
  )
}
