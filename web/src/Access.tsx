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
import { RefreshCwIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { NativeSelect, NativeSelectOption } from '@/components/ui/native-select'
import { TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import {
  CheckField,
  CheckGroup,
  Chip,
  confirmDialog,
  DataTable,
  Empty,
  ErrorText,
  Field,
  FormDialog,
  Loading,
  Muted,
  PageHeader,
  Panel,
  RowActions,
  Section,
  StateBadge,
} from './ui'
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
  if (props.ends.length === 0) return <span className="text-muted-foreground">—</span>
  return (
    <div className="flex flex-wrap gap-y-1">
      {props.ends.map((end) => (
        <Chip key={`${end.type}:${end.name}`}>{endLabel(end)}</Chip>
      ))}
    </div>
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

  async function remove(path: string, name: string) {
    if (await confirmDialog(t('deleteNamedConfirm', { name }))) await act(() => api('DELETE', path))
  }

  if (!data) {
    return (
      <section>
        <ErrorText className="mb-3">{error}</ErrorText>
        {loading && <Loading />}
      </section>
    )
  }
  const close = () => {
    setDialog(undefined)
    void reload()
  }
  return (
    <section>
      <PageHeader title={t('accessControl')}>
        <Button variant="outline" onClick={() => void reload()} disabled={loading}>
          <RefreshCwIcon />
          {t('refresh')}
        </Button>
      </PageHeader>
      <ErrorText className="mb-3">{error || actionError}</ErrorText>
      <Panel>
        <Muted>{t('accessIntro')}</Muted>
        <CheckField
          label={t('requireLogin')}
          checked={data.settings.require_login}
          onChange={(value) => {
            void act(() => api('PUT', '/api/settings/access', { require_login: value }))
          }}
        />
        <CheckField
          label={t('adminOnlyUnassigned')}
          checked={data.settings.admin_only_unassigned}
          onChange={(value) => {
            void act(() => api('PUT', '/api/settings/access', { admin_only_unassigned: value }))
          }}
        />
        <CheckField
          label={t('requireDeploy')}
          hint={t('requireDeployHint')}
          checked={data.settings.require_deploy}
          onChange={(value) => {
            void (async () => {
              if (value && !(await confirmDialog(t('requireDeployConfirm')))) return
              await act(() => api('PUT', '/api/settings/access', { require_deploy: value }))
            })()
          }}
        />
      </Panel>

      <Section
        title={t('userGroups')}
        actions={
          <Button variant="outline" onClick={() => setDialog({ kind: 'userGroup' })}>
            {t('newGroup')}
          </Button>
        }
      >
        <DataTable actions>
          <TableHeader>
            <TableRow>
              <TableHead>{t('name')}</TableHead>
              <TableHead>{t('members')}</TableHead>
              <TableHead>{t('controlRole')}</TableHead>
              <TableHead>{t('accessibleFrom')}</TableHead>
              <TableHead>{t('canAccess')}</TableHead>
              <TableHead>{t('note')}</TableHead>
              <TableHead className="text-right">{t('actions')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {data.userGroups.map((g) => (
              <TableRow key={g.guid}>
                <TableCell>{g.name}</TableCell>
                <TableCell>{g.user_count}</TableCell>
                <TableCell>{g.control_role}</TableCell>
                <TableCell className="max-w-80 min-w-32 whitespace-normal">
                  <Ends ends={g.allowed_incomings} />
                </TableCell>
                <TableCell className="max-w-80 min-w-32 whitespace-normal">
                  <Ends ends={g.allowed_outgoings} />
                </TableCell>
                <TableCell className="max-w-64 min-w-32 whitespace-normal">{g.note}</TableCell>
                <TableCell>
                  <RowActions>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => setDialog({ kind: 'userGroup', group: g })}
                    >
                      {t('edit')}
                    </Button>
                    {!g.is_default && (
                      <Button
                        variant="destructive"
                        size="sm"
                        onClick={() => void remove(`/api/user-groups/${g.guid}`, g.name)}
                      >
                        {t('delete')}
                      </Button>
                    )}
                  </RowActions>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </DataTable>
      </Section>

      <Section
        title={t('deviceGroups')}
        actions={
          <Button variant="outline" onClick={() => setDialog({ kind: 'deviceGroup' })}>
            {t('newGroup')}
          </Button>
        }
      >
        {data.deviceGroups.length === 0 ? (
          <Empty>{t('noDeviceGroups')}</Empty>
        ) : (
          <DataTable actions>
            <TableHeader>
              <TableRow>
                <TableHead>{t('name')}</TableHead>
                <TableHead>{t('devices')}</TableHead>
                <TableHead>{t('accessibleFrom')}</TableHead>
                <TableHead>{t('note')}</TableHead>
                <TableHead className="text-right">{t('actions')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.deviceGroups.map((g) => (
                <TableRow key={g.guid}>
                  <TableCell>{g.name}</TableCell>
                  <TableCell>{g.device_count}</TableCell>
                  <TableCell className="max-w-80 min-w-32 whitespace-normal">
                    <Ends ends={g.allowed_incomings} />
                  </TableCell>
                  <TableCell className="max-w-64 min-w-32 whitespace-normal">{g.note}</TableCell>
                  <TableCell>
                    <RowActions>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => setDialog({ kind: 'deviceGroup', group: g })}
                      >
                        {t('edit')}
                      </Button>
                      <Button
                        variant="destructive"
                        size="sm"
                        onClick={() => void remove(`/api/device-groups/${g.guid}`, g.name)}
                      >
                        {t('delete')}
                      </Button>
                    </RowActions>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </DataTable>
        )}
      </Section>

      <Section
        title={t('controlRoles')}
        actions={
          <Button variant="outline" onClick={() => setDialog({ kind: 'role' })}>
            {t('newRole')}
          </Button>
        }
      >
        {data.roles.length === 0 ? (
          <Empty>{t('noRoles')}</Empty>
        ) : (
          <DataTable actions>
            <TableHeader>
              <TableRow>
                <TableHead>{t('name')}</TableHead>
                <TableHead>{t('roleAllows')}</TableHead>
                <TableHead>{t('roleDenies')}</TableHead>
                <TableHead>{t('status')}</TableHead>
                <TableHead>{t('note')}</TableHead>
                <TableHead className="text-right">{t('actions')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.roles.map((role) => {
                const list = (value: boolean) =>
                  PERMISSIONS.filter(([name]) => role.permissions[name] === value)
                    .map(([, key]) => t(key))
                    .join('、')
                return (
                  <TableRow key={role.guid}>
                    <TableCell>{role.name}</TableCell>
                    <TableCell className="max-w-64 min-w-40 whitespace-normal">{list(true)}</TableCell>
                    <TableCell className="max-w-64 min-w-40 whitespace-normal">{list(false)}</TableCell>
                    <TableCell>
                      <StateBadge on={role.status === 1}>
                        {role.status === 1 ? t('strategyOn') : t('strategyOff')}
                      </StateBadge>
                    </TableCell>
                    <TableCell className="max-w-64 min-w-32 whitespace-normal">{role.note}</TableCell>
                    <TableCell>
                      <RowActions>
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => setDialog({ kind: 'role', role })}
                        >
                          {t('edit')}
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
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
                        </Button>
                        <Button
                          variant="destructive"
                          size="sm"
                          onClick={() => void remove(`/api/control-roles/${role.guid}`, role.name)}
                        >
                          {t('delete')}
                        </Button>
                      </RowActions>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </DataTable>
        )}
      </Section>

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
    <CheckGroup legend={props.legend} className="flex flex-wrap gap-x-4 gap-y-2">
      {props.options.map((end) => (
        <CheckField
          key={`${end.type}:${end.name}`}
          label={endLabel(end)}
          checked={props.state.has(end)}
          onChange={() => props.state.toggle(end)}
        />
      ))}
    </CheckGroup>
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
        <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={64} required />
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
        <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} />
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
        <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={64} required />
      </Field>
      <EndChoices legend={t('accessibleFrom')} options={options} state={incomings} />
      <Field label={t('note')}>
        <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} />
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
    <NativeSelect className="w-full" value={props.value} onChange={(e) => props.onChange(e.target.value)}>
      <NativeSelectOption value="">{t('noRole')}</NativeSelectOption>
      {props.roles.map((role) => (
        <NativeSelectOption key={role.guid} value={role.name}>
          {role.name}
        </NativeSelectOption>
      ))}
    </NativeSelect>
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
        <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={64} required />
      </Field>
      <Muted>{t('roleHint')}</Muted>
      <div className="grid grid-cols-2 gap-x-3 gap-y-4">
        {PERMISSIONS.map(([permission, key]) => {
          const value = permissions[permission]
          return (
            <Field key={permission} label={t(key)}>
              <NativeSelect
                className="w-full"
                value={value === undefined ? '' : value ? 'on' : 'off'}
                onChange={(e) => choose(permission, e.target.value)}
              >
                <NativeSelectOption value="">{t('permDefault')}</NativeSelectOption>
                <NativeSelectOption value="on">{t('permAllow')}</NativeSelectOption>
                <NativeSelectOption value="off">{t('permDeny')}</NativeSelectOption>
              </NativeSelect>
            </Field>
          )
        })}
      </div>
      <Field label={t('note')}>
        <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} />
      </Field>
    </FormDialog>
  )
}
