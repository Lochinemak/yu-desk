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
import { RefreshCwIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { NativeSelect, NativeSelectOption } from '@/components/ui/native-select'
import { TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import {
  CheckField,
  CheckGroup,
  confirmDialog,
  DataTable,
  Empty,
  ErrorText,
  Field,
  FieldGrid,
  FormDialog,
  Muted,
  Notice,
  Panel,
  Row,
  RowActions,
  Section,
} from './ui'
import { Relays, WebClient } from './Network'
import { useLoader } from './useLoader'

/** Server-wide settings, for full administrators. */
export function Settings() {
  return (
    <section>
      <Sso />
      <Smtp />
      <AdminRoles />
      <Relays />
      <WebClient />
    </section>
  )
}

interface OidcSettings {
  source: 'saved' | 'env' | 'none'
  enabled: boolean
  name: string
  issuer: string
  client_id: string
  has_secret: boolean
  scopes: string
  auto_register: boolean
  admin_role: string
  callback_url: string
  active: boolean
}

/** Single sign-on through Logto or another OpenID Connect provider. */
function Sso() {
  const { data, error, reload } = useLoader(() => api<OidcSettings>('GET', '/api/settings/oidc'))
  return (
    <Section title={t('sso')}>
      <ErrorText className="mb-3">{error}</ErrorText>
      {data && <SsoForm key={JSON.stringify(data)} settings={data} onSaved={() => void reload()} />}
    </Section>
  )
}

function SsoForm(props: { settings: OidcSettings; onSaved: () => void }) {
  const s = props.settings
  const [enabled, setEnabled] = useState(s.enabled)
  const [name, setName] = useState(s.name)
  const [issuer, setIssuer] = useState(s.issuer)
  const [clientId, setClientId] = useState(s.client_id)
  const [secret, setSecret] = useState('')
  const [adminRole, setAdminRole] = useState(s.admin_role)
  const [scopes, setScopes] = useState(s.scopes)
  const [autoRegister, setAutoRegister] = useState(s.auto_register)
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const callback = s.callback_url || `${location.origin}/api/oidc/callback`

  async function run(work: () => Promise<void>, done: string) {
    setBusy(true)
    setError('')
    setMessage('')
    try {
      await work()
      setMessage(done)
      props.onSaved()
    } catch (err) {
      setError(errorText(err))
    }
    setBusy(false)
  }

  const save = () =>
    run(
      () =>
        api('PUT', '/api/settings/oidc', {
          enabled,
          name: name.trim(),
          issuer: issuer.trim(),
          client_id: clientId.trim(),
          // Left empty, the stored secret stays.
          client_secret: secret || undefined,
          scopes: scopes.trim(),
          auto_register: autoRegister,
          admin_role: adminRole.trim(),
        }),
      t('saved'),
    )

  const reset = async () => {
    if (!(await confirmDialog(t('ssoResetConfirm')))) return
    await run(() => api('DELETE', '/api/settings/oidc'), t('ssoResetDone'))
  }

  const source = { saved: 'ssoSourceSaved', env: 'ssoSourceEnv', none: 'ssoSourceNone' } as const
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void save()
      }}
    >
      <Panel>
        <Muted>{t('ssoIntro')}</Muted>
        <Muted>
          {t(s.active ? 'ssoActive' : 'ssoInactive')} · {t(source[s.source])}
        </Muted>
        <CheckField label={t('ssoEnabled')} checked={enabled} onChange={setEnabled} />
        <FieldGrid>
          <Field label={t('ssoIssuer')} hint={t('ssoIssuerHint')}>
            <Input
              value={issuer}
              onChange={(e) => setIssuer(e.target.value)}
              placeholder="https://logto.example.com/oidc"
              required={enabled}
            />
          </Field>
          <Field label={t('ssoName')} hint={t('ssoNameHint')}>
            <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="Logto" maxLength={64} />
          </Field>
          <Field label={t('ssoClientId')}>
            <Input
              value={clientId}
              onChange={(e) => setClientId(e.target.value)}
              autoComplete="off"
              required={enabled}
            />
          </Field>
          <Field label={t('ssoClientSecret')} hint={s.has_secret ? t('ssoSecretKept') : undefined}>
            <Input
              type="password"
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
              autoComplete="new-password"
              required={enabled && !s.has_secret}
            />
          </Field>
          <Field label={t('ssoAdminRole')} hint={t('ssoAdminRoleHint')}>
            <Input value={adminRole} onChange={(e) => setAdminRole(e.target.value)} />
          </Field>
          <Field label={t('ssoScopes')} hint={t('ssoScopesHint')}>
            <Input value={scopes} onChange={(e) => setScopes(e.target.value)} placeholder="openid profile email" />
          </Field>
        </FieldGrid>
        <CheckField
          label={t('ssoAutoRegister')}
          hint={t('ssoAutoRegisterHint')}
          checked={autoRegister}
          onChange={setAutoRegister}
        />
        <Muted>
          {t('ssoCallback')} <code className="font-mono text-xs break-all text-foreground">{callback}</code>
        </Muted>
        <Row>
          <Button type="submit" disabled={busy}>
            {t('save')}
          </Button>
          {s.source === 'saved' && (
            <Button type="button" variant="outline" disabled={busy} onClick={() => void reset()}>
              {t('ssoReset')}
            </Button>
          )}
        </Row>
        {message && <Notice className="mb-0">{message}</Notice>}
        <ErrorText>{error}</ErrorText>
      </Panel>
    </form>
  )
}

function Smtp() {
  const { data, error, reload } = useLoader(() => api<SmtpSettings>('GET', '/api/settings/smtp'))
  return (
    <Section title={t('mailServer')}>
      <ErrorText className="mb-3">{error}</ErrorText>
      {data && <SmtpForm key={JSON.stringify(data)} settings={data} onSaved={() => void reload()} />}
    </Section>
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
      onSubmit={(e) => {
        e.preventDefault()
        void save()
      }}
    >
      <Panel>
        <Muted>{t('mailServerIntro')}</Muted>
        <FieldGrid>
          <Field label={t('smtpHost')}>
            <Input value={host} onChange={(e) => setHost(e.target.value)} placeholder="smtp.example.com" />
          </Field>
          <Field label={t('smtpSecurity')}>
            <NativeSelect className="w-full" value={security} onChange={(e) => setSecurity(e.target.value)}>
              <NativeSelectOption value="tls">TLS (465)</NativeSelectOption>
              <NativeSelectOption value="starttls">STARTTLS (587)</NativeSelectOption>
              <NativeSelectOption value="none">{t('smtpNone')}</NativeSelectOption>
            </NativeSelect>
          </Field>
          <Field label={t('smtpPort')} hint={t('smtpPortHint')}>
            <Input
              type="number"
              min={0}
              max={65535}
              value={port}
              onChange={(e) => setPort(e.target.value)}
            />
          </Field>
          <Field label={t('smtpUser')}>
            <Input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="off" />
          </Field>
          <Field label={t('password')} hint={s.has_password ? t('smtpPasswordKept') : undefined}>
            <Input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="new-password"
            />
          </Field>
          <Field label={t('smtpFrom')}>
            <Input value={from} onChange={(e) => setFrom(e.target.value)} placeholder="yu-desk <desk@example.com>" />
          </Field>
        </FieldGrid>
        <Row>
          <Button type="submit" disabled={busy}>
            {t('save')}
          </Button>
          <Input
            type="email"
            className="w-64"
            value={to}
            onChange={(e) => setTo(e.target.value)}
            placeholder={t('smtpTestTo')}
          />
          <Button
            type="button"
            variant="outline"
            disabled={busy}
            onClick={() => void run(() => api('POST', '/api/settings/smtp/test', { to }), t('smtpTestSent'))}
          >
            {t('smtpTest')}
          </Button>
        </Row>
        {message && <Notice className="mb-0">{message}</Notice>}
        <ErrorText>{error}</ErrorText>
      </Panel>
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
    <Section
      title={t('adminRoles')}
      actions={
        <>
          <Button variant="outline" onClick={() => void reload()} disabled={loading}>
            <RefreshCwIcon />
            {t('refresh')}
          </Button>
          <Button onClick={() => setEditing('new')}>{t('newRole')}</Button>
        </>
      }
    >
      <Muted className="mb-3">{t('adminRolesIntro')}</Muted>
      <ErrorText className="mb-3">{error || actionError}</ErrorText>
      {data && data.roles.length === 0 && <Empty>{t('noAdminRoles')}</Empty>}
      {data && data.roles.length > 0 && (
        <DataTable actions>
          <TableHeader>
            <TableRow>
              <TableHead>{t('name')}</TableHead>
              <TableHead>{t('roleScope')}</TableHead>
              <TableHead>{t('permissions')}</TableHead>
              <TableHead>{t('users')}</TableHead>
              <TableHead>{t('note')}</TableHead>
              <TableHead className="text-right">{t('actions')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {data.roles.map((r) => (
              <TableRow key={r.guid}>
                <TableCell>{r.name}</TableCell>
                <TableCell className="max-w-64 min-w-32 whitespace-normal">
                  {t(TYPES[r.type] ?? 'roleGlobal')}
                  {r.type === 3 && (
                    <span className="text-xs text-muted-foreground">
                      {' '}
                      {[...r.user_groups, ...r.device_groups].join('、')}
                      {r.unassigned ? `、${t('unassigned')}` : ''}
                    </span>
                  )}
                </TableCell>
                <TableCell className="max-w-80 min-w-48 text-xs whitespace-normal">
                  {r.permissions
                    .map((id) => data.catalog.find((p) => p.id === id)?.name ?? id)
                    .join(', ')}
                </TableCell>
                <TableCell className="max-w-64 min-w-32 whitespace-normal">{r.users.join('、')}</TableCell>
                <TableCell className="max-w-64 min-w-32 whitespace-normal">{r.note}</TableCell>
                <TableCell>
                  <RowActions>
                    <Button variant="outline" size="sm" onClick={() => setEditing(r)}>
                      {t('edit')}
                    </Button>
                    <Button
                      variant="destructive"
                      size="sm"
                      onClick={() =>
                        void (async () => {
                          if (!(await confirmDialog(t('deleteNamedConfirm', { name: r.name })))) return
                          void api('DELETE', '/api/admin-roles', { guids: [r.guid] })
                            .then(
                              () => setActionError(''),
                              (err) => setActionError(errorText(err)),
                            )
                            .finally(() => void reload())
                        })()
                      }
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
    </Section>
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
      wide
      onSubmit={save}
      onClose={props.onClose}
    >
      <Field label={t('name')}>
        <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={64} required />
      </Field>
      <Field label={t('roleScope')}>
        <NativeSelect className="w-full" value={type} onChange={(e) => setType(Number(e.target.value))}>
          {[1, 2, 3].map((x) => (
            <NativeSelectOption key={x} value={x}>
              {t(TYPES[x])}
            </NativeSelectOption>
          ))}
        </NativeSelect>
      </Field>
      {type === 3 && (
        <CheckGroup legend={t('roleGroupsCovered')}>
          <div className="flex flex-wrap gap-x-4 gap-y-2">
            {props.userGroups.map((g) => (
              <CheckField
                key={g.guid}
                label={t('endUserGroup', { name: g.name })}
                checked={userGroups.includes(g.name)}
                onChange={(checked) => setUserGroups(toggle(userGroups, g.name, checked))}
              />
            ))}
            {props.deviceGroups.map((g) => (
              <CheckField
                key={g.guid}
                label={t('endDeviceGroup', { name: g.name })}
                checked={deviceGroups.includes(g.name)}
                onChange={(checked) => setDeviceGroups(toggle(deviceGroups, g.name, checked))}
              />
            ))}
            <CheckField label={t('roleUnassignedDevices')} checked={unassigned} onChange={setUnassigned} />
          </div>
        </CheckGroup>
      )}
      <CheckGroup legend={t('permissions')}>
        <div className="flex flex-col divide-y divide-dashed">
          {sections
            .filter((prefix) => groupsOf(prefix).length > 0)
            .map((prefix) => (
              <div key={prefix} className="flex flex-wrap gap-x-4 gap-y-2 py-2 first:pt-0 last:pb-0">
                {groupsOf(prefix).map((p) => (
                  <CheckField
                    key={p.id}
                    label={<code className="font-mono text-xs">{p.name}</code>}
                    checked={perms.includes(p.id)}
                    onChange={(checked) => setPerms(toggle(perms, p.id, checked))}
                  />
                ))}
              </div>
            ))}
        </div>
      </CheckGroup>
      <CheckGroup legend={t('users')}>
        <div className="flex flex-wrap gap-x-4 gap-y-2">
          {props.users.map((u) => (
            <CheckField
              key={u.guid}
              label={u.name}
              checked={members.includes(u.name)}
              onChange={(checked) => setMembers(toggle(members, u.name, checked))}
            />
          ))}
        </div>
      </CheckGroup>
      <Field label={t('note')}>
        <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} />
      </Field>
    </FormDialog>
  )
}

/** A bordered group of checkboxes under a legend. */
