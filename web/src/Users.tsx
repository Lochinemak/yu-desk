import { useState } from 'react'
import { RoleSelect } from './Access'
import { api, can, listAll, P, type ControlRole, type User, type UserGroup } from './api'
import { errorText, t } from './i18n'
import { RefreshCwIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { NativeSelect, NativeSelectOption } from '@/components/ui/native-select'
import { TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import {
  CheckField,
  confirmDialog,
  DataTable,
  ErrorText,
  Field,
  FormDialog,
  Loading,
  Muted,
  PageHeader,
  RowActions,
  RowMenu,
  RowMenuItem,
  StateBadge,
  WarnBadge,
} from './ui'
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
      <PageHeader title={t('users')} count={data ? users.length : undefined}>
        <Button variant="outline" onClick={() => void reload()} disabled={loading}>
          <RefreshCwIcon />
          {t('refresh')}
        </Button>
        {can(me, P.usersInvite) && (
          // A disabled button shows no tooltip, so the reason sits on a wrapper.
          <span title={me.smtp ? undefined : t('emailCodesNoSmtp')}>
            <Button variant="outline" onClick={() => setInviting(true)} disabled={!me.smtp}>
              {t('inviteUser')}
            </Button>
          </span>
        )}
        {can(me, P.usersCreate) && (
          <Button onClick={() => setEditing('new')}>
            {t('newUser')}
          </Button>
        )}
      </PageHeader>
      <ErrorText className="mb-3">{error || actionError}</ErrorText>
      {!data && loading && <Loading />}
      {users.length > 0 && (
        <DataTable actions>
          <TableHeader>
            <TableRow>
              <TableHead>{t('username')}</TableHead>
              <TableHead>{t('displayName')}</TableHead>
              <TableHead>{t('email')}</TableHead>
              <TableHead>{t('role')}</TableHead>
              <TableHead>{t('userGroup')}</TableHead>
              <TableHead>{t('controlRole')}</TableHead>
              <TableHead>{t('signInMethod')}</TableHead>
              <TableHead>{t('tfaShort')}</TableHead>
              <TableHead>{t('adminRoles')}</TableHead>
              <TableHead>{t('status')}</TableHead>
              <TableHead>{t('note')}</TableHead>
              <TableHead className="text-right">{t('actions')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {users.map((u) => {
              const self = u.guid === props.me.guid
              return (
                <TableRow key={u.guid}>
                  <TableCell>
                    {u.name}
                    {self && <span className="text-muted-foreground">{t('you')}</span>}
                  </TableCell>
                  <TableCell>{u.display_name}</TableCell>
                  <TableCell>{u.email}</TableCell>
                  <TableCell>{u.is_admin ? t('admin') : t('member')}</TableCell>
                  <TableCell>{u.group_name}</TableCell>
                  <TableCell>{u.control_role}</TableCell>
                  <TableCell>{u.has_password ? t('passwordAndSso') : t('ssoOnly')}</TableCell>
                  <TableCell>
                    <div className="flex gap-1">
                      {u.tfa_enabled && <StateBadge on>{t('tfaApp')}</StateBadge>}
                      {u.info?.email_verification && <StateBadge on>{t('tfaEmail')}</StateBadge>}
                      {u.tfa_enforced && !u.tfa_enabled && (
                        <StateBadge on={false}>{t('tfaPending')}</StateBadge>
                      )}
                    </div>
                  </TableCell>
                  <TableCell className="max-w-64 min-w-32 whitespace-normal">
                    {(u.admin_roles ?? []).join('、')}
                  </TableCell>
                  <TableCell>
                    {u.status === 0 ? (
                      <WarnBadge>{statusLabel(u.status)}</WarnBadge>
                    ) : (
                      <StateBadge on={u.status === 1}>{statusLabel(u.status)}</StateBadge>
                    )}
                  </TableCell>
                  <TableCell className="max-w-64 min-w-32 whitespace-normal">{u.note}</TableCell>
                  <TableCell>
                    <RowActions>
                      <Button variant="outline" size="sm" onClick={() => setEditing(u)}>
                        {t('edit')}
                      </Button>
                      <RowMenu>
                        {manage2fa && (
                          <RowMenuItem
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
                          </RowMenuItem>
                        )}
                        {manage2fa && (u.tfa_enabled || u.info?.email_verification) && (
                          <RowMenuItem
                            onClick={() => void (async () => {
                              if (!(await confirmDialog(t('tfaResetConfirm', { name: u.name })))) return
                              await act(async () => {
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
                            })()}
                          >
                            {t('tfaReset')}
                          </RowMenuItem>
                        )}
                        {can(me, P.usersForceLogout) && !self && (
                          <RowMenuItem
                            onClick={() =>
                              void act(() => api('POST', '/api/users/force-logout', { user_guids: [u.guid] }))
                            }
                          >
                            {t('forceLogout')}
                          </RowMenuItem>
                        )}
                        {!self && (
                          <>
                            <RowMenuItem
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
                            </RowMenuItem>
                            <RowMenuItem
                              danger
                              onClick={() => void (async () => {
                                if (await confirmDialog(t('deleteUserConfirm', { name: u.name }))) {
                                  await act(() => api('DELETE', `/api/users/${u.guid}`))
                                }
                              })()}
                            >
                              {t('delete')}
                            </RowMenuItem>
                          </>
                        )}
                      </RowMenu>
                    </RowActions>
                  </TableCell>
                </TableRow>
              )
            })}
          </TableBody>
        </DataTable>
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
          <Input
            value={name}
            onChange={(e) => setName(e.target.value)}
            maxLength={64}
            autoComplete="off"
            required
          />
        </Field>
      )}
      <Field label={user ? t('newPasswordOptional') : t('password')} hint={t('passwordHint')}>
        <Input
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoComplete="new-password"
          minLength={8}
          required={!user}
        />
      </Field>
      <Field label={t('displayName')}>
        <Input value={displayName} onChange={(e) => setDisplayName(e.target.value)} maxLength={64} />
      </Field>
      <Field label={t('email')}>
        <Input type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
      </Field>
      <Field label={t('userGroup')}>
        <NativeSelect className="w-full" value={group} onChange={(e) => setGroup(e.target.value)}>
          {(groups.data ?? []).map((g) => (
            <NativeSelectOption key={g.guid} value={g.name}>
              {g.name}
            </NativeSelectOption>
          ))}
          {/* Keep the current group selectable while the list is still loading. */}
          {group && !groups.data?.some((g) => g.name === group) && (
            <NativeSelectOption value={group}>{group}</NativeSelectOption>
          )}
        </NativeSelect>
      </Field>
      <Field label={t('controlRole')} hint={t('userRoleHint')}>
        <RoleSelect roles={roles.data ?? []} value={role} onChange={setRole} />
      </Field>
      <Field label={t('note')}>
        <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} />
      </Field>
      <CheckField label={t('admin')} checked={isAdmin} onChange={setIsAdmin} />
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
      <Muted>{t('inviteHint')}</Muted>
      <Field label={t('username')}>
        <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={64} required />
      </Field>
      <Field label={t('email')}>
        <Input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
      </Field>
      <Field label={t('userGroup')}>
        <NativeSelect className="w-full" value={group} onChange={(e) => setGroup(e.target.value)}>
          <NativeSelectOption value="">{t('defaultGroup')}</NativeSelectOption>
          {(groups.data ?? []).map((g) => (
            <NativeSelectOption key={g.guid} value={g.name}>
              {g.name}
            </NativeSelectOption>
          ))}
        </NativeSelect>
      </Field>
      <Field label={t('note')}>
        <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} />
      </Field>
    </FormDialog>
  )
}
