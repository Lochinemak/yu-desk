import { useState } from 'react'
import { api, listAll, type Device, type DeviceGroup, type Strategy, type User } from './api'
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
  FormDialog,
  Loading,
  Muted,
  PageHeader,
  RowActions,
  RowMenu,
  RowMenuItem,
  StateBadge,
} from './ui'
import { useLoader } from './useLoader'

interface Catalog {
  /** Option names the console suggests, with the values clients accept (empty: free text). */
  known: Record<string, string[]>
  blocked: string[]
}

export function Strategies() {
  const { data, error, loading, reload } = useLoader(async () => ({
    strategies: await api<Strategy[]>('GET', '/api/strategies'),
    catalog: await api<Catalog>('GET', '/api/strategies/options'),
    devices: await listAll<Device>('/api/devices'),
    users: await listAll<User>('/api/users'),
    groups: await listAll<DeviceGroup>('/api/device-groups'),
  }))
  const [dialog, setDialog] = useState<
    { kind: 'edit'; strategy?: Strategy } | { kind: 'assign'; strategy: Strategy }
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

  const close = () => {
    setDialog(undefined)
    void reload()
  }
  const strategies = data?.strategies ?? []
  return (
    <section>
      <PageHeader title={t('strategies')} count={data ? strategies.length : undefined}>
        <Button variant="outline" onClick={() => void reload()} disabled={loading}>
          <RefreshCwIcon />
          {t('refresh')}
        </Button>
        <Button onClick={() => setDialog({ kind: 'edit' })}>{t('newStrategy')}</Button>
      </PageHeader>
      <Muted className="mb-4">{t('strategyIntro')}</Muted>
      <ErrorText className="mb-3">{error || actionError}</ErrorText>
      {!data && loading && <Loading />}
      {data && strategies.length === 0 && <Empty>{t('noStrategies')}</Empty>}
      {strategies.length > 0 && (
        <DataTable actions>
          <TableHeader>
            <TableRow>
              <TableHead>{t('name')}</TableHead>
              <TableHead>{t('status')}</TableHead>
              <TableHead>{t('options')}</TableHead>
              <TableHead>{t('assignedTo')}</TableHead>
              <TableHead>{t('note')}</TableHead>
              <TableHead className="text-right">{t('actions')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {strategies.map((s) => (
              <TableRow key={s.guid}>
                <TableCell>
                  <div className="flex items-center gap-2">
                    {s.name}
                    {s.is_default && <StateBadge on>{t('defaultStrategy')}</StateBadge>}
                  </div>
                </TableCell>
                <TableCell>
                  <StateBadge on={s.enabled}>
                    {s.enabled ? t('strategyOn') : t('strategyOff')}
                  </StateBadge>
                </TableCell>
                <TableCell className="max-w-72 min-w-40 font-mono text-xs break-words whitespace-normal">
                  {Object.entries(s.options)
                    .map(([k, v]) => `${k}=${v}`)
                    .join(', ')}
                </TableCell>
                <TableCell className="min-w-40 whitespace-normal">
                  {t('assignedCounts', {
                    devices: String(s.devices.length),
                    users: String(s.users.length),
                    groups: String(s.device_groups.length),
                  })}
                </TableCell>
                <TableCell className="max-w-64 min-w-32 whitespace-normal">{s.note}</TableCell>
                <TableCell>
                  <RowActions>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => setDialog({ kind: 'edit', strategy: s })}
                    >
                      {t('edit')}
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => setDialog({ kind: 'assign', strategy: s })}
                    >
                      {t('assign')}
                    </Button>
                    <RowMenu>
                      <RowMenuItem
                        onClick={() =>
                          void act(() => api('PUT', `/api/strategies/${s.guid}/status`, !s.enabled))
                        }
                      >
                        {s.enabled ? t('disable') : t('enable')}
                      </RowMenuItem>
                      <RowMenuItem
                        onClick={() =>
                          void act(() =>
                            api('PATCH', `/api/strategies/${s.guid}`, { is_default: !s.is_default }),
                          )
                        }
                      >
                        {s.is_default ? t('unsetDefault') : t('setDefault')}
                      </RowMenuItem>
                      <RowMenuItem
                        danger
                        onClick={() =>
                          void (async () => {
                            if (await confirmDialog(t('deleteNamedConfirm', { name: s.name }))) {
                              void act(() => api('DELETE', `/api/strategies/${s.guid}`))
                            }
                          })()
                        }
                      >
                        {t('delete')}
                      </RowMenuItem>
                    </RowMenu>
                  </RowActions>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </DataTable>
      )}
      {data && dialog?.kind === 'edit' && (
        <EditStrategy strategy={dialog.strategy} catalog={data.catalog} onClose={close} />
      )}
      {data && dialog?.kind === 'assign' && (
        <AssignStrategy
          strategy={dialog.strategy}
          strategies={strategies}
          devices={data.devices}
          users={data.users}
          groups={data.groups}
          onClose={close}
        />
      )}
    </section>
  )
}

function EditStrategy(props: { strategy?: Strategy; catalog: Catalog; onClose: () => void }) {
  const { strategy, catalog } = props
  const [name, setName] = useState(strategy?.name ?? '')
  const [note, setNote] = useState(strategy?.note ?? '')
  const [enabled, setEnabled] = useState(strategy?.enabled ?? true)
  const [rows, setRows] = useState<[string, string][]>(() => {
    const entries = Object.entries(strategy?.options ?? {})
    return entries.length > 0 ? entries : [['', '']]
  })

  async function save() {
    const options: Record<string, string> = {}
    for (const [k, v] of rows) {
      if (k.trim()) options[k.trim()] = v
    }
    const body = { name: name.trim(), note, enabled, options }
    if (strategy) await api('PATCH', `/api/strategies/${strategy.guid}`, body)
    else await api('POST', '/api/strategies', body)
  }

  function change(i: number, at: 0 | 1, value: string) {
    setRows((old) => old.map((row, j) => (j === i ? (at === 0 ? [value, row[1]] : [row[0], value]) : row)))
  }

  return (
    <FormDialog
      title={strategy ? t('editNamed', { name: strategy.name }) : t('newStrategy')}
      onSubmit={save}
      onClose={props.onClose}
    >
      <Field label={t('name')}>
        <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={64} required />
      </Field>
      <CheckGroup legend={t('options')} className="flex flex-col gap-2">
        <Muted className="text-xs">{t('strategyOptionsHint')}</Muted>
        <datalist id="strategy-options">
          {Object.keys(catalog.known).map((k) => (
            <NativeSelectOption key={k} value={k} />
          ))}
        </datalist>
        {rows.map(([k, v], i) => {
          const values = catalog.known[k.trim()] ?? []
          return (
            <div key={i} className="grid grid-cols-[1.3fr_1fr_auto] items-center gap-2">
              <Input
                list="strategy-options"
                aria-label={t('optionName')}
                placeholder={t('optionName')}
                value={k}
                onChange={(e) => change(i, 0, e.target.value)}
                className="font-mono"
              />
              {values.length > 0 ? (
                <NativeSelect
                  className="w-full"
                  aria-label={t('optionValue')}
                  value={v}
                  onChange={(e) => change(i, 1, e.target.value)}
                >
                  <NativeSelectOption value="">{t('optionUnset')}</NativeSelectOption>
                  {values.map((x) => (
                    <NativeSelectOption key={x} value={x}>
                      {x}
                    </NativeSelectOption>
                  ))}
                  {v && !values.includes(v) && <NativeSelectOption value={v}>{v}</NativeSelectOption>}
                </NativeSelect>
              ) : (
                <Input
                  aria-label={t('optionValue')}
                  placeholder={t('optionValue')}
                  value={v}
                  onChange={(e) => change(i, 1, e.target.value)}
                  className="font-mono"
                />
              )}
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => setRows((old) => old.filter((_, j) => j !== i))}
              >
                {t('remove')}
              </Button>
            </div>
          )
        })}
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="self-start"
          onClick={() => setRows((old) => [...old, ['', '']])}
        >
          {t('addOption')}
        </Button>
      </CheckGroup>
      <CheckField label={t('strategyEnabled')} checked={enabled} onChange={setEnabled} />
      <Field label={t('note')}>
        <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} />
      </Field>
    </FormDialog>
  )
}

function AssignStrategy(props: {
  strategy: Strategy
  strategies: Strategy[]
  devices: Device[]
  users: User[]
  groups: DeviceGroup[]
  onClose: () => void
}) {
  const { strategy } = props
  const [devices, setDevices] = useState(new Set(strategy.devices))
  const [users, setUsers] = useState(new Set(strategy.users))
  const [groups, setGroups] = useState(new Set(strategy.device_groups))

  // What each target has now, to show what assigning here would replace.
  const current = (pick: (s: Strategy) => string[], name: string) =>
    props.strategies.find((s) => s.guid !== strategy.guid && pick(s).includes(name))?.name

  async function save() {
    const diff = (now: Set<string>, before: string[]) => ({
      added: [...now].filter((x) => !before.includes(x)),
      removed: before.filter((x) => !now.has(x)),
    })
    const d = diff(devices, strategy.devices)
    const u = diff(users, strategy.users)
    const g = diff(groups, strategy.device_groups)
    if (d.added.length + u.added.length + g.added.length > 0) {
      await api('POST', '/api/strategies/assign', {
        strategy: strategy.guid,
        peers: d.added,
        users: u.added,
        groups: g.added,
      })
    }
    if (d.removed.length + u.removed.length + g.removed.length > 0) {
      await api('POST', '/api/strategies/assign', {
        peers: d.removed,
        users: u.removed,
        groups: g.removed,
      })
    }
  }

  function toggle(set: Set<string>, update: (s: Set<string>) => void, value: string) {
    const next = new Set(set)
    if (next.has(value)) next.delete(value)
    else next.add(value)
    update(next)
  }

  return (
    <FormDialog
      title={t('assignNamed', { name: strategy.name })}
      onSubmit={save}
      onClose={props.onClose}
    >
      <Muted className="text-xs">{t('assignHint')}</Muted>
      {props.devices.length > 0 && (
        <CheckGroup legend={t('devices')} className="flex flex-wrap gap-x-4 gap-y-2">
          {props.devices.map((d) => {
            const other = current((s) => s.devices, d.id)
            return (
              <CheckField
                key={d.id}
                checked={devices.has(d.id)}
                onChange={() => toggle(devices, setDevices, d.id)}
                label={
                  <>
                    <span className="font-mono">{d.id}</span>
                    {d.device_name && (
                      <span className="text-muted-foreground"> · {d.device_name}</span>
                    )}
                    {other && <span className="text-xs text-muted-foreground"> ({other})</span>}
                  </>
                }
              />
            )
          })}
        </CheckGroup>
      )}
      <CheckGroup legend={t('usersOwningDevices')} className="flex flex-wrap gap-x-4 gap-y-2">
        {props.users.map((u) => {
          const other = current((s) => s.users, u.name)
          return (
            <CheckField
              key={u.guid}
              checked={users.has(u.name)}
              onChange={() => toggle(users, setUsers, u.name)}
              label={
                <>
                  {u.name}
                  {other && <span className="text-xs text-muted-foreground"> ({other})</span>}
                </>
              }
            />
          )
        })}
      </CheckGroup>
      {props.groups.length > 0 && (
        <CheckGroup legend={t('deviceGroups')} className="flex flex-wrap gap-x-4 gap-y-2">
          {props.groups.map((g) => {
            const other = current((s) => s.device_groups, g.name)
            return (
              <CheckField
                key={g.guid}
                checked={groups.has(g.name)}
                onChange={() => toggle(groups, setGroups, g.name)}
                label={
                  <>
                    {g.name}
                    {other && <span className="text-xs text-muted-foreground"> ({other})</span>}
                  </>
                }
              />
            )
          })}
        </CheckGroup>
      )}
    </FormDialog>
  )
}

/** A bordered group of checkboxes or rows under a legend. */
