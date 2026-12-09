import { useState } from 'react'
import { api, listAll, type Device, type DeviceGroup, type Strategy, type User } from './api'
import { errorText, t } from './i18n'
import { Field, FormDialog } from './ui'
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
      <div className="toolbar">
        <h2>
          {t('strategies')} <span className="count">{data ? strategies.length : ''}</span>
        </h2>
        <button type="button" onClick={() => void reload()} disabled={loading}>
          {t('refresh')}
        </button>
        <button type="button" className="primary" onClick={() => setDialog({ kind: 'edit' })}>
          {t('newStrategy')}
        </button>
      </div>
      <p className="muted">{t('strategyIntro')}</p>
      {(error || actionError) && (
        <p className="error" role="alert">
          {error || actionError}
        </p>
      )}
      {!data && loading && <p className="muted">{t('loading')}</p>}
      {data && strategies.length === 0 && <p className="muted">{t('noStrategies')}</p>}
      {strategies.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t('name')}</th>
                <th>{t('status')}</th>
                <th>{t('options')}</th>
                <th>{t('assignedTo')}</th>
                <th>{t('note')}</th>
                <th>{t('actions')}</th>
              </tr>
            </thead>
            <tbody>
              {strategies.map((s) => (
                <tr key={s.guid}>
                  <td>
                    {s.name}
                    {s.is_default && <span className="badge on">{t('defaultStrategy')}</span>}
                  </td>
                  <td>
                    <span className={s.enabled ? 'badge on' : 'badge'}>
                      {s.enabled ? t('strategyOn') : t('strategyOff')}
                    </span>
                  </td>
                  <td className="wrap mono small">
                    {Object.entries(s.options)
                      .map(([k, v]) => `${k}=${v}`)
                      .join(', ')}
                  </td>
                  <td className="wrap">
                    {t('assignedCounts', {
                      devices: String(s.devices.length),
                      users: String(s.users.length),
                      groups: String(s.device_groups.length),
                    })}
                  </td>
                  <td>{s.note}</td>
                  <td className="row-actions">
                    <button type="button" onClick={() => setDialog({ kind: 'edit', strategy: s })}>
                      {t('edit')}
                    </button>
                    <button
                      type="button"
                      onClick={() => setDialog({ kind: 'assign', strategy: s })}
                    >
                      {t('assign')}
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        void act(() => api('PUT', `/api/strategies/${s.guid}/status`, !s.enabled))
                      }
                    >
                      {s.enabled ? t('disable') : t('enable')}
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        void act(() =>
                          api('PATCH', `/api/strategies/${s.guid}`, { is_default: !s.is_default }),
                        )
                      }
                    >
                      {s.is_default ? t('unsetDefault') : t('setDefault')}
                    </button>
                    <button
                      type="button"
                      className="danger"
                      onClick={() => {
                        if (confirm(t('deleteNamedConfirm', { name: s.name }))) {
                          void act(() => api('DELETE', `/api/strategies/${s.guid}`))
                        }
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
        <input value={name} onChange={(e) => setName(e.target.value)} maxLength={64} required />
      </Field>
      <fieldset className="choices">
        <legend>{t('options')}</legend>
        <p className="muted small">{t('strategyOptionsHint')}</p>
        <datalist id="strategy-options">
          {Object.keys(catalog.known).map((k) => (
            <option key={k} value={k} />
          ))}
        </datalist>
        {rows.map(([k, v], i) => {
          const values = catalog.known[k.trim()] ?? []
          return (
            <div key={i} className="option-row">
              <input
                list="strategy-options"
                aria-label={t('optionName')}
                placeholder={t('optionName')}
                value={k}
                onChange={(e) => change(i, 0, e.target.value)}
                className="mono"
              />
              {values.length > 0 ? (
                <select
                  aria-label={t('optionValue')}
                  value={v}
                  onChange={(e) => change(i, 1, e.target.value)}
                >
                  <option value="">{t('optionUnset')}</option>
                  {values.map((x) => (
                    <option key={x} value={x}>
                      {x}
                    </option>
                  ))}
                  {v && !values.includes(v) && <option value={v}>{v}</option>}
                </select>
              ) : (
                <input
                  aria-label={t('optionValue')}
                  placeholder={t('optionValue')}
                  value={v}
                  onChange={(e) => change(i, 1, e.target.value)}
                  className="mono"
                />
              )}
              <button
                type="button"
                className="link"
                onClick={() => setRows((old) => old.filter((_, j) => j !== i))}
              >
                {t('remove')}
              </button>
            </div>
          )
        })}
        <button type="button" onClick={() => setRows((old) => [...old, ['', '']])}>
          {t('addOption')}
        </button>
      </fieldset>
      <label className="check">
        <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
        {t('strategyEnabled')}
      </label>
      <Field label={t('note')}>
        <input value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} />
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
      <p className="muted small">{t('assignHint')}</p>
      {props.devices.length > 0 && (
        <fieldset className="choices">
          <legend>{t('devices')}</legend>
          {props.devices.map((d) => {
            const other = current((s) => s.devices, d.id)
            return (
              <label key={d.id}>
                <input
                  type="checkbox"
                  checked={devices.has(d.id)}
                  onChange={() => toggle(devices, setDevices, d.id)}
                />
                <span className="mono">{d.id}</span>
                {d.device_name && <span className="muted"> · {d.device_name}</span>}
                {other && <span className="muted small"> ({other})</span>}
              </label>
            )
          })}
        </fieldset>
      )}
      <fieldset className="choices">
        <legend>{t('usersOwningDevices')}</legend>
        {props.users.map((u) => {
          const other = current((s) => s.users, u.name)
          return (
            <label key={u.guid}>
              <input
                type="checkbox"
                checked={users.has(u.name)}
                onChange={() => toggle(users, setUsers, u.name)}
              />
              {u.name}
              {other && <span className="muted small"> ({other})</span>}
            </label>
          )
        })}
      </fieldset>
      {props.groups.length > 0 && (
        <fieldset className="choices">
          <legend>{t('deviceGroups')}</legend>
          {props.groups.map((g) => {
            const other = current((s) => s.device_groups, g.name)
            return (
              <label key={g.guid}>
                <input
                  type="checkbox"
                  checked={groups.has(g.name)}
                  onChange={() => toggle(groups, setGroups, g.name)}
                />
                {g.name}
                {other && <span className="muted small"> ({other})</span>}
              </label>
            )
          })}
        </fieldset>
      )}
    </FormDialog>
  )
}
