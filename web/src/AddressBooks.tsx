import { useState } from 'react'
import {
  api,
  listAll,
  type AbPeer,
  type AbProfile,
  type AbRule,
  type AbTag,
  type User,
} from './api'
import { errorText, t } from './i18n'
import { Field, FormDialog, PanelDialog } from './ui'
import { useLoader } from './useLoader'

const READ = 1
const WRITE = 2
const FULL = 3

/** The address book on screen: a shared one as listed, or the user's own. */
interface Book {
  guid: string
  name: string
  owner: string
  note: string
  rule: number
  personal: boolean
}

function ruleLabel(rule: number): string {
  if (rule >= FULL) return t('permFull')
  return rule === WRITE ? t('permWrite') : t('permRead')
}

/** `#rrggbb` of a colour the desktop client stores as ARGB. */
function cssColor(color: number): string {
  return `#${(color % 0x1000000).toString(16).padStart(6, '0')}`
}

function argb(css: string): number {
  return 0xff000000 + parseInt(css.slice(1), 16)
}

export function AddressBooks(props: { me: User }) {
  const books = useLoader(async () => {
    const personal = await api<{ guid: string }>('GET', '/api/ab/personal')
    const shared = await listAll<AbProfile>('/api/ab/shared/profiles')
    return { personal: personal.guid, shared }
  })
  const [selected, setSelected] = useState('')
  const [dialog, setDialog] = useState<'new' | 'edit' | 'share'>()
  const [actionError, setActionError] = useState('')

  const shared = books.data?.shared ?? []
  const profile = shared.find((b) => b.guid === selected)
  const book: Book | undefined = profile
    ? { ...profile, personal: false }
    : books.data && {
        guid: books.data.personal,
        name: t('myAddressBook'),
        owner: props.me.name,
        note: '',
        rule: FULL,
        personal: true,
      }
  const mine = !!profile && (profile.owner === props.me.name || props.me.is_admin)

  async function removeBook(target: AbProfile) {
    if (!confirm(t('deleteBookConfirm', { name: target.name }))) return
    try {
      await api('DELETE', '/api/ab/shared', [target.guid])
      setActionError('')
      setSelected('')
    } catch (err) {
      setActionError(errorText(err))
    }
    await books.reload()
  }

  return (
    <section>
      <div className="toolbar">
        <h2>{t('addressBooks')}</h2>
        <select
          className="book-select"
          aria-label={t('addressBooks')}
          value={profile ? selected : ''}
          onChange={(e) => setSelected(e.target.value)}
        >
          <option value="">{t('myAddressBook')}</option>
          {shared.map((b) => (
            <option key={b.guid} value={b.guid}>
              {b.owner === props.me.name
                ? b.name
                : t('sharedBookOption', { name: b.name, owner: b.owner })}
            </option>
          ))}
        </select>
        <button type="button" onClick={() => setDialog('new')}>
          {t('newSharedBook')}
        </button>
      </div>
      {(books.error || actionError) && (
        <p className="error" role="alert">
          {books.error || actionError}
        </p>
      )}
      {!books.data && books.loading && <p className="muted">{t('loading')}</p>}
      {profile && (
        <div className="book-bar">
          <span className="badge">{ruleLabel(profile.rule)}</span>
          <span className="muted">
            {t('bookOwner')}: {profile.owner}
          </span>
          {profile.note && <span className="muted">{profile.note}</span>}
          <span className="spacer" />
          {profile.rule >= FULL && (
            <>
              <button type="button" onClick={() => setDialog('share')}>
                {t('sharing')}
              </button>
              <button type="button" onClick={() => setDialog('edit')}>
                {t('edit')}
              </button>
            </>
          )}
          {mine && (
            <button type="button" className="danger" onClick={() => void removeBook(profile)}>
              {t('delete')}
            </button>
          )}
        </div>
      )}
      {book && <Entries key={book.guid} book={book} />}
      {dialog === 'new' && (
        <EditBook
          canTransfer={false}
          onClose={() => setDialog(undefined)}
          onSaved={(guid) => {
            if (guid) setSelected(guid)
            void books.reload()
          }}
        />
      )}
      {dialog === 'edit' && profile && (
        <EditBook
          book={profile}
          canTransfer={mine}
          onClose={() => setDialog(undefined)}
          onSaved={() => void books.reload()}
        />
      )}
      {dialog === 'share' && profile && (
        <Sharing book={profile} admin={props.me.is_admin} onClose={() => setDialog(undefined)} />
      )}
    </section>
  )
}

function Entries(props: { book: Book }) {
  const { book } = props
  const canWrite = book.rule >= WRITE
  const { data, error, loading, reload } = useLoader(async () => {
    const peers = await listAll<AbPeer>(`/api/ab/peers?ab=${book.guid}`)
    const tags = await api<AbTag[]>('GET', `/api/ab/tags/${book.guid}`)
    return { peers, tags }
  })
  const [editing, setEditing] = useState<AbPeer | 'new'>()
  const [managingTags, setManagingTags] = useState(false)
  const [actionError, setActionError] = useState('')

  async function remove(peer: AbPeer) {
    if (!confirm(t('removeEntryConfirm', { id: peer.id }))) return
    try {
      await api('DELETE', `/api/ab/peer/${book.guid}`, [peer.id])
      setActionError('')
    } catch (err) {
      setActionError(errorText(err))
    }
    await reload()
  }

  const peers = data?.peers ?? []
  const tags = data?.tags ?? []
  const colorOf = (name: string) => tags.find((x) => x.name === name)?.color
  return (
    <>
      <div className="toolbar">
        <h3>
          {book.name} <span className="count">{data ? peers.length : ''}</span>
        </h3>
        <button type="button" onClick={() => void reload()} disabled={loading}>
          {t('refresh')}
        </button>
        {canWrite && (
          <>
            <button type="button" onClick={() => setManagingTags(true)}>
              {t('manageTags')}
            </button>
            <button type="button" className="primary" onClick={() => setEditing('new')}>
              {t('addDevice')}
            </button>
          </>
        )}
      </div>
      {(error || actionError) && (
        <p className="error" role="alert">
          {error || actionError}
        </p>
      )}
      {!canWrite && book.rule === READ && <p className="muted">{t('readOnlyBook')}</p>}
      {!data && loading && <p className="muted">{t('loading')}</p>}
      {data && peers.length === 0 && <p className="empty">{t('noEntries')}</p>}
      {peers.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t('id')}</th>
                <th>{t('alias')}</th>
                <th>{t('deviceName')}</th>
                <th>{t('system')}</th>
                <th>{t('tags')}</th>
                {!book.personal && <th>{t('sharedPassword')}</th>}
                <th>{t('note')}</th>
                {canWrite && <th>{t('actions')}</th>}
              </tr>
            </thead>
            <tbody>
              {peers.map((p) => (
                <tr key={p.id}>
                  <td className="mono">{p.id}</td>
                  <td>{p.alias}</td>
                  <td>
                    {p.hostname}
                    {p.username && <span className="muted"> · {p.username}</span>}
                  </td>
                  <td>{p.platform}</td>
                  <td>
                    {p.tags.map((name) => (
                      <TagChip key={name} name={name} color={colorOf(name)} />
                    ))}
                  </td>
                  {!book.personal && (
                    <td>{p.password && <span className="badge">{t('passwordSet')}</span>}</td>
                  )}
                  <td>{p.note}</td>
                  {canWrite && (
                    <td className="row-actions">
                      <button type="button" onClick={() => setEditing(p)}>
                        {t('edit')}
                      </button>
                      <button type="button" className="danger" onClick={() => void remove(p)}>
                        {t('remove')}
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {editing && (
        <EditEntry
          book={book}
          tags={tags}
          peer={editing === 'new' ? undefined : editing}
          onClose={() => {
            setEditing(undefined)
            void reload()
          }}
        />
      )}
      {managingTags && (
        <ManageTags
          book={book}
          tags={tags}
          onChanged={reload}
          onClose={() => setManagingTags(false)}
        />
      )}
    </>
  )
}

function TagChip(props: { name: string; color?: number }) {
  return (
    <span className="chip">
      {props.color !== undefined && (
        <span className="dot" style={{ background: cssColor(props.color) }} />
      )}
      {props.name}
    </span>
  )
}

function EditEntry(props: { book: Book; tags: AbTag[]; peer?: AbPeer; onClose: () => void }) {
  const { book, peer } = props
  const [id, setId] = useState('')
  const [alias, setAlias] = useState(peer?.alias ?? '')
  const [note, setNote] = useState(peer?.note ?? '')
  const [password, setPassword] = useState(peer?.password ?? '')
  const [chosen, setChosen] = useState<string[]>(peer?.tags ?? [])
  const [newTags, setNewTags] = useState('')

  function toggle(name: string) {
    setChosen((old) => (old.includes(name) ? old.filter((x) => x !== name) : [...old, name]))
  }

  async function save() {
    const added = newTags
      .split(/[,，]/)
      .map((x) => x.trim())
      .filter((x) => x && !chosen.includes(x))
    const fields: Record<string, unknown> = { alias, note, tags: [...chosen, ...added] }
    if (!book.personal) fields.password = password
    if (peer) {
      await api('PUT', `/api/ab/peer/update/${book.guid}`, { id: peer.id, ...fields })
    } else {
      await api('POST', `/api/ab/peer/add/${book.guid}`, { id: id.trim(), ...fields })
    }
  }

  // Tags the entry carries that the address book no longer lists stay selectable.
  const names = [...props.tags.map((x) => x.name)]
  for (const name of chosen) if (!names.includes(name)) names.push(name)
  return (
    <FormDialog
      title={peer ? t('editEntry', { id: peer.id }) : t('addDevice')}
      onSubmit={save}
      onClose={props.onClose}
    >
      {!peer && (
        <Field label={t('id')}>
          <input
            value={id}
            onChange={(e) => setId(e.target.value)}
            maxLength={255}
            autoComplete="off"
            required
          />
        </Field>
      )}
      <Field label={t('alias')}>
        <input value={alias} onChange={(e) => setAlias(e.target.value)} maxLength={100} />
      </Field>
      {names.length > 0 && (
        <fieldset className="choices">
          <legend>{t('tags')}</legend>
          {names.map((name) => (
            <label key={name}>
              <input
                type="checkbox"
                checked={chosen.includes(name)}
                onChange={() => toggle(name)}
              />
              {name}
            </label>
          ))}
        </fieldset>
      )}
      <Field label={t('newTags')} hint={t('newTagsHint')}>
        <input value={newTags} onChange={(e) => setNewTags(e.target.value)} />
      </Field>
      {!book.personal && (
        <Field label={t('sharedPassword')} hint={t('sharedPasswordHint')}>
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            maxLength={255}
            autoComplete="new-password"
          />
        </Field>
      )}
      <Field label={t('note')}>
        <input value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} />
      </Field>
    </FormDialog>
  )
}

function ManageTags(props: {
  book: Book
  tags: AbTag[]
  onChanged: () => Promise<void>
  onClose: () => void
}) {
  const { book } = props
  const [name, setName] = useState('')
  const [color, setColor] = useState('#2563eb')
  const [error, setError] = useState('')

  async function act(action: () => Promise<unknown>) {
    try {
      await action()
      setError('')
    } catch (err) {
      setError(errorText(err))
    }
    await props.onChanged()
  }

  function rename(tag: AbTag) {
    const next = prompt(t('renameTagPrompt', { name: tag.name }), tag.name)?.trim()
    if (!next || next === tag.name) return
    void act(() => api('PUT', `/api/ab/tag/rename/${book.guid}`, { old: tag.name, new: next }))
  }

  return (
    <PanelDialog title={t('manageTags')} onClose={props.onClose}>
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      {props.tags.length === 0 && <p className="muted">{t('noTags')}</p>}
      <ul className="rows">
        {props.tags.map((tag) => (
          <li key={tag.name}>
            <input
              type="color"
              aria-label={tag.name}
              value={cssColor(tag.color)}
              onChange={(e) => {
                const value = argb(e.target.value)
                void act(() =>
                  api('PUT', `/api/ab/tag/update/${book.guid}`, { name: tag.name, color: value }),
                )
              }}
            />
            <span className="grow">{tag.name}</span>
            <button type="button" onClick={() => rename(tag)}>
              {t('rename')}
            </button>
            <button
              type="button"
              className="danger"
              onClick={() => {
                if (confirm(t('deleteTagConfirm', { name: tag.name }))) {
                  void act(() => api('DELETE', `/api/ab/tag/${book.guid}`, [tag.name]))
                }
              }}
            >
              {t('delete')}
            </button>
          </li>
        ))}
      </ul>
      <form
        className="inline-form"
        onSubmit={(e) => {
          e.preventDefault()
          const sent = name
          void act(async () => {
            await api('POST', `/api/ab/tag/add/${book.guid}`, {
              name: sent.trim(),
              color: argb(color),
            })
            // Leave alone whatever was typed while the request was on its way.
            setName((now) => (now === sent ? '' : now))
          })
        }}
      >
        <input
          type="color"
          aria-label={t('newTag')}
          value={color}
          onChange={(e) => setColor(e.target.value)}
        />
        <input
          className="grow"
          placeholder={t('newTag')}
          aria-label={t('newTag')}
          value={name}
          onChange={(e) => setName(e.target.value)}
          maxLength={64}
          required
        />
        <button type="submit">{t('add')}</button>
      </form>
    </PanelDialog>
  )
}

function EditBook(props: {
  book?: AbProfile
  canTransfer: boolean
  onClose: () => void
  onSaved: (guid?: string) => void
}) {
  const { book } = props
  const [name, setName] = useState(book?.name ?? '')
  const [note, setNote] = useState(book?.note ?? '')
  const [owner, setOwner] = useState(book?.owner ?? '')

  async function save() {
    if (book) {
      await api('PUT', '/api/ab/shared/update/profile', {
        guid: book.guid,
        name: name.trim(),
        note,
        owner: owner.trim() !== book.owner ? owner.trim() : undefined,
      })
      props.onSaved()
    } else {
      const created = await api<AbProfile>('POST', '/api/ab/shared/add', {
        name: name.trim(),
        note,
      })
      props.onSaved(created.guid)
    }
  }

  return (
    <FormDialog
      title={book ? t('editBook') : t('newSharedBook')}
      onSubmit={save}
      onClose={props.onClose}
    >
      <Field label={t('name')}>
        <input
          value={name}
          onChange={(e) => setName(e.target.value)}
          maxLength={64}
          autoComplete="off"
          required
        />
      </Field>
      <Field label={t('note')}>
        <input value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} />
      </Field>
      {book && props.canTransfer && (
        <Field label={t('bookOwner')}>
          <input
            value={owner}
            onChange={(e) => setOwner(e.target.value)}
            maxLength={64}
            autoComplete="off"
            required
          />
        </Field>
      )}
    </FormDialog>
  )
}

function Sharing(props: { book: AbProfile; admin: boolean; onClose: () => void }) {
  const { book } = props
  const rules = useLoader(() => listAll<AbRule>(`/api/ab/rules?ab=${book.guid}`))
  // Only administrators can list users; everybody else types the name.
  const users = useLoader(() =>
    props.admin ? listAll<User>('/api/users') : Promise.resolve<User[]>([]),
  )
  const [user, setUser] = useState('')
  const [toGroup, setToGroup] = useState(false)
  const [level, setLevel] = useState(READ)
  const [error, setError] = useState('')

  async function act(action: () => Promise<unknown>) {
    try {
      await action()
      setError('')
    } catch (err) {
      setError(errorText(err))
    }
    await rules.reload()
  }

  const levels = [READ, WRITE, FULL]
  return (
    <PanelDialog title={t('sharingOf', { name: book.name })} onClose={props.onClose}>
      <p className="muted">{t('sharingHint')}</p>
      {(error || rules.error) && (
        <p className="error" role="alert">
          {error || rules.error}
        </p>
      )}
      {rules.data?.length === 0 && <p className="muted">{t('noRules')}</p>}
      <ul className="rows">
        {(rules.data ?? []).map((rule) => (
          <li key={rule.guid}>
            <span className="grow">
              {rule.user ?? (rule.group ? t('endUserGroup', { name: rule.group }) : t('everyone'))}
            </span>
            <select
              aria-label={t('permission')}
              value={rule.rule}
              onChange={(e) => {
                const value = Number(e.target.value)
                void act(() => api('PATCH', '/api/ab/rule', { guid: rule.guid, rule: value }))
              }}
            >
              {levels.map((x) => (
                <option key={x} value={x}>
                  {ruleLabel(x)}
                </option>
              ))}
            </select>
            <button
              type="button"
              className="danger"
              onClick={() => void act(() => api('DELETE', '/api/ab/rules', [rule.guid]))}
            >
              {t('remove')}
            </button>
          </li>
        ))}
      </ul>
      <form
        className="inline-form"
        onSubmit={(e) => {
          e.preventDefault()
          const sent = user
          void act(async () => {
            const name = sent.trim() || undefined
            await api('POST', '/api/ab/rule', {
              guid: book.guid,
              user: toGroup ? undefined : name,
              group: toGroup ? name : undefined,
              rule: level,
            })
            // Leave alone whatever was typed while the request was on its way.
            setUser((now) => (now === sent ? '' : now))
          })
        }}
      >
        <select
          aria-label={t('shareTargetKind')}
          value={toGroup ? 'group' : 'user'}
          onChange={(e) => setToGroup(e.target.value === 'group')}
        >
          <option value="user">{t('shareUser')}</option>
          <option value="group">{t('userGroup')}</option>
        </select>
        <input
          className="grow"
          list={toGroup ? undefined : 'share-users'}
          placeholder={t('shareWithUser')}
          aria-label={t('shareWithUser')}
          value={user}
          onChange={(e) => setUser(e.target.value)}
          maxLength={64}
          autoComplete="off"
        />
        <datalist id="share-users">
          {(users.data ?? [])
            .filter((u) => u.name !== book.owner)
            .map((u) => (
              <option key={u.guid} value={u.name} />
            ))}
        </datalist>
        <select
          aria-label={t('permission')}
          value={level}
          onChange={(e) => setLevel(Number(e.target.value))}
        >
          {levels.map((x) => (
            <option key={x} value={x}>
              {ruleLabel(x)}
            </option>
          ))}
        </select>
        <button type="submit">{t('add')}</button>
      </form>
    </PanelDialog>
  )
}
