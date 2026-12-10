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
import { RefreshCwIcon } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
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
  PanelDialog,
  promptDialog,
  Row,
  RowActions,
} from './ui'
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
    if (!(await confirmDialog(t('deleteBookConfirm', { name: target.name })))) return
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
      <PageHeader title={t('addressBooks')}>
        <NativeSelect
          className="max-w-80"
          aria-label={t('addressBooks')}
          value={profile ? selected : ''}
          onChange={(e) => setSelected(e.target.value)}
        >
          <NativeSelectOption value="">{t('myAddressBook')}</NativeSelectOption>
          {shared.map((b) => (
            <NativeSelectOption key={b.guid} value={b.guid}>
              {b.owner === props.me.name
                ? b.name
                : t('sharedBookOption', { name: b.name, owner: b.owner })}
            </NativeSelectOption>
          ))}
        </NativeSelect>
        <Button variant="outline" onClick={() => setDialog('new')}>
          {t('newSharedBook')}
        </Button>
      </PageHeader>
      <ErrorText className="mb-3">{books.error || actionError}</ErrorText>
      {!books.data && books.loading && <Loading />}
      {profile && (
        <Panel>
          <Row className="gap-x-3">
            <Badge variant="secondary">{ruleLabel(profile.rule)}</Badge>
            <span className="text-sm text-muted-foreground">
              {t('bookOwner')}: {profile.owner}
            </span>
            {profile.note && <span className="text-sm text-muted-foreground">{profile.note}</span>}
            <div className="ml-auto flex flex-wrap items-center gap-2">
              {profile.rule >= FULL && (
                <>
                  <Button variant="outline" size="sm" onClick={() => setDialog('share')}>
                    {t('sharing')}
                  </Button>
                  <Button variant="outline" size="sm" onClick={() => setDialog('edit')}>
                    {t('edit')}
                  </Button>
                </>
              )}
              {mine && (
                <Button variant="destructive" size="sm" onClick={() => void removeBook(profile)}>
                  {t('delete')}
                </Button>
              )}
            </div>
          </Row>
        </Panel>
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
    if (!(await confirmDialog(t('removeEntryConfirm', { id: peer.id })))) return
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
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <h3 className="mr-auto text-base font-semibold">
          {book.name}
          <span className="ml-2 font-normal text-muted-foreground">{data ? peers.length : ''}</span>
        </h3>
        <Button variant="outline" onClick={() => void reload()} disabled={loading}>
          <RefreshCwIcon />
          {t('refresh')}
        </Button>
        {canWrite && (
          <>
            <Button variant="outline" onClick={() => setManagingTags(true)}>
              {t('manageTags')}
            </Button>
            <Button onClick={() => setEditing('new')}>{t('addDevice')}</Button>
          </>
        )}
      </div>
      <ErrorText className="mb-3">{error || actionError}</ErrorText>
      {!canWrite && book.rule === READ && <Muted className="mb-3">{t('readOnlyBook')}</Muted>}
      {!data && loading && <Loading />}
      {data && peers.length === 0 && <Empty>{t('noEntries')}</Empty>}
      {peers.length > 0 && (
        <DataTable actions={canWrite}>
          <TableHeader>
            <TableRow>
              <TableHead>{t('id')}</TableHead>
              <TableHead>{t('alias')}</TableHead>
              <TableHead>{t('deviceName')}</TableHead>
              <TableHead>{t('system')}</TableHead>
              <TableHead>{t('tags')}</TableHead>
              {!book.personal && <TableHead>{t('sharedPassword')}</TableHead>}
              <TableHead>{t('note')}</TableHead>
              {canWrite && <TableHead className="text-right">{t('actions')}</TableHead>}
            </TableRow>
          </TableHeader>
          <TableBody>
            {peers.map((p) => (
              <TableRow key={p.id}>
                <TableCell className="font-mono">{p.id}</TableCell>
                <TableCell>{p.alias}</TableCell>
                <TableCell>
                  {p.hostname}
                  {p.username && <span className="text-muted-foreground"> · {p.username}</span>}
                </TableCell>
                <TableCell>{p.platform}</TableCell>
                <TableCell className="max-w-64 min-w-32 whitespace-normal">
                  {p.tags.map((name) => (
                    <TagChip key={name} name={name} color={colorOf(name)} />
                  ))}
                </TableCell>
                {!book.personal && (
                  <TableCell>
                    {p.password && <Badge variant="secondary">{t('passwordSet')}</Badge>}
                  </TableCell>
                )}
                <TableCell className="max-w-64 min-w-32 whitespace-normal">{p.note}</TableCell>
                {canWrite && (
                  <TableCell>
                    <RowActions>
                      <Button variant="outline" size="sm" onClick={() => setEditing(p)}>
                        {t('edit')}
                      </Button>
                      <Button variant="destructive" size="sm" onClick={() => void remove(p)}>
                        {t('remove')}
                      </Button>
                    </RowActions>
                  </TableCell>
                )}
              </TableRow>
            ))}
          </TableBody>
        </DataTable>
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
    <Chip color={props.color !== undefined ? cssColor(props.color) : undefined}>{props.name}</Chip>
  )
}

/** A bordered group of checkboxes or rows under a legend. */

/** A native colour picker, sized like the other controls. */
const colorInput = 'h-8 w-9 shrink-0 cursor-pointer rounded-lg border border-input bg-transparent p-0.5'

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
          <Input
            value={id}
            onChange={(e) => setId(e.target.value)}
            maxLength={255}
            autoComplete="off"
            required
          />
        </Field>
      )}
      <Field label={t('alias')}>
        <Input value={alias} onChange={(e) => setAlias(e.target.value)} maxLength={100} />
      </Field>
      {names.length > 0 && (
        <CheckGroup legend={t('tags')} className="flex flex-wrap gap-x-4 gap-y-2">
          {names.map((name) => (
            <CheckField
              key={name}
              label={name}
              checked={chosen.includes(name)}
              onChange={() => toggle(name)}
            />
          ))}
        </CheckGroup>
      )}
      <Field label={t('newTags')} hint={t('newTagsHint')}>
        <Input value={newTags} onChange={(e) => setNewTags(e.target.value)} />
      </Field>
      {!book.personal && (
        <Field label={t('sharedPassword')} hint={t('sharedPasswordHint')}>
          <Input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            maxLength={255}
            autoComplete="new-password"
          />
        </Field>
      )}
      <Field label={t('note')}>
        <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} />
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

  async function rename(tag: AbTag) {
    const next = (await promptDialog(t('renameTagPrompt', { name: tag.name }), tag.name))?.trim()
    if (!next || next === tag.name) return
    void act(() => api('PUT', `/api/ab/tag/rename/${book.guid}`, { old: tag.name, new: next }))
  }

  return (
    <PanelDialog title={t('manageTags')} onClose={props.onClose}>
      <ErrorText>{error}</ErrorText>
      {props.tags.length === 0 && <Muted>{t('noTags')}</Muted>}
      <ul className="flex flex-col">
        {props.tags.map((tag) => (
          <li key={tag.name} className="flex items-center gap-2 border-b py-1.5">
            <input
              type="color"
              className={colorInput}
              aria-label={tag.name}
              value={cssColor(tag.color)}
              onChange={(e) => {
                const value = argb(e.target.value)
                void act(() =>
                  api('PUT', `/api/ab/tag/update/${book.guid}`, { name: tag.name, color: value }),
                )
              }}
            />
            <span className="min-w-0 flex-1 truncate">{tag.name}</span>
            <Button variant="outline" size="sm" onClick={() => void rename(tag)}>
              {t('rename')}
            </Button>
            <Button
              variant="destructive"
              size="sm"
              onClick={() =>
                void (async () => {
                  if (await confirmDialog(t('deleteTagConfirm', { name: tag.name }))) {
                    void act(() => api('DELETE', `/api/ab/tag/${book.guid}`, [tag.name]))
                  }
                })()
              }
            >
              {t('delete')}
            </Button>
          </li>
        ))}
      </ul>
      <form
        className="flex items-center gap-2"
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
          className={colorInput}
          aria-label={t('newTag')}
          value={color}
          onChange={(e) => setColor(e.target.value)}
        />
        <Input
          className="min-w-0 flex-1"
          placeholder={t('newTag')}
          aria-label={t('newTag')}
          value={name}
          onChange={(e) => setName(e.target.value)}
          maxLength={64}
          required
        />
        <Button type="submit">{t('add')}</Button>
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
        <Input
          value={name}
          onChange={(e) => setName(e.target.value)}
          maxLength={64}
          autoComplete="off"
          required
        />
      </Field>
      <Field label={t('note')}>
        <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} />
      </Field>
      {book && props.canTransfer && (
        <Field label={t('bookOwner')}>
          <Input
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
      <Muted>{t('sharingHint')}</Muted>
      <ErrorText>{error || rules.error}</ErrorText>
      {rules.data?.length === 0 && <Muted>{t('noRules')}</Muted>}
      <ul className="flex flex-col">
        {(rules.data ?? []).map((rule) => (
          <li key={rule.guid} className="flex items-center gap-2 border-b py-1.5">
            <span className="min-w-0 flex-1 truncate">
              {rule.user ?? (rule.group ? t('endUserGroup', { name: rule.group }) : t('everyone'))}
            </span>
            <NativeSelect
              size="sm"
              aria-label={t('permission')}
              value={rule.rule}
              onChange={(e) => {
                const value = Number(e.target.value)
                void act(() => api('PATCH', '/api/ab/rule', { guid: rule.guid, rule: value }))
              }}
            >
              {levels.map((x) => (
                <NativeSelectOption key={x} value={x}>
                  {ruleLabel(x)}
                </NativeSelectOption>
              ))}
            </NativeSelect>
            <Button
              variant="destructive"
              size="sm"
              onClick={() => void act(() => api('DELETE', '/api/ab/rules', [rule.guid]))}
            >
              {t('remove')}
            </Button>
          </li>
        ))}
      </ul>
      <form
        className="flex flex-wrap items-center gap-2"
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
        <NativeSelect
          aria-label={t('shareTargetKind')}
          value={toGroup ? 'group' : 'user'}
          onChange={(e) => setToGroup(e.target.value === 'group')}
        >
          <NativeSelectOption value="user">{t('shareUser')}</NativeSelectOption>
          <NativeSelectOption value="group">{t('userGroup')}</NativeSelectOption>
        </NativeSelect>
        <Input
          className="min-w-40 flex-1"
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
              <NativeSelectOption key={u.guid} value={u.name} />
            ))}
        </datalist>
        <NativeSelect
          aria-label={t('permission')}
          value={level}
          onChange={(e) => setLevel(Number(e.target.value))}
        >
          {levels.map((x) => (
            <NativeSelectOption key={x} value={x}>
              {ruleLabel(x)}
            </NativeSelectOption>
          ))}
        </NativeSelect>
        <Button type="submit">{t('add')}</Button>
      </form>
    </PanelDialog>
  )
}
