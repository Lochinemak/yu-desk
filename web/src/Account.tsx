import { useState } from 'react'
import { api, type ApiToken, type PermissionInfo, type User } from './api'
import { errorText, t } from './i18n'
import { Button } from '@/components/ui/button'
import { FieldLegend, FieldSet } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import {
  CheckField,
  confirmDialog,
  DataTable,
  dateTime,
  ErrorText,
  Field,
  FormDialog,
  Loading,
  Muted,
  Notice,
  PageHeader,
  Panel,
  PanelDialog,
  Row,
  RowActions,
  Section,
  StateBadge,
} from './ui'
import { useLoader } from './useLoader'

interface TfaStatus {
  totp: boolean
  enforced: boolean
  backup_codes: number
  email_verification: boolean
  email: string
  smtp: boolean
}

/** Address book permissions every user may give a token of their own. */
const BOOK_PERMISSIONS: PermissionInfo[] = [
  { id: 0x0901, name: 'address_books.view', role: false },
  { id: 0x0902, name: 'address_books.edit', role: false },
]

/**
 * The signed-in user's own security settings. With `forced`, only setting up two-factor
 * sign-in, which the administrator requires before anything else.
 */
export function Account(props: { me: User; forced?: boolean; onChanged: () => void }) {
  const status = useLoader(() => api<TfaStatus>('GET', '/api/user/tfa'))
  const [error, setError] = useState('')
  const [dialog, setDialog] = useState<'setup' | 'disable' | 'codes'>()
  const [codes, setCodes] = useState<string[]>()

  async function act(run: () => Promise<unknown>) {
    try {
      await run()
      setError('')
    } catch (err) {
      setError(errorText(err))
    }
    await status.reload()
    props.onChanged()
  }

  const s = status.data
  return (
    <section>
      <PageHeader title={props.forced ? t('tfaRequiredTitle') : t('security')} />
      {props.forced && <Notice>{t('tfaRequiredText')}</Notice>}
      <ErrorText className="mb-3">{status.error || error}</ErrorText>
      {!s && status.loading && <Loading />}
      {s && (
        <Panel title={t('tfaApp')}>
          <Muted>{t('tfaAppIntro')}</Muted>
          {s.totp ? (
            <>
              <p className="text-sm">
                <StateBadge on>{t('tfaOn')}</StateBadge>{' '}
                {t('backupCodesLeft', { n: String(s.backup_codes) })}
              </p>
              <Row>
                <Button variant="outline" onClick={() => setDialog('codes')}>
                  {t('newBackupCodes')}
                </Button>
                <Button
                  variant="destructive"
                  disabled={s.enforced}
                  title={s.enforced ? t('tfaEnforcedHint') : undefined}
                  onClick={() => setDialog('disable')}
                >
                  {t('tfaTurnOff')}
                </Button>
              </Row>
            </>
          ) : (
            <Button className="self-start" onClick={() => setDialog('setup')}>
              {t('tfaSetUp')}
            </Button>
          )}
        </Panel>
      )}
      {s && !props.forced && (
        <Panel title={t('emailCodes')}>
          <CheckField
            label={t('emailCodesOn')}
            checked={s.email_verification}
            disabled={!s.email_verification && (!s.email || !s.smtp)}
            onChange={(enabled) => {
              void act(() => api('PUT', '/api/user/tfa/email', { enabled }))
            }}
            hint={!s.email ? t('emailCodesNoEmail') : !s.smtp ? t('emailCodesNoSmtp') : t('emailCodesHint')}
          />
        </Panel>
      )}
      {!props.forced && <Tokens me={props.me} />}

      {dialog === 'setup' && (
        <SetUpApp
          onClose={() => setDialog(undefined)}
          onDone={(list) => {
            setCodes(list)
            void status.reload()
            props.onChanged()
          }}
        />
      )}
      {dialog === 'disable' && (
        <CodeDialog
          title={t('tfaTurnOff')}
          submitLabel={t('tfaTurnOff')}
          onClose={() => setDialog(undefined)}
          onSubmit={async (code) => {
            await api('POST', '/api/user/tfa/totp/disable', { code })
            await status.reload()
            props.onChanged()
          }}
        />
      )}
      {dialog === 'codes' && (
        <CodeDialog
          title={t('newBackupCodes')}
          onClose={() => setDialog(undefined)}
          onSubmit={async (code) => {
            const res = await api<{ backup_codes: string[] }>('POST', '/api/user/tfa/backup-codes', {
              code,
            })
            setCodes(res.backup_codes)
            await status.reload()
          }}
        />
      )}
      {codes && <BackupCodes codes={codes} onClose={() => setCodes(undefined)} />}
    </section>
  )
}

function SetUpApp(props: { onClose: () => void; onDone: (codes: string[]) => void }) {
  const setup = useLoader(() =>
    api<{ secret: string; url: string; qr: string }>('POST', '/api/user/tfa/totp/setup', {}),
  )
  const [code, setCode] = useState('')

  async function enable() {
    const res = await api<{ backup_codes: string[] }>('POST', '/api/user/tfa/totp/enable', {
      code: code.trim(),
    })
    props.onDone(res.backup_codes)
  }

  const s = setup.data
  return (
    <FormDialog title={t('tfaSetUp')} submitLabel={t('tfaTurnOn')} onSubmit={enable} onClose={props.onClose}>
      <ErrorText>{setup.error}</ErrorText>
      {s && (
        <>
          <Muted>{t('tfaScan')}</Muted>
          {s.qr && (
            <img
              className="mx-auto block bg-white"
              alt={s.url}
              width="200"
              height="200"
              src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(s.qr)}`}
            />
          )}
          <Field label={t('tfaSecret')}>
            <Input className="font-mono" value={s.secret} readOnly onFocus={(e) => e.target.select()} />
          </Field>
          <Field label={t('verificationCode')} hint={t('tfaEnterFirst')}>
            <Input
              value={code}
              onChange={(e) => setCode(e.target.value)}
              inputMode="numeric"
              autoComplete="one-time-code"
              pattern="[0-9]{6}"
              required
            />
          </Field>
        </>
      )}
    </FormDialog>
  )
}

function CodeDialog(props: {
  title: string
  submitLabel?: string
  onClose: () => void
  onSubmit: (code: string) => Promise<void>
}) {
  const [code, setCode] = useState('')
  return (
    <FormDialog
      title={props.title}
      submitLabel={props.submitLabel}
      onSubmit={() => props.onSubmit(code.trim())}
      onClose={props.onClose}
    >
      <Field label={t('verificationCode')} hint={t('appOrBackupCode')}>
        <Input value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" required />
      </Field>
    </FormDialog>
  )
}

function BackupCodes(props: { codes: string[]; onClose: () => void }) {
  return (
    <PanelDialog title={t('backupCodes')} onClose={props.onClose}>
      <Muted>{t('backupCodesText')}</Muted>
      <Codes>{props.codes.join('\n')}</Codes>
    </PanelDialog>
  )
}

/** Secrets shown once, selected whole with a click. */
function Codes(props: { children: string }) {
  return (
    <pre className="rounded-md bg-muted px-3 py-2.5 font-mono text-sm leading-relaxed break-all whitespace-pre-wrap select-all">
      {props.children}
    </pre>
  )
}

function date(ts: number | null): string {
  return ts ? dateTime(new Date(ts * 1000)) : '—'
}

function Tokens(props: { me: User }) {
  const { data, error, reload } = useLoader(() =>
    api<{ total: number; data: ApiToken[] }>('GET', '/api/tokens'),
  )
  const [creating, setCreating] = useState(false)
  const [created, setCreated] = useState<string>()
  const [actionError, setActionError] = useState('')

  const tokens = data?.data ?? []
  return (
    <Section
      title={t('apiTokens')}
      actions={
        <Button variant="outline" onClick={() => setCreating(true)}>
          {t('newToken')}
        </Button>
      }
    >
      <Muted className="mb-3">{t('apiTokensHint')}</Muted>
      <ErrorText className="mb-3">{error || actionError}</ErrorText>
      {tokens.length > 0 && (
        <DataTable actions>
          <TableHeader>
            <TableRow>
              <TableHead>{t('name')}</TableHead>
              {props.me.is_admin && <TableHead>{t('owner')}</TableHead>}
              <TableHead>{t('permissions')}</TableHead>
              <TableHead>{t('expires')}</TableHead>
              <TableHead>{t('lastUsed')}</TableHead>
              <TableHead className="text-right">{t('actions')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {tokens.map((tk) => (
              <TableRow key={tk.guid}>
                <TableCell>{tk.name}</TableCell>
                {props.me.is_admin && <TableCell>{tk.user_name}</TableCell>}
                <TableCell className="max-w-64 min-w-32 text-xs whitespace-normal">
                  {tk.permissions.map(permName).join(', ')}
                </TableCell>
                <TableCell>{tk.expires_at ? date(tk.expires_at) : t('never')}</TableCell>
                <TableCell>{date(tk.last_used_at)}</TableCell>
                <TableCell>
                  <RowActions>
                    <Button
                      variant="destructive"
                      size="sm"
                      onClick={() =>
                        void (async () => {
                          if (!(await confirmDialog(t('deleteNamedConfirm', { name: tk.name })))) return
                          void api('DELETE', `/api/tokens/${tk.guid}`).then(
                            () => setActionError(''),
                            (err) => setActionError(errorText(err)),
                          ).finally(() => void reload())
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
      {creating && (
        <NewToken
          me={props.me}
          onClose={() => setCreating(false)}
          onCreated={(token) => {
            setCreated(token)
            void reload()
          }}
        />
      )}
      {created && (
        <PanelDialog title={t('tokenCreated')} onClose={() => setCreated(undefined)}>
          <Muted>{t('tokenCreatedText')}</Muted>
          <Codes>{created}</Codes>
        </PanelDialog>
      )}
    </Section>
  )
}

let catalog: PermissionInfo[] = []

function permName(id: number): string {
  return catalog.find((p) => p.id === id)?.name ??
    BOOK_PERMISSIONS.find((p) => p.id === id)?.name ??
    `0x${id.toString(16).padStart(4, '0')}`
}

function NewToken(props: { me: User; onClose: () => void; onCreated: (token: string) => void }) {
  const perms = useLoader(async () => {
    try {
      catalog = await api<PermissionInfo[]>('GET', '/api/permissions')
    } catch {
      catalog = []
    }
    // Full administrators may give a token anything, including the token-only permissions.
    if (props.me.is_admin && catalog.length) return catalog
    const mine = catalog.filter((p) => (props.me.permissions ?? []).includes(p.id))
    return [...mine, ...BOOK_PERMISSIONS]
  })
  const [name, setName] = useState('')
  const [days, setDays] = useState('90')
  const [chosen, setChosen] = useState<number[]>([])

  async function save() {
    const res = await api<ApiToken>('POST', '/api/tokens', {
      name: name.trim(),
      permissions: chosen,
      expires_days: days ? Number(days) : null,
    })
    props.onCreated(res.token ?? '')
  }

  return (
    <FormDialog title={t('newToken')} onSubmit={save} onClose={props.onClose}>
      <Field label={t('name')}>
        <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={64} required />
      </Field>
      <Field label={t('expiresDays')} hint={t('expiresDaysHint')}>
        <Input
          type="number"
          min={1}
          max={3650}
          value={days}
          onChange={(e) => setDays(e.target.value)}
          className="w-24"
        />
      </Field>
      <FieldSet className="gap-2">
        <FieldLegend variant="label">{t('permissions')}</FieldLegend>
        {(perms.data ?? []).map((p) => (
          <CheckField
            key={p.id}
            checked={chosen.includes(p.id)}
            onChange={(checked) =>
              setChosen(checked ? [...chosen, p.id] : chosen.filter((x) => x !== p.id))
            }
            label={<code className="font-mono text-xs">{p.name}</code>}
          />
        ))}
      </FieldSet>
    </FormDialog>
  )
}
