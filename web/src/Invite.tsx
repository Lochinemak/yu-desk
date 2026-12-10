import { useState, type FormEvent } from 'react'
import { api } from './api'
import { errorText, t } from './i18n'
import { CardLogo, SignedOutPage } from './Login'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { ErrorText, Field, Loading, Muted, Notice } from './ui'
import { useLoader } from './useLoader'

/** Where the link in an invitation email leads: the new user chooses a password. */
export function Invite(props: { token: string }) {
  const invite = useLoader(() =>
    api<{ name: string; email: string }>('GET', `/api/invite?token=${encodeURIComponent(props.token)}`),
  )
  const [password, setPassword] = useState('')
  const [repeat, setRepeat] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [done, setDone] = useState(false)

  async function submit(e: FormEvent) {
    e.preventDefault()
    if (password !== repeat) {
      setError(t('passwordsDiffer'))
      return
    }
    setBusy(true)
    setError('')
    try {
      await api('POST', '/api/invite', { token: props.token, password })
      setDone(true)
    } catch (err) {
      setError(errorText(err))
    }
    setBusy(false)
  }

  const toConsole = () => location.assign(location.pathname)
  return (
    <SignedOutPage>
      <Card className="w-full max-w-sm">
        <CardHeader>
          <CardLogo>yu-desk</CardLogo>
        </CardHeader>
        <CardContent>
          <form className="flex flex-col gap-4" onSubmit={submit}>
            {invite.loading && !invite.data && <Loading />}
            {invite.error && (
              <>
                <ErrorText>{invite.error}</ErrorText>
                <Button type="button" variant="outline" className="w-full" onClick={toConsole}>
                  {t('toSignIn')}
                </Button>
              </>
            )}
            {invite.data && done && (
              <>
                <Notice className="mb-0">{t('inviteDone', { name: invite.data.name })}</Notice>
                <Button type="button" className="w-full" onClick={toConsole}>
                  {t('toSignIn')}
                </Button>
              </>
            )}
            {invite.data && !done && (
              <>
                <Muted>{t('inviteWelcome', { name: invite.data.name })}</Muted>
                <Field label={t('newPassword')} hint={t('passwordHint')}>
                  <Input
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    autoComplete="new-password"
                    minLength={8}
                    required
                  />
                </Field>
                <Field label={t('repeatPassword')}>
                  <Input
                    type="password"
                    value={repeat}
                    onChange={(e) => setRepeat(e.target.value)}
                    autoComplete="new-password"
                    required
                  />
                </Field>
                <ErrorText>{error}</ErrorText>
                <Button type="submit" className="w-full" disabled={busy}>
                  {t('setPassword')}
                </Button>
              </>
            )}
          </form>
        </CardContent>
      </Card>
    </SignedOutPage>
  )
}
