import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import {
  api,
  login,
  loginOptions,
  loginWithCode,
  startSingleSignOn,
  type SecondStep,
  type User,
} from './api'
import { errorText, t } from './i18n'
import { LanguageMenu } from './menus'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Separator } from '@/components/ui/separator'
import { ErrorText, Field } from './ui'

/** The page a signed-out visitor sees: a card in the middle, the language in the corner. */
export function SignedOutPage(props: { children: ReactNode }) {
  return (
    <main className="relative flex min-h-svh flex-col items-center justify-center gap-4 bg-background p-6">
      <div className="absolute top-4 right-4">
        <LanguageMenu />
      </div>
      {props.children}
    </main>
  )
}

/** The logo and name atop the card. */
export function CardLogo(props: { children: ReactNode }) {
  return (
    <CardTitle>
      <h1 className="flex items-center gap-2.5 text-xl font-semibold">
        <img src="/favicon.svg" alt="" width="28" height="28" />
        {props.children}
      </h1>
    </CardTitle>
  )
}

export function Login(props: { onSignedIn: (user: User) => void; initialError: string }) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState(props.initialError)
  const [busy, setBusy] = useState(false)
  const [providers, setProviders] = useState<string[]>([])
  const [setupShared, setSetupShared] = useState(false)
  const [step, setStep] = useState<SecondStep>()
  const [code, setCode] = useState('')

  useEffect(() => {
    loginOptions().then(setProviders, () => setProviders([]))
    api('GET', '/api/client-config/public').then(
      () => setSetupShared(true),
      () => setSetupShared(false),
    )
  }, [])

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      if (step) {
        props.onSignedIn(await loginWithCode(step, code.trim()))
        return
      }
      const res = await login(username.trim(), password)
      if ('secret' in res) {
        setStep(res)
        setCode('')
        setBusy(false)
        return
      }
      props.onSignedIn(res)
    } catch (err) {
      setError(errorText(err))
      setBusy(false)
    }
  }

  if (step) {
    const app = step.kind === 'tfa_check'
    return (
      <SignedOutPage>
        <Card className="w-full max-w-sm">
          <CardHeader>
            <CardLogo>{t('verificationCode')}</CardLogo>
            <CardDescription>
              {app ? t('enterAppCode') : t('enterEmailCode', { email: step.email })}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form className="flex flex-col gap-4" onSubmit={submit}>
              <Field label={t('verificationCode')} hint={app ? t('backupCodeHint') : undefined}>
                <Input
                  value={code}
                  onChange={(e) => setCode(e.target.value)}
                  autoComplete="one-time-code"
                  inputMode={app ? 'text' : 'numeric'}
                  autoFocus
                  required
                />
              </Field>
              <ErrorText>{error}</ErrorText>
              <Button type="submit" className="w-full" disabled={busy}>
                {t('verify')}
              </Button>
              <Button
                type="button"
                variant="link"
                className="self-center"
                onClick={() => {
                  setStep(undefined)
                  setError('')
                }}
              >
                {t('back')}
              </Button>
            </form>
          </CardContent>
        </Card>
      </SignedOutPage>
    )
  }

  async function singleSignOn(name: string) {
    setBusy(true)
    setError('')
    try {
      await startSingleSignOn(name)
    } catch (err) {
      setError(errorText(err))
      setBusy(false)
    }
  }

  return (
    <SignedOutPage>
      <Card className="w-full max-w-sm">
        <CardHeader>
          <CardLogo>yu-desk</CardLogo>
        </CardHeader>
        <CardContent>
          <form className="flex flex-col gap-4" onSubmit={submit}>
            {providers.map((name) => (
              <Button
                key={name}
                type="button"
                className="w-full"
                disabled={busy}
                onClick={() => singleSignOn(name)}
              >
                {t('signInWith', { name })}
              </Button>
            ))}
            {providers.length > 0 && (
              <div className="flex items-center gap-3 text-sm text-muted-foreground">
                <Separator className="flex-1" />
                {t('or')}
                <Separator className="flex-1" />
              </div>
            )}
            <Field label={t('username')}>
              <Input
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                autoComplete="username"
                autoFocus={providers.length === 0}
                required
              />
            </Field>
            <Field label={t('password')}>
              <Input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password"
                required
              />
            </Field>
            <ErrorText>{error}</ErrorText>
            <Button
              type="submit"
              variant={providers.length > 0 ? 'outline' : 'default'}
              className="w-full"
              disabled={busy}
            >
              {t('signIn')}
            </Button>
          </form>
        </CardContent>
      </Card>
      {setupShared && (
        <a className="text-sm text-primary hover:underline" href="?setup">
          {t('setupLink')}
        </a>
      )}
    </SignedOutPage>
  )
}
