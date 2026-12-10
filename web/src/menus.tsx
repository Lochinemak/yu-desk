import { ChevronDownIcon, KeyRoundIcon, LanguagesIcon, LogOutIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { languages, setLang, t, useLang, type Lang } from './i18n'

/** Picks the language from a list, each named in itself. */
export function LanguageMenu() {
  const lang = useLang()
  const current = languages.find(([code]) => code === lang)?.[1] ?? lang
  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        render={<Button variant="ghost" size="sm" aria-label={t('language')} />}
      >
        <LanguagesIcon />
        {current}
        <ChevronDownIcon className="text-muted-foreground" />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-36">
        <DropdownMenuGroup>
          <DropdownMenuLabel>{t('language')}</DropdownMenuLabel>
          <DropdownMenuRadioGroup value={lang} onValueChange={(v) => setLang(v as Lang)}>
            {languages.map(([code, name]) => (
              <DropdownMenuRadioItem key={code} value={code}>
                {name}
              </DropdownMenuRadioItem>
            ))}
          </DropdownMenuRadioGroup>
        </DropdownMenuGroup>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

/** The signed-in user's name, opening what concerns their own account. */
export function UserMenu(props: {
  name: string
  detail?: string
  onChangePassword?: () => void
  onSignOut: () => void
}) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        render={<Button variant="ghost" size="sm" aria-label={t('userMenu')} />}
      >
        <span className="flex size-6 items-center justify-center rounded-full bg-primary/10 text-xs font-semibold text-primary uppercase">
          {props.name.slice(0, 1)}
        </span>
        <span className="max-w-40 truncate">{props.name}</span>
        <ChevronDownIcon className="text-muted-foreground" />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-48">
        <DropdownMenuGroup>
          <DropdownMenuLabel className="truncate">
            {props.name}
            {props.detail && (
              <span className="block truncate text-xs font-normal">{props.detail}</span>
            )}
          </DropdownMenuLabel>
        </DropdownMenuGroup>
        <DropdownMenuSeparator />
        {props.onChangePassword && (
          <DropdownMenuItem onClick={props.onChangePassword}>
            <KeyRoundIcon />
            {t('changePassword')}
          </DropdownMenuItem>
        )}
        <DropdownMenuItem variant="destructive" onClick={props.onSignOut}>
          <LogOutIcon />
          {t('signOut')}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
