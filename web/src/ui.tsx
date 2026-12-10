import {
  Children,
  useLayoutEffect,
  useRef,
  useState,
  useSyncExternalStore,
  type FormEvent,
  type ReactNode,
} from 'react'
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { cn } from '@/lib/utils'
import { EllipsisIcon } from 'lucide-react'
import { errorText, t } from './i18n'

/** Local date and time; in a narrow table it breaks after the date, never inside the time. */
export function dateTime(d: Date): string {
  return d.toLocaleString().replace(/ (AM|PM)$/i, ' $1')
}

/* Page layout */

/** A page's title, an optional count beside it, and its actions on the right. */
export function PageHeader(props: { title: string; count?: number | string; children?: ReactNode }) {
  return (
    <div className="mb-4 flex flex-wrap items-center gap-2">
      <h2 className="mr-auto text-lg font-semibold">
        {props.title}
        {props.count !== undefined && props.count !== '' && (
          <span className="ml-2 font-normal text-muted-foreground">{props.count}</span>
        )}
      </h2>
      {props.children}
    </div>
  )
}

/** A part of a page under its own heading, with actions on the right. */
export function Section(props: {
  title: string
  count?: number | string
  actions?: ReactNode
  className?: string
  children: ReactNode
}) {
  return (
    <section className={cn('mt-8 first:mt-0', props.className)}>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <h3 className="mr-auto text-base font-semibold">
          {props.title}
          {props.count !== undefined && props.count !== '' && (
            <span className="ml-2 font-normal text-muted-foreground">{props.count}</span>
          )}
        </h3>
        {props.actions}
      </div>
      {props.children}
    </section>
  )
}

/** A bordered box of settings or explanations. */
export function Panel(props: { title?: string; className?: string; children: ReactNode }) {
  return (
    <div
      className={cn(
        'mb-6 rounded-xl bg-card p-4 text-card-foreground ring-1 ring-foreground/10',
        props.className,
      )}
    >
      {props.title && <h3 className="mb-3 text-base font-semibold">{props.title}</h3>}
      <div className="flex flex-col gap-4">{props.children}</div>
    </div>
  )
}

/** Buttons or inputs in a row, wrapping when narrow. */
export function Row(props: { className?: string; children: ReactNode }) {
  return <div className={cn('flex flex-wrap items-center gap-2', props.className)}>{props.children}</div>
}

export function ErrorText(props: { children: ReactNode; className?: string }) {
  if (!props.children) return null
  return (
    <p role="alert" className={cn('text-sm text-destructive', props.className)}>
      {props.children}
    </p>
  )
}

/** Something that went well, or worth knowing, above the page. */
export function Notice(props: { children: ReactNode; className?: string }) {
  return (
    <Alert role="status" className={cn('mb-4', props.className)}>
      <AlertDescription>{props.children}</AlertDescription>
    </Alert>
  )
}

export function Muted(props: { children: ReactNode; className?: string }) {
  return <p className={cn('text-sm text-muted-foreground', props.className)}>{props.children}</p>
}

/** What a list shows when it has nothing in it. */
export function Empty(props: { children: ReactNode }) {
  return (
    <p className="rounded-xl border border-dashed bg-card px-5 py-10 text-center text-muted-foreground">
      {props.children}
    </p>
  )
}

export function Loading() {
  return <p className="text-sm text-muted-foreground">{t('loading')}</p>
}

/** On (green) or off (grey), such as online or offline. */
export function StateBadge(props: { on: boolean; children: ReactNode }) {
  return (
    <Badge
      variant="secondary"
      className={
        props.on
          ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300'
          : 'text-muted-foreground'
      }
    >
      {props.children}
    </Badge>
  )
}

/** Something that is wrong or off, such as a disabled account. */
export function WarnBadge(props: { children: ReactNode }) {
  return <Badge variant="destructive">{props.children}</Badge>
}

/** A small named thing in a list, such as a group a rule names. */
export function Chip(props: { children: ReactNode; color?: string }) {
  return (
    <Badge variant="outline" className="mr-1 font-normal">
      {props.color && (
        <span className="size-2 rounded-full" style={{ background: props.color }} aria-hidden />
      )}
      {props.children}
    </Badge>
  )
}

/* Tables */

/**
 * A table that scrolls sideways when it does not fit, keeping its first column (what each
 * row is) and, with `actions`, its last column (what can be done to it) in view. Fill it
 * with the TableHeader, TableBody, TableRow, TableHead and TableCell of
 * `@/components/ui/table`.
 */
export function DataTable(props: { actions?: boolean; className?: string; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null)

  // Marks the sides with something scrolled under the frozen columns, for their shadows.
  useLayoutEffect(() => {
    const box = ref.current
    if (!box) return
    const update = () => {
      const max = box.scrollWidth - box.clientWidth
      box.toggleAttribute('data-scrolled-start', box.scrollLeft > 1)
      box.toggleAttribute('data-scrolled-end', box.scrollLeft < max - 1)
    }
    update()
    box.addEventListener('scroll', update, { passive: true })
    const observer = new ResizeObserver(update)
    observer.observe(box)
    if (box.firstElementChild) observer.observe(box.firstElementChild)
    return () => {
      box.removeEventListener('scroll', update)
      observer.disconnect()
    }
  }, [])

  return (
    <div
      ref={ref}
      data-actions={props.actions ? '' : undefined}
      className={cn(
        'data-table relative w-full overflow-x-auto rounded-xl bg-card ring-1 ring-foreground/10',
        props.className,
      )}
    >
      <table className="w-full caption-bottom text-sm">{props.children}</table>
    </div>
  )
}

/** The buttons in a row's actions cell. */
export function RowActions(props: { children: ReactNode }) {
  return <div className="flex items-center justify-end gap-1.5">{props.children}</div>
}

/** The less common actions of a row, behind a ⋯ button; nothing shows when it is empty. */
export function RowMenu(props: { children: ReactNode }) {
  if (Children.toArray(props.children).length === 0) return null
  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        render={<Button variant="outline" size="icon-sm" aria-label={t('moreActions')} />}
      >
        <EllipsisIcon />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-auto min-w-40">
        {props.children}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

export function RowMenuItem(props: { onClick: () => void; danger?: boolean; children: ReactNode }) {
  return (
    <DropdownMenuItem variant={props.danger ? 'destructive' : 'default'} onClick={props.onClick}>
      {props.children}
    </DropdownMenuItem>
  )
}

/* Forms */

/** A labelled control, with an optional hint below it. */
export function Field(props: { label: string; hint?: ReactNode; className?: string; children: ReactNode }) {
  return (
    <label className={cn('flex flex-col gap-1.5', props.className)}>
      <span className="text-sm font-medium">{props.label}</span>
      {props.children}
      {props.hint && <span className="text-xs text-muted-foreground">{props.hint}</span>}
    </label>
  )
}

/** A checkbox with its label to the right, and an optional hint below. */
export function CheckField(props: {
  label: ReactNode
  checked: boolean
  onChange: (checked: boolean) => void
  disabled?: boolean
  hint?: ReactNode
  className?: string
}) {
  return (
    <label className={cn('flex items-start gap-2 text-sm', props.className)}>
      <Checkbox
        className="mt-0.5"
        checked={props.checked}
        onCheckedChange={(checked) => props.onChange(checked)}
        disabled={props.disabled}
      />
      <span className="flex flex-col gap-0.5">
        <span>{props.label}</span>
        {props.hint && <span className="text-xs text-muted-foreground">{props.hint}</span>}
      </span>
    </label>
  )
}

/** A bordered group of checkboxes (or other controls) under a legend. */
export function CheckGroup(props: { legend: string; className?: string; children: ReactNode }) {
  return (
    <fieldset className={cn('rounded-lg border px-3 pt-1 pb-3', props.className)}>
      <legend className="px-1 text-sm font-medium">{props.legend}</legend>
      {props.children}
    </fieldset>
  )
}

/** Fields side by side, as many as fit. */
export function FieldGrid(props: { children: ReactNode; className?: string }) {
  return (
    <div className={cn('grid grid-cols-[repeat(auto-fit,minmax(220px,1fr))] gap-4', props.className)}>
      {props.children}
    </div>
  )
}

/* Dialogs */

/** A dialog with a form: Save runs `onSubmit` and closes when it succeeds. */
export function FormDialog(props: {
  title: string
  description?: ReactNode
  submitLabel?: string
  wide?: boolean
  onSubmit: () => Promise<void>
  onClose: () => void
  children: ReactNode
}) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      await props.onSubmit()
      props.onClose()
    } catch (err) {
      setError(errorText(err))
      setBusy(false)
    }
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !busy && props.onClose()}>
      <DialogContent className={props.wide ? 'sm:max-w-xl' : 'sm:max-w-md'}>
        <form onSubmit={submit} className="flex flex-col gap-4">
          <DialogHeader>
            <DialogTitle>{props.title}</DialogTitle>
            {props.description && <DialogDescription>{props.description}</DialogDescription>}
          </DialogHeader>
          <div className="flex max-h-[65vh] flex-col gap-4 overflow-y-auto px-0.5 py-0.5">
            {props.children}
          </div>
          <ErrorText>{error}</ErrorText>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={props.onClose} disabled={busy}>
              {t('cancel')}
            </Button>
            <Button type="submit" disabled={busy}>
              {props.submitLabel ?? t('save')}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

/** A dialog whose contents act on their own; it only needs a way out. */
export function PanelDialog(props: { title: string; onClose: () => void; children: ReactNode }) {
  return (
    <Dialog open onOpenChange={(open) => !open && props.onClose()}>
      <DialogContent className="sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>{props.title}</DialogTitle>
        </DialogHeader>
        <div className="flex max-h-[70vh] flex-col gap-4 overflow-y-auto px-0.5 py-0.5">
          {props.children}
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={props.onClose}>
            {t('close')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/* Questions, in place of the browser's confirm() and prompt() */

type Ask = {
  message: string
  danger: boolean
  /** Asks for text, starting from this, when set. */
  value?: string
  answer: (result: string | null) => void
}
// The last question stays after it is answered, so its text holds while the dialog fades.
let ask: { open: boolean; current: Ask | null } = { open: false, current: null }
const askListeners = new Set<() => void>()

function put(next: Ask) {
  ask.current?.answer(null)
  ask = { open: true, current: next }
  askListeners.forEach((f) => f())
}

function answered(current: Ask) {
  if (ask.current !== current || !ask.open) return
  ask = { open: false, current }
  askListeners.forEach((f) => f())
}

/**
 * Asks before something that cannot be undone; resolves true when confirmed. Shown by the
 * `AskHost` the app renders once. `danger` (the default) marks it destructive.
 */
export function confirmDialog(message: string, opts?: { danger?: boolean }): Promise<boolean> {
  return new Promise((resolve) => {
    const current: Ask = {
      message,
      danger: opts?.danger ?? true,
      answer: (result) => {
        answered(current)
        resolve(result !== null)
      },
    }
    put(current)
  })
}

/** Asks for a line of text, starting from `value`; resolves null when cancelled. */
export function promptDialog(message: string, value = ''): Promise<string | null> {
  return new Promise((resolve) => {
    const current: Ask = {
      message,
      danger: false,
      value,
      answer: (result) => {
        answered(current)
        resolve(result)
      },
    }
    put(current)
  })
}

export function AskHost() {
  const state = useSyncExternalStore(
    (onChange) => {
      askListeners.add(onChange)
      return () => askListeners.delete(onChange)
    },
    () => ask,
  )
  const current = state.current
  return (
    <AlertDialog open={state.open} onOpenChange={(open) => !open && current?.answer(null)}>
      <AlertDialogContent>
        {current && <AskForm key={current.message + (current.value ?? '')} ask={current} />}
      </AlertDialogContent>
    </AlertDialog>
  )
}

function AskForm(props: { ask: Ask }) {
  const { ask: a } = props
  const [text, setText] = useState(a.value ?? '')
  const typing = a.value !== undefined
  return (
    <form
      className="contents"
      onSubmit={(e) => {
        e.preventDefault()
        a.answer(typing ? text : '')
      }}
    >
      <AlertDialogHeader>
        <AlertDialogTitle>{typing ? a.message : t('confirmTitle')}</AlertDialogTitle>
        {!typing && (
          <AlertDialogDescription className="whitespace-pre-line">{a.message}</AlertDialogDescription>
        )}
      </AlertDialogHeader>
      {typing && <Input autoFocus value={text} onChange={(e) => setText(e.target.value)} />}
      <AlertDialogFooter>
        <AlertDialogCancel type="button" onClick={() => a.answer(null)}>
          {t('cancel')}
        </AlertDialogCancel>
        <AlertDialogAction type="submit" variant={a.danger ? 'destructive' : 'default'}>
          {typing ? t('save') : t('confirm')}
        </AlertDialogAction>
      </AlertDialogFooter>
    </form>
  )
}
