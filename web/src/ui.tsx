import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { errorText, t } from './i18n'

/** A dialog with a form: Save runs `onSubmit` and closes when it succeeds. */
export function FormDialog(props: {
  title: string
  submitLabel?: string
  onSubmit: () => Promise<void>
  onClose: () => void
  children: ReactNode
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    const dialog = ref.current
    dialog?.showModal()
    return () => dialog?.close()
  }, [])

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
    <dialog ref={ref} onCancel={props.onClose} onClose={props.onClose}>
      <form onSubmit={submit}>
        <h2>{props.title}</h2>
        {props.children}
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        <div className="dialog-actions">
          <button type="button" onClick={props.onClose} disabled={busy}>
            {t('cancel')}
          </button>
          <button type="submit" className="primary" disabled={busy}>
            {props.submitLabel ?? t('save')}
          </button>
        </div>
      </form>
    </dialog>
  )
}

export function Field(props: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="field">
      <span>{props.label}</span>
      {props.children}
      {props.hint && <small>{props.hint}</small>}
    </label>
  )
}

/** A dialog whose contents act on their own; it only needs a way out. */
export function PanelDialog(props: { title: string; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null)

  useEffect(() => {
    const dialog = ref.current
    dialog?.showModal()
    return () => dialog?.close()
  }, [])

  return (
    <dialog ref={ref} className="panel" onCancel={props.onClose} onClose={props.onClose}>
      <h2>{props.title}</h2>
      {props.children}
      <div className="dialog-actions">
        <button type="button" onClick={props.onClose}>
          {t('close')}
        </button>
      </div>
    </dialog>
  )
}
