import { useCallback, useEffect, useRef, useState } from 'react'
import { errorText } from './i18n'

/** Loads data on mount and again whenever `reload` is called. */
export function useLoader<T>(load: () => Promise<T>) {
  const [state, setState] = useState<{ data?: T; error: string; loading: boolean }>({
    error: '',
    loading: true,
  })
  // Always call the latest `load` without making `reload` change identity.
  const loadRef = useRef(load)
  useEffect(() => {
    loadRef.current = load
  })

  const reload = useCallback(async () => {
    setState((s) => ({ ...s, loading: true }))
    try {
      const data = await loadRef.current()
      setState({ data, error: '', loading: false })
    } catch (err) {
      setState((s) => ({ ...s, error: errorText(err), loading: false }))
    }
  }, [])

  useEffect(() => {
    void reload()
  }, [reload])

  return { ...state, reload }
}
