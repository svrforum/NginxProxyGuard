import { useEffect, useState } from 'react'

/** The value once it has not changed for `ms`; settle() takes it at once (leaving the field). */
export function useSettled<T>(value: T, ms = 700): [T, () => void] {
  const [settled, setSettled] = useState(value)
  useEffect(() => {
    const timer = setTimeout(() => setSettled(value), ms)
    return () => clearTimeout(timer)
  }, [value, ms])
  return [settled, () => setSettled(value)]
}
