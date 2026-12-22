import { useEffect } from 'react'
import { holdUnsavedChanges } from '../../utils/unsavedChanges'

/** Rendered next to a page's Save button: leaving the page asks first while `when` is true. */
export function UnsavedGuard({ when }: { when: boolean }) {
  useEffect(() => (when ? holdUnsavedChanges() : undefined), [when])
  return null
}
