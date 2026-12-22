import { useEffect, useRef } from 'react'
import { useBlocker } from 'react-router-dom'
import { hasUnsavedChanges } from '../../utils/unsavedChanges'
import { useLeaveConfirm } from './useLeaveConfirm'

/**
 * Asks before a menu, a link, Back or closing the tab throws away edits that
 * an UnsavedGuard on the page reports. Mounted once, in the app shell.
 */
export function UnsavedChangesPrompt() {
  const confirmLeave = useLeaveConfirm()
  const asking = useRef(false)

  // A change of the query string stays on the page and keeps the form.
  const blocker = useBlocker(
    ({ currentLocation, nextLocation }) =>
      hasUnsavedChanges() && currentLocation.pathname !== nextLocation.pathname,
  )

  useEffect(() => {
    if (blocker.state !== 'blocked' || asking.current) return
    asking.current = true
    void confirmLeave().then((leave) => {
      asking.current = false
      if (leave) blocker.proceed()
      else blocker.reset()
    })
  }, [blocker, confirmLeave])

  useEffect(() => {
    const onBeforeUnload = (event: BeforeUnloadEvent) => {
      if (hasUnsavedChanges()) event.preventDefault()
    }
    window.addEventListener('beforeunload', onBeforeUnload)
    return () => window.removeEventListener('beforeunload', onBeforeUnload)
  }, [])

  return null
}
