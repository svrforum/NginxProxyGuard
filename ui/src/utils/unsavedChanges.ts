// The edits on the current page that have not been saved, by the page section
// that holds them. The router takes one blocker, and a page can have more than
// one form, so the forms report here and UnsavedChangesPrompt asks once.
const holders = new Set<symbol>()

export const hasUnsavedChanges = () => holders.size > 0

/** Returns the function that takes the edits back out. */
export function holdUnsavedChanges(): () => void {
  const holder = Symbol('unsaved')
  holders.add(holder)
  return () => {
    holders.delete(holder)
  }
}

/** For a reload the operator cannot refuse: without a session nothing can be saved. */
export const dropUnsavedChanges = () => holders.clear()
