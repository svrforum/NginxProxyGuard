/**
 * Runs at most `max` tasks at a time, the rest in order. A browser opens six
 * connections to a site, and a request about a backend that is gone holds one
 * for seconds: twenty of them would keep everything else on the page waiting.
 */
export function limited(max: number): <T>(task: () => Promise<T>) => Promise<T> {
  const waiting: (() => void)[] = []
  let running = 0
  return async (task) => {
    if (running >= max) await new Promise<void>((go) => waiting.push(go))
    else running++
    try {
      return await task()
    } finally {
      // The place goes to the next in line, or back.
      const next = waiting.shift()
      if (next) next()
      else running--
    }
  }
}
