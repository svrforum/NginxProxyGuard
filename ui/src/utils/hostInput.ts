// What people type for a domain and for a backend, read the way they mean it.

/**
 * The names in a domain field: separated by spaces or commas, pasted with
 * "https://", a path or a port, or written in Korean. Lower case, since nginx
 * and DNS do not tell the cases apart.
 */
export function domainsOf(text: string): string[] {
  const names = text
    .split(/[\s,;]+/)
    .map((raw) => raw.trim().toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, '').replace(/[/?#].*$/, '').replace(/:\d+$/, '').replace(/\.$/, ''))
    .filter(Boolean)
    .map((name) => {
      if (/^[\x20-\x7e]*$/.test(name)) return name
      try {
        return new URL(`http://${name}`).hostname
      } catch {
        return name
      }
    })
  return [...new Set(names)]
}

const label = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
const domainPattern = new RegExp(`^(?:\\*\\.)?(?:${label}\\.)*${label}$`)

/** The API's own rule for a domain name. */
export const isDomain = (name: string) => name.length <= 253 && domainPattern.test(name)

export interface Backend {
  /** Undefined when it was not typed. */
  scheme?: 'http' | 'https'
  host: string
  /** Undefined when it was not typed. */
  port?: number
  /** Not a name DNS could know, such as immich_server: only a container is called that. */
  containerOnly?: boolean
}

export type BackendProblem = 'required' | 'path' | 'invalid' | 'port'

/** Reads [http(s)://]host[:port]; an IPv6 address may come without its brackets when no port follows. */
export function backendOf(text: string): Backend | BackendProblem {
  const typed = text.trim()
  if (!typed) return 'required'
  const scheme = /^(https?):\/\//i.exec(typed)?.[1].toLowerCase() as Backend['scheme']
  const rest = scheme ? typed.slice(scheme.length + 3) : typed
  if (rest.includes('://')) return 'invalid'
  const address = rest.replace(/\/$/, '')
  if (/[/?#]/.test(address)) return 'path'
  if (/^[0-9a-f:.]+$/i.test(address) && (address.match(/:/g)?.length ?? 0) > 1) return { scheme, host: address }
  const parts = /^(?:\[([0-9a-f:.]+)\]|([^\s:@[\]]+))(?::(\d*))?$/i.exec(address)
  if (!parts) return 'invalid'
  const host = parts[1] ?? parts[2]
  const containerOnly = !parts[1] && !isDomain(host.toLowerCase())
  if (containerOnly && !/^[a-z0-9][a-z0-9_.-]*$/i.test(host)) return 'invalid'
  const backend: Backend = { scheme, host, ...(containerOnly && { containerOnly }) }
  if (parts[3] === undefined) return backend
  const port = Number(parts[3])
  return port >= 1 && port <= 65535 ? { ...backend, port } : 'port'
}

/** Whether a certificate for `names` is valid for `name`, which may itself be a wildcard. */
export function certificateCovers(names: string[], name: string): boolean {
  const wanted = name.toLowerCase()
  const parent = wanted.slice(wanted.indexOf('.') + 1)
  return names.some((n) => n.toLowerCase() === wanted || (wanted.includes('.') && n.toLowerCase() === `*.${parent}`))
}
