import { domainsOf, isDomain } from './hostInput'
import { addressFromSupportCode } from './supportCode'

/** An IPv4 or IPv6 address, loosely: the server has the last word. */
const isAddress = (word: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(word) || (/^[0-9a-f:.]+$/i.test(word) && word.split(':').length > 2)

/**
 * What somebody put into "Why blocked?": a domain, a visitor's address, the
 * code of the block page, or that page's whole line. A link is as good as its
 * domain, and a code may have been read out with spaces.
 */
export function readBlockQuestion(text: string): { host: string; ip: string } {
  let host = ''
  let ip = ''
  const rest: string[] = []
  for (const word of text.split(/[\s,;]+/).filter(Boolean)) {
    const address = addressFromSupportCode(word) ?? (isAddress(word.replace(/^\[|\]$/g, '')) ? word.replace(/^\[|\]$/g, '') : null)
    const domain = domainsOf(word)[0] ?? ''
    if (address) ip = ip || address
    else if (domain.includes('.') && isDomain(domain)) host = host || domain
    else rest.push(word)
  }
  if (!ip) ip = addressFromSupportCode(rest.join('')) ?? ''
  // A name without a dot is a domain at home, unless it was part of a code.
  if (!host && rest.length === 1 && isDomain(rest[0].toLowerCase()) && !addressFromSupportCode(rest[0])) host = rest[0].toLowerCase()
  return { host, ip }
}
