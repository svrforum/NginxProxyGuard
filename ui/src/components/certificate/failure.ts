import type { TFunction } from 'i18next'

const KNOWN = [
  'rate_limited', 'caa', 'dns_provider', 'dns_missing', 'private_address', 'front_https', 'unreachable', 'blocked',
  'wrong_server', 'not_allowed', 'authority_unreachable', 'no_certificate', 'interrupted',
]

/** Why no certificate was obtained, in words. The caller loads the namespace proxyHost. */
export const certificateFailure = (t: TFunction, code: string | undefined): string =>
  t(`proxyHost:https.cause.${code && KNOWN.includes(code) ? code : 'other'}`)
