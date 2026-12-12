import { SSO_SECRET_PLACEHOLDER, type SSOProvider, type SSOProviderRequest } from '../../../types/sso'

export const emptyForm = (): SSOProviderRequest => ({
  slug: '',
  name: '',
  issuer_url: '',
  client_id: '',
  client_secret: '',
  scopes: 'openid profile email',
  callback_base_url: '',
  enabled: true,
  allow_jit: false,
  trust_provider_email: false,
  allowed_email_domains: [],
  allowed_emails: [],
  group_claim: 'groups',
  required_group: '',
  default_role_id: null,
  group_role_mappings: [],
})

export const toForm = (p: SSOProvider): SSOProviderRequest => ({
  slug: p.slug,
  name: p.name,
  issuer_url: p.issuer_url,
  client_id: p.client_id,
  client_secret: SSO_SECRET_PLACEHOLDER,
  scopes: p.scopes,
  callback_base_url: p.callback_base_url ?? '',
  enabled: p.enabled,
  allow_jit: p.allow_jit,
  trust_provider_email: p.trust_provider_email,
  allowed_email_domains: p.allowed_email_domains ?? [],
  allowed_emails: p.allowed_emails ?? [],
  group_claim: p.group_claim,
  required_group: p.required_group ?? '',
  default_role_id: p.default_role_id,
  group_role_mappings: p.group_role_mappings ?? [],
})

/** Derives a URL-safe identifier from a display name so nobody has to invent one. */
export const slugify = (v: string) =>
  v.toLowerCase().trim().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 32)

export const splitList = (v: string) => v.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean)
