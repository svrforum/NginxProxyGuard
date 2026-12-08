import { useId, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { createSSOProvider, testSSODiscovery, updateSSOProvider } from '../../../api/sso'
import type { Role } from '../../../types/rbac'
import { SSO_PRESETS, type GroupRoleMapping, type SSODiscoveryResult, type SSOProvider, type SSOProviderRequest } from '../../../types/sso'
import { useDiscardGuard } from '../../../hooks/useDiscardGuard'
import { roleLabel } from '../roleLabel'
import { emptyForm, slugify, splitList, toForm } from './ssoForm'
import { CheckRow } from '../CheckRow'
import { GuideLine, Step } from './SSOFormParts'
import { useCopy } from './useCopy'
import {
  Button,
  Checkbox,
  Field,
  IconButton,
  IconPlus,
  IconX,
  Input,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalShell,
  Notice,
  Select,
  cx,
} from '../../ui'

interface SSOProviderFormProps {
  /** The provider being edited; null to add one. */
  editing: SSOProvider | null
  roles: Role[]
  /** False when the user lacks role:read: the roles were not fetched, so the pickers
   *  are locked and keep whatever role is saved. */
  canListRoles: boolean
  canWrite: boolean
  onSaved: (name: string, created: boolean) => void
  onClose: () => void
}

/**
 * The add/edit dialog, in three ordered steps.
 *
 * Two things here are load-bearing rather than cosmetic. The callback URL is
 * shown read-only and copyable, because it must match at the identity provider
 * exactly and a typo there fails with an error the operator sees only at the
 * IdP. And automatic account creation is disabled in the form until an
 * allowlist exists, mirroring the server's refusal — a provider like Google
 * authenticates every account in the world.
 */
export function SSOProviderForm({ editing, roles, canListRoles, canWrite, onSaved, onClose }: SSOProviderFormProps) {
  const { t } = useTranslation(['settings', 'common'])
  const tr = (k: string, o?: Record<string, unknown>) => String(t(k, o ?? {}))
  const qc = useQueryClient()
  const titleId = useId()
  const { copied, copy } = useCopy()
  const readOnly = !canWrite

  const [form, setForm] = useState<SSOProviderRequest>(() => (editing ? toForm(editing) : emptyForm()))
  const [formError, setFormError] = useState('')
  const [preset, setPreset] = useState('generic')
  // Whether the operator has typed a slug themselves. Until they do, the slug
  // follows the display name — nobody should have to invent a URL segment.
  const [slugTouched, setSlugTouched] = useState(!!editing)
  // Likewise the display name follows the provider picked until the operator
  // types one, so picking another provider does not keep the first one's name
  // and slug (#372).
  const [nameTouched, setNameTouched] = useState(!!editing)
  const [probe, setProbe] = useState<{ state: 'idle' | 'busy' | 'ok' | 'error'; result?: SSODiscoveryResult; message?: string }>({
    state: 'idle',
  })

  const save = useMutation({
    mutationFn: async (payload: SSOProviderRequest) =>
      editing ? updateSSOProvider(editing.id, payload) : createSSOProvider(payload),
    onMutate: () => setFormError(''),
    onSuccess: (_, payload) => {
      qc.invalidateQueries({ queryKey: ['sso-providers'] })
      onSaved(payload.name, !editing)
    },
    onError: (e: Error) => setFormError(e.message),
  })

  const requestClose = useDiscardGuard(
    JSON.stringify(form),
    onClose,
    { title: tr('sso.discardConfirm'), confirmLabel: tr('common:buttons.discard') },
    save.isPending || readOnly,
  )

  const applyPreset = (key: string) => {
    const found = SSO_PRESETS.find((x) => x.key === key)
    if (!found) return
    setPreset(key)
    setProbe({ state: 'idle' })
    setForm((f) => {
      const name = nameTouched && f.name ? f.name : key === 'generic' ? '' : found.label
      return {
        ...f,
        name,
        slug: slugTouched ? f.slug : slugify(name),
        issuer_url: found.issuerTemplate,
        scopes: found.scopes,
        group_claim: found.groupClaim,
      }
    })
  }

  const setName = (name: string) => {
    setNameTouched(true)
    setForm((f) => ({ ...f, name, slug: slugTouched ? f.slug : slugify(name) }))
  }

  // The callback URL the server will derive, computed the same way it does, so
  // it can be registered at the provider BEFORE the provider is saved here —
  // Google and Authentik both demand the redirect URI up front.
  const callbackPreview = form.slug
    ? `${(form.callback_base_url || window.location.origin).replace(/\/+$/, '')}/api/v1/auth/sso/${form.slug}/callback`
    : ''

  const runProbe = async () => {
    setProbe({ state: 'busy' })
    try {
      const result = await testSSODiscovery(form.issuer_url, form.scopes)
      setProbe({ state: 'ok', result })
    } catch (e) {
      setProbe({ state: 'error', message: e instanceof Error ? e.message : String(e) })
    }
  }

  // Google is the one preset with a hard prerequisite on NPG's own address: it
  // refuses any redirect URI that is not https, and refuses IP addresses
  // outright (localhost excepted). A home server reached at a LAN address
  // therefore cannot use Google at all — and the operator would only discover
  // that after registering a client. The form already knows the callback URL,
  // so it can say so immediately. Detected from the issuer rather than the
  // preset button, so it also fires when editing an existing provider.
  const isGoogle = form.issuer_url.includes('accounts.google.com')
  const googleCallbackProblem = (() => {
    if (!isGoogle || !callbackPreview) return null
    try {
      const u = new URL(callbackPreview)
      const host = u.hostname.replace(/^\[|\]$/g, '')
      if (host === 'localhost' || host === '127.0.0.1' || host === '::1') return null
      if (u.protocol !== 'https:') return 'http'
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) return 'ip'
      return null
    } catch {
      return null
    }
  })()

  // Group rules are silent failures waiting to happen: if the groups claim is
  // never requested, the claim never arrives, every login is refused as "not
  // permitted", and nothing on screen says why. (#227)
  const usesGroups = form.required_group.trim() !== '' || form.group_role_mappings.length > 0
  const groupsScopeMissing = usesGroups && !form.scopes.split(/\s+/).includes('groups')

  const hasAllowlist =
    form.allowed_emails.length > 0 || form.allowed_email_domains.length > 0 || form.required_group.trim() !== ''

  const setMapping = (i: number, patch: Partial<GroupRoleMapping>) =>
    setForm((f) => ({
      ...f,
      group_role_mappings: f.group_role_mappings.map((m, idx) => (idx === i ? { ...m, ...patch } : m)),
    }))

  const presetLabel = SSO_PRESETS.find((x) => x.key === preset)?.label ?? ''

  return (
    <ModalShell isOpen onClose={requestClose} closeOnBackdrop={false} panelClassName="max-w-2xl" labelledById={titleId} bodyScroll>
      <ModalHeader
        titleId={titleId}
        title={editing ? tr('sso.editTitle') : tr('sso.addTitle')}
        onClose={requestClose}
        closeLabel={tr('common:buttons.close')}
      />
      <form
        onSubmit={(e) => {
          e.preventDefault()
          save.mutate(form)
        }}
        className="flex min-h-0 flex-1 flex-col"
      >
        <ModalBody>
          {formError && (
            <Notice role="alert" tone="danger">
              {formError}
            </Notice>
          )}

          {/* Without user:write the provider is shown but locked. */}
          <fieldset disabled={readOnly} className="m-0 flex min-w-0 flex-col gap-3 border-0 p-0">
            {/* ── 1. Which provider ─────────────────────────────────── */}
            <Step n={1} title={tr('sso.steps.provider')}>
              <div className="flex flex-wrap gap-2" role="group" aria-label={tr('sso.steps.provider')}>
                {SSO_PRESETS.map((x) => (
                  <button
                    key={x.key}
                    type="button"
                    data-testid={`sso-preset-${x.key}`}
                    aria-pressed={preset === x.key}
                    onClick={() => applyPreset(x.key)}
                    className={cx(
                      'rounded-control border px-3 py-1.5 text-body transition-[background-color,border-color] duration-150 ease-out',
                      preset === x.key ? 'border-accent bg-accent-subtle font-semibold text-accent' : 'border-control text-fg hover:bg-hover',
                    )}
                  >
                    {x.key === 'generic' ? tr('sso.presets.generic') : x.label}
                  </button>
                ))}
              </div>

              {/* What to do AT the provider. The callback URL is inlined rather
                  than referred to, so the step and the value to paste are in the
                  same place. */}
              {preset !== 'generic' && (
                <div data-testid="sso-guide" className="flex flex-col gap-1.5 rounded-control bg-well px-4 py-3 text-sm">
                  <p className="font-semibold text-fg">{tr('sso.guideTitle', { provider: presetLabel })}</p>
                  {tr(`sso.guides.${preset}.requires`, { defaultValue: '' }) && (
                    <p className="font-medium text-fg-muted">{tr(`sso.guides.${preset}.requires`)}</p>
                  )}
                  <ol className="list-decimal space-y-1 ps-4 text-fg-muted">
                    {(t(`sso.guides.${preset}.steps`, { returnObjects: true, defaultValue: [] }) as unknown as string[]).map(
                      (line, i) => (
                        <li key={i}>
                          <GuideLine line={line} callback={callbackPreview} fallback={tr('sso.callbackNeedsSlug')} />
                        </li>
                      ),
                    )}
                  </ol>
                  {tr(`sso.guides.${preset}.groups`, { defaultValue: '' }) && (
                    <p className="text-caption text-fg-subtle">{tr(`sso.guides.${preset}.groups`)}</p>
                  )}
                </div>
              )}

              <div className="grid gap-4 sm:grid-cols-2">
                <Field label={tr('sso.fields.name')}>
                  <Input data-testid="sso-name" value={form.name} onChange={(e) => setName(e.target.value)} />
                </Field>
                <Field label={tr('sso.fields.slug')} hint={tr('sso.fields.slugHint')}>
                  <Input
                    data-testid="sso-slug"
                    className="font-mono"
                    value={form.slug}
                    onChange={(e) => {
                      setSlugTouched(true)
                      setForm({ ...form, slug: e.target.value })
                    }}
                  />
                </Field>
              </div>
            </Step>

            {/* ── 2. Connection, with a way to check it ─────────────── */}
            <Step n={2} title={tr('sso.steps.connection')}>
              <Field label={tr('sso.fields.issuer')} hint={tr(SSO_PRESETS.find((x) => x.key === preset)?.hintKey ?? 'sso.fields.issuerHint')}>
                {(control) => (
                  <div className="flex gap-2">
                    <div className="min-w-0 flex-1">
                      <Input
                        {...control}
                        data-testid="sso-issuer"
                        className="font-mono"
                        value={form.issuer_url}
                        onChange={(e) => {
                          setForm({ ...form, issuer_url: e.target.value })
                          setProbe({ state: 'idle' })
                        }}
                      />
                    </div>
                    <Button
                      type="button"
                      data-testid="sso-test"
                      onClick={runProbe}
                      disabled={!form.issuer_url}
                      loading={probe.state === 'busy'}
                    >
                      {probe.state === 'busy' ? tr('sso.testing') : tr('sso.test')}
                    </Button>
                  </div>
                )}
              </Field>

              {probe.state === 'ok' && probe.result && (
                <Notice data-testid="sso-probe-ok" tone="success" role="status">
                  <p className="font-semibold">{tr('sso.testOk')}</p>
                  <p className="mt-1 font-mono [overflow-wrap:anywhere]">{probe.result.issuer}</p>
                  <p className="mt-0.5">{probe.result.supports_pkce ? tr('sso.testPkceOk') : tr('sso.testPkceUnknown')}</p>
                  {!!probe.result.missing_scopes?.length && (
                    <p className="mt-0.5 text-warning">
                      {tr('sso.testMissingScopes', { scopes: probe.result.missing_scopes.join(', ') })}
                    </p>
                  )}
                </Notice>
              )}
              {probe.state === 'error' && (
                <Notice data-testid="sso-probe-error" tone="danger" role="alert">
                  {tr('sso.testFailed')}
                </Notice>
              )}

              {/* Shown BEFORE saving: Google and Authentik want the redirect URI
                  registered while the client is being created. */}
              <div className="flex flex-col gap-1.5 rounded-control bg-well px-4 py-3">
                <p className="text-label font-semibold text-fg">{tr('sso.callbackURL')}</p>
                <p className="text-caption text-fg-muted">{tr('sso.callbackHint')}</p>
                {googleCallbackProblem && (
                  <Notice data-testid="sso-google-callback-warning" tone="danger">
                    {tr(googleCallbackProblem === 'ip' ? 'sso.googleCallbackIP' : 'sso.googleCallbackHttp')}
                  </Notice>
                )}
                <div className="flex items-center gap-2">
                  <code
                    data-testid="sso-callback-preview"
                    title={callbackPreview || undefined}
                    className="min-w-0 flex-1 truncate font-mono text-sm text-fg"
                  >
                    {callbackPreview || tr('sso.callbackNeedsSlug')}
                  </code>
                  <Button type="button" size="sm" onClick={() => callbackPreview && copy(callbackPreview)} disabled={!callbackPreview}>
                    {copied && copied === callbackPreview ? tr('sso.copied') : tr('sso.copy')}
                  </Button>
                </div>
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                <Field label={tr('sso.fields.clientId')}>
                  <Input data-testid="sso-client-id" value={form.client_id} onChange={(e) => setForm({ ...form, client_id: e.target.value })} />
                </Field>
                <Field label={tr('sso.fields.clientSecret')} hint={editing ? tr('sso.fields.secretKeepHint') : undefined}>
                  <Input
                    data-testid="sso-client-secret"
                    type="password"
                    autoComplete="new-password"
                    value={form.client_secret}
                    onChange={(e) => setForm({ ...form, client_secret: e.target.value })}
                  />
                </Field>
              </div>

              <details className="rounded-control border border-subtle px-4 py-2.5">
                <summary className="cursor-pointer text-label font-semibold text-fg-muted">{tr('sso.advanced')}</summary>
                <div className="mt-3 grid gap-4 sm:grid-cols-2">
                  <Field label={tr('sso.fields.scopes')}>
                    <Input
                      data-testid="sso-scopes"
                      className="font-mono"
                      value={form.scopes}
                      onChange={(e) => setForm({ ...form, scopes: e.target.value })}
                    />
                  </Field>
                  <Field label={tr('sso.fields.callbackBase')} hint={tr('sso.fields.callbackBaseHint')}>
                    <Input
                      data-testid="sso-callback-base"
                      className="font-mono"
                      value={form.callback_base_url}
                      onChange={(e) => setForm({ ...form, callback_base_url: e.target.value })}
                    />
                  </Field>
                </div>
              </details>

              <Checkbox
                data-testid="sso-enabled"
                checked={form.enabled}
                onChange={(e) => setForm({ ...form, enabled: e.target.checked })}
                label={tr('sso.fields.enabled')}
              />
              {editing?.enabled && !form.enabled && editing.linked_users > 0 && (
                <Notice data-testid="sso-disable-warning" tone="warning">
                  {tr('sso.disableWarning', { count: editing.linked_users })}
                </Notice>
              )}
            </Step>

            {/* ── 3. Who gets in, and as what ──────────────────────── */}
            <Step n={3} title={tr('sso.steps.access')}>
              <p className="text-caption text-fg-muted">{tr('sso.provisioningHint')}</p>

              {groupsScopeMissing && (
                <Notice
                  data-testid="sso-groups-scope-warning"
                  tone="warning"
                  action={
                    <Button
                      type="button"
                      size="sm"
                      data-testid="sso-add-groups-scope"
                      onClick={() => setForm((f) => ({ ...f, scopes: `${f.scopes.trim()} groups`.trim() }))}
                    >
                      {tr('sso.addGroupsScope')}
                    </Button>
                  }
                >
                  {tr('sso.groupsScopeMissing')}
                </Notice>
              )}

              <div className="grid gap-4 sm:grid-cols-2">
                <Field label={tr('sso.fields.allowedDomains')} hint={tr('sso.fields.listHint')}>
                  <Input
                    data-testid="sso-allowed-domains"
                    value={form.allowed_email_domains.join(', ')}
                    onChange={(e) => setForm({ ...form, allowed_email_domains: splitList(e.target.value) })}
                    placeholder="example.com"
                  />
                </Field>
                <Field label={tr('sso.fields.allowedEmails')} hint={tr('sso.fields.listHint')}>
                  <Input
                    data-testid="sso-allowed-emails"
                    value={form.allowed_emails.join(', ')}
                    onChange={(e) => setForm({ ...form, allowed_emails: splitList(e.target.value) })}
                    placeholder="admin@example.com"
                  />
                </Field>
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                <Field label={tr('sso.fields.groupClaim')}>
                  <Input
                    data-testid="sso-group-claim"
                    maxLength={64}
                    value={form.group_claim}
                    onChange={(e) => setForm({ ...form, group_claim: e.target.value })}
                  />
                </Field>
                <Field label={tr('sso.fields.requiredGroup')} hint={tr('sso.fields.requiredGroupHint')}>
                  <Input
                    data-testid="sso-required-group"
                    value={form.required_group}
                    onChange={(e) => setForm({ ...form, required_group: e.target.value })}
                  />
                </Field>
              </div>

              {/* Linking an existing account needs no setting and has no button,
                  so the panel has to say so — people looked for one and filed an
                  issue when they could not find it. (#229) */}
              <Notice>{tr('sso.existingAccountLinking')}</Notice>

              <CheckRow
                testId="sso-allow-jit"
                checked={form.allow_jit}
                disabled={!hasAllowlist}
                onChange={(v) => setForm({ ...form, allow_jit: v })}
                label={tr('sso.fields.allowJit')}
                note={!hasAllowlist ? <span className="text-warning">{tr('sso.jitNeedsAllowlist')}</span> : undefined}
              />

              <CheckRow
                testId="sso-trust-provider-email"
                checked={form.trust_provider_email}
                onChange={(v) => setForm({ ...form, trust_provider_email: v })}
                label={tr('sso.fields.trustProviderEmail')}
                note={
                  <>
                    {tr('sso.fields.trustProviderEmailHint')}
                    {form.trust_provider_email && (
                      <span className="mt-1 block text-warning">{tr('sso.trustProviderEmailWarning')}</span>
                    )}
                  </>
                }
              />

              {!canListRoles && (
                <Notice data-testid="sso-roles-unreadable">
                  <p className="font-semibold">{tr('common:noPermission')}</p>
                  <p>{tr('sso.fields.rolesUnreadable')}</p>
                </Notice>
              )}

              <Field label={tr('sso.fields.defaultRole')} hint={tr('sso.fields.defaultRoleHint')}>
                <Select
                  data-testid="sso-default-role"
                  value={form.default_role_id ?? ''}
                  onChange={(e) => setForm({ ...form, default_role_id: e.target.value || null })}
                  disabled={!canListRoles}
                >
                  <option value="">{tr('sso.fields.noRole')}</option>
                  {!canListRoles && form.default_role_id && <option value={form.default_role_id}>{tr('sso.fields.storedRole')}</option>}
                  {roles.map((r) => (
                    <option key={r.id} value={r.id}>
                      {roleLabel(r.name, t)}
                    </option>
                  ))}
                </Select>
              </Field>

              <div className="flex flex-col gap-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-label font-semibold text-fg">{tr('sso.fields.groupMappings')}</span>
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    leadingIcon={<IconPlus />}
                    disabled={!canListRoles}
                    title={canListRoles ? undefined : tr('common:noPermission')}
                    onClick={() =>
                      setForm({ ...form, group_role_mappings: [...form.group_role_mappings, { group: '', role_id: roles[0]?.id ?? '' }] })
                    }
                  >
                    {tr('sso.fields.addMapping')}
                  </Button>
                </div>
                {/* Mappings re-decide the role at every sign-in, so say so where they are made. */}
                {form.group_role_mappings.length > 0 ? (
                  <Notice tone="warning">{tr('sso.mappingsAuthoritative')}</Notice>
                ) : (
                  <p className="text-caption text-fg-muted">{tr('sso.mappingsNone')}</p>
                )}
                {form.group_role_mappings.map((m, i) => (
                  <div key={i} className="flex items-center gap-2">
                    <div className="min-w-0 flex-1">
                      <Input
                        aria-label={tr('sso.fields.mappingGroup', { n: i + 1 })}
                        data-testid={`sso-mapping-group-${i}`}
                        value={m.group}
                        onChange={(e) => setMapping(i, { group: e.target.value })}
                        placeholder={tr('sso.fields.groupPlaceholder')}
                      />
                    </div>
                    <div className="min-w-0 flex-1">
                      <Select
                        aria-label={tr('sso.fields.mappingRole', { n: i + 1 })}
                        data-testid={`sso-mapping-role-${i}`}
                        value={m.role_id}
                        onChange={(e) => setMapping(i, { role_id: e.target.value })}
                        disabled={!canListRoles}
                      >
                        {!canListRoles && <option value={m.role_id}>{tr('sso.fields.storedRole')}</option>}
                        {roles.map((r) => (
                          <option key={r.id} value={r.id}>
                            {roleLabel(r.name, t)}
                          </option>
                        ))}
                      </Select>
                    </div>
                    <IconButton
                      type="button"
                      variant="ghost"
                      icon={<IconX />}
                      aria-label={tr('sso.removeMapping', { n: i + 1 })}
                      onClick={() => setForm({ ...form, group_role_mappings: form.group_role_mappings.filter((_, idx) => idx !== i) })}
                    />
                  </div>
                ))}
              </div>
            </Step>
          </fieldset>
        </ModalBody>
        <ModalFooter>
          {readOnly && <p className="me-auto text-caption text-fg-subtle">{tr('common:noPermission')}</p>}
          <Button type="button" onClick={onClose}>
            {readOnly ? tr('common:buttons.close') : tr('common:buttons.cancel')}
          </Button>
          {canWrite && (
            <Button type="submit" variant="primary" loading={save.isPending}>
              {tr('common:buttons.save')}
            </Button>
          )}
        </ModalFooter>
      </form>
    </ModalShell>
  )
}
