import { useId } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { UserEmailRow } from './UserEmailRow'
import { getUserDetail } from '../../api/rbac'
import { formatDateTime } from '../../utils/dateTime'
import { Badge, Button, ModalBody, ModalFooter, ModalHeader, ModalShell, Notice, Spinner } from '../ui'
import { roleLabel } from './roleLabel'

interface UserDetailModalProps {
  userId: string | null
  onClose: () => void
}

function fmt(iso?: string): string {
  if (!iso) return '—'
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? '—' : formatDateTime(d)
}

function DetailRow({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="flex justify-between gap-4 py-2 text-body">
      <span className="text-fg-muted">{label}</span>
      <span className="min-w-0 text-end text-fg">{value}</span>
    </div>
  )
}

function SectionTitle({ children }: { children: React.ReactNode }) {
  return <h4 className="mb-1 text-label font-semibold text-fg-subtle">{children}</h4>
}

/**
 * Detail panel for one account: sign-in history, what its role actually reaches,
 * and the API tokens issued under it (#222).
 *
 * The permission list shown is the EFFECTIVE one, not the role's stored rows — a
 * role holding a legacy coarse scope reaches more than it lists, and an
 * administrator holds everything with no rows at all, so the stored list alone
 * would misrepresent the account.
 */
export function UserDetailModal({ userId, onClose }: UserDetailModalProps) {
  const { t } = useTranslation(['settings', 'common'])
  const titleId = useId()
  const { data, isLoading, error } = useQuery({
    queryKey: ['user-detail', userId],
    queryFn: () => getUserDetail(userId as string),
    enabled: !!userId,
  })

  return (
    <ModalShell isOpen={!!userId} onClose={onClose} panelClassName="max-w-2xl" labelledById={titleId}>
      <ModalHeader
        titleId={titleId}
        title={data ? data.username : t('users.detailTitle')}
        onClose={onClose}
        closeLabel={t('common:buttons.close')}
      />
      {/* No scroll container below: ModalShell's panel already caps height and
          scrolls. A second one nested inside produced two scrollbars. */}
      <ModalBody variant="surface">
        {isLoading && <Spinner label={t('users.detailTitle')} />}
        {error && (
          <Notice role="alert" tone="danger">
            {error instanceof Error ? error.message : String(error)}
          </Notice>
        )}

        {data && (
          <>
            {/* Account */}
            <section>
              <SectionTitle>{t('users.sectionAccount')}</SectionTitle>
              <div className="divide-y divide-subtle">
                <DetailRow label={t('users.role')} value={roleLabel(data.role_name, t)} />
                <UserEmailRow userId={data.id} email={data.email} />
                <DetailRow label={t('users.twoFactor')} value={data.totp_enabled ? t('users.enabled') : t('users.disabled')} />
                <DetailRow
                  label={t('users.mustChangePasswordLabel')}
                  value={data.must_change_password ? t('users.yes') : t('users.no')}
                />
                <DetailRow label={t('users.created')} value={fmt(data.created_at)} />
              </div>
            </section>

            {/* Sign-in */}
            <section>
              <SectionTitle>{t('users.sectionSignIn')}</SectionTitle>
              <div className="divide-y divide-subtle">
                <DetailRow label={t('users.lastLogin')} value={fmt(data.last_login_at)} />
                <DetailRow
                  label={t('users.lastLoginIP')}
                  value={<span className="font-mono text-sm">{data.last_login_ip || '—'}</span>}
                />
                <DetailRow label={t('users.activeSessions')} value={data.active_sessions} />
              </div>
            </section>

            {/* Sign-in providers (#227) */}
            <section>
              <SectionTitle>{t('users.linkedIdentities')}</SectionTitle>
              {(data.linked_identities ?? []).length === 0 ? (
                <p className="text-body text-fg-muted">{t('sso.noLinkedIdentities')}</p>
              ) : (
                <ul className="flex flex-col gap-2">
                  {(data.linked_identities ?? []).map((idp) => (
                    <li
                      key={idp.provider_slug}
                      className="flex flex-wrap items-baseline gap-x-2 rounded-control bg-well px-3 py-2 text-sm"
                    >
                      <span className="font-semibold text-fg">{idp.provider_name}</span>
                      {idp.email && <span className="font-mono text-caption text-fg-muted">{idp.email}</span>}
                      <span className="text-caption text-fg-subtle">
                        {t('sso.identityLinkedAt', { when: fmt(idp.linked_at) })}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            {/* Permissions */}
            <section>
              <SectionTitle>{t('users.sectionPermissions')}</SectionTitle>
              {data.is_superuser ? (
                <Notice tone="warning">{t('roles.superuserHint')}</Notice>
              ) : (
                <>
                  <p className="mb-2 text-caption text-fg-subtle">{t('users.effectiveHint')}</p>
                  <div className="flex flex-wrap gap-1.5">
                    {(data.effective_permissions ?? []).length === 0 ? (
                      <span className="text-body text-fg-muted">{t('users.noPermissions')}</span>
                    ) : (
                      (data.effective_permissions ?? []).map((p) => (
                        <Badge key={p} className="font-mono">
                          {p}
                        </Badge>
                      ))
                    )}
                  </div>
                </>
              )}
            </section>

            {/* API tokens */}
            <section>
              <SectionTitle>{t('users.sectionTokens')}</SectionTitle>
              {(data.tokens ?? []).length === 0 ? (
                <p className="text-body text-fg-muted">{t('users.noTokens')}</p>
              ) : (
                <ul className="flex flex-col gap-2">
                  {(data.tokens ?? []).map((tok) => (
                    <li key={tok.id} className="flex flex-col gap-1.5 rounded-control border border-subtle px-3 py-2.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-body font-semibold text-fg">{tok.name}</span>
                        <span className="font-mono text-caption text-fg-subtle">{tok.token_prefix}…</span>
                        {!tok.is_active && (
                          <Badge tone="danger">{tok.revoked_at ? t('users.tokenRevoked') : t('users.tokenInactive')}</Badge>
                        )}
                      </div>
                      <div className="flex flex-wrap gap-1">
                        {tok.permissions.map((p) => (
                          <Badge key={p} tone="accent" className="font-mono">
                            {p}
                          </Badge>
                        ))}
                      </div>
                      <div className="flex flex-wrap gap-x-3 text-caption text-fg-muted">
                        <span>{t('users.tokenLastUsed', { when: fmt(tok.last_used_at) })}</span>
                        {tok.last_used_ip && <span className="font-mono">{tok.last_used_ip}</span>}
                        <span>{t('users.tokenUseCount', { count: tok.use_count })}</span>
                        {tok.expires_at && <span>{t('users.tokenExpires', { when: fmt(tok.expires_at) })}</span>}
                        {!!tok.allowed_ips?.length && (
                          <span className="font-mono">
                            {t('users.tokenAllowedIPs')}: {tok.allowed_ips.join(', ')}
                          </span>
                        )}
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </>
        )}
      </ModalBody>
      <ModalFooter>
        <Button onClick={onClose}>{t('common:buttons.close')}</Button>
      </ModalFooter>
    </ModalShell>
  )
}
