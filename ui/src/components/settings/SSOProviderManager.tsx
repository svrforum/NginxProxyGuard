import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { deleteSSOProvider, listSSOProviders } from '../../api/sso'
import { listRoles } from '../../api/rbac'
import type { SSOProvider } from '../../types/sso'
import { usePermissions } from '../../hooks/usePermissions'
import { ErrorBanner } from '../proxy-host-list/ErrorBanner'
import { ResultNotice } from './ResultNotice'
import { useActionResult } from './useActionResult'
import { SSOProviderForm } from './sso/SSOProviderForm'
import { useCopy } from './sso/useCopy'
import {
  Badge,
  Button,
  Card,
  EmptyState,
  IconButton,
  IconPlus,
  IconTrash,
  List,
  ListRow,
  Notice,
  PageHeader,
  Skeleton,
  useConfirm,
} from '../ui'

/**
 * OIDC provider administration (#227): the list, and the add/edit dialog in
 * `sso/SSOProviderForm`.
 */
export function SSOProviderManager() {
  const { t } = useTranslation(['settings', 'common', 'navigation'])
  const tr = (k: string, o?: Record<string, unknown>) => String(t(k, o ?? {}))
  const qc = useQueryClient()
  const confirm = useConfirm()
  const { can, isLoading: permissionsLoading } = usePermissions()
  // The user area, not settings: a provider decides who may have an account here
  // and with what role, so it is account administration. (#227 security review)
  const canWrite = can('user:write')
  const noPermission = canWrite ? undefined : tr('common:noPermission')
  const { copied, copy } = useCopy()
  const [result, setResult, clearResult] = useActionResult()

  // undefined = closed, null = adding, a provider = editing it.
  const [formFor, setFormFor] = useState<SSOProvider | null | undefined>(undefined)

  const { data, isLoading, error: loadError, refetch } = useQuery({ queryKey: ['sso-providers'], queryFn: listSSOProviders })
  // The role list is its own permission. Without it the form says so beside the role
  // pickers and the request is never sent (usePermissions allows everything while
  // /auth/me loads, hence the loading guard).
  const canListRoles = !permissionsLoading && can('role:read')
  const { data: rolesData } = useQuery({ queryKey: ['roles'], queryFn: listRoles, enabled: canListRoles })
  const providers = data?.data ?? []
  const roles = rolesData?.data ?? []

  const remove = useMutation({
    mutationFn: (p: SSOProvider) => deleteSSOProvider(p.id),
    onSuccess: (_, p) => {
      qc.invalidateQueries({ queryKey: ['sso-providers'] })
      setResult({ type: 'success', text: tr('sso.messages.deleted', { name: p.name }) })
    },
    onError: (e: Error) => setResult({ type: 'error', text: tr('sso.messages.deleteFailed', { error: e.message }) }),
  })

  const askDelete = async (p: SSOProvider) => {
    const ok = await confirm({
      title: tr('sso.deleteConfirmTitle', { name: p.name }),
      description: tr('sso.deleteConfirmBody', { count: p.linked_users }),
      confirmLabel: tr('common:buttons.delete'),
      tone: 'danger',
    })
    if (ok) remove.mutate(p)
  }

  const addButton = (
    <Button variant="primary" leadingIcon={<IconPlus />} onClick={() => setFormFor(null)} disabled={!canWrite} title={noPermission}>
      {tr('sso.add')}
    </Button>
  )

  // The header keeps the one primary button; the empty state repeats it quietly.
  const emptyAddButton = (
    <Button leadingIcon={<IconPlus />} onClick={() => setFormFor(null)}>
      {tr('sso.add')}
    </Button>
  )

  let body: React.ReactNode
  if (isLoading) {
    body = (
      <Card className="flex flex-col gap-3">
        <Skeleton className="h-14" />
        <Skeleton className="h-14" />
      </Card>
    )
  } else if (loadError) {
    body = (
      <ErrorBanner
        title={tr('sso.loadFailed')}
        detail={loadError instanceof Error ? loadError.message : undefined}
        onRetry={() => refetch()}
      />
    )
  } else if (providers.length === 0) {
    body = (
      <Card padding="none">
        <EmptyState title={tr('sso.empty')} action={canWrite ? emptyAddButton : undefined} />
      </Card>
    )
  } else {
    body = (
      <List>
        <ul className="flex flex-col" data-testid="sso-provider-list">
          {providers.map((p) => (
            <ListRow key={p.id} as="li" data-testid="sso-provider-row" className="flex-wrap gap-y-2">
              <div className="flex min-w-0 flex-1 basis-72 flex-col gap-1">
                <div className="flex min-w-0 flex-wrap items-center gap-2">
                  <span title={p.name} className="min-w-0 truncate text-[0.9375rem] font-semibold text-fg">
                    {p.name}
                  </span>
                  <Badge className="font-mono">{p.slug}</Badge>
                  {!p.enabled && <Badge tone="neutral">{tr('sso.disabled')}</Badge>}
                  {p.allow_jit && <Badge tone="success">{tr('sso.jitOn')}</Badge>}
                </div>
                <p title={p.issuer_url} className="min-w-0 truncate font-mono text-sm text-fg-muted">
                  {p.issuer_url}
                </p>
                <p className="text-sm text-fg-muted">{tr('sso.linkedUsers', { count: p.linked_users })}</p>
                {p.callback_url && (
                  <div className="mt-1 flex min-w-0 items-center gap-2 rounded-control bg-well px-3 py-2">
                    <span className="shrink-0 text-caption font-semibold text-fg-muted">{tr('sso.callbackURL')}</span>
                    <code title={p.callback_url} className="min-w-0 flex-1 truncate font-mono text-caption text-fg">
                      {p.callback_url}
                    </code>
                    <Button size="sm" variant="ghost" onClick={() => copy(p.callback_url as string)}>
                      {copied === p.callback_url ? tr('sso.copied') : tr('sso.copy')}
                    </Button>
                  </div>
                )}
              </div>
              <div className="flex shrink-0 items-center gap-1 self-start">
                <Button variant="ghost" size="sm" onClick={() => setFormFor(p)}>
                  {canWrite ? tr('common:buttons.edit') : tr('common:buttons.view')}
                </Button>
                <IconButton
                  variant="ghost"
                  size="sm"
                  icon={<IconTrash />}
                  aria-label={`${tr('common:buttons.delete')}: ${p.name}`}
                  title={noPermission ?? tr('common:buttons.delete')}
                  disabled={!canWrite || remove.isPending}
                  onClick={() => askDelete(p)}
                />
              </div>
            </ListRow>
          ))}
        </ul>
      </List>
    )
  }

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={tr('navigation:subTabs.settings.sso')}
        count={data ? providers.length : undefined}
        description={tr('sso.subtitle')}
        actions={addButton}
      />

      {/* Local password sign-in is never disabled, so SSO alone cannot lock an admin out. */}
      <Notice>{tr('sso.localLoginNote')}</Notice>

      <ResultNotice result={result} onDismiss={clearResult} />

      {body}

      {formFor !== undefined && (
        <SSOProviderForm
          key={formFor?.id ?? 'new'}
          editing={formFor}
          roles={roles}
          canListRoles={canListRoles}
          canWrite={canWrite}
          onSaved={(name, created) => {
            setFormFor(undefined)
            setResult({ type: 'success', text: tr(created ? 'sso.messages.created' : 'sso.messages.saved', { name }) })
          }}
          onClose={() => setFormFor(undefined)}
        />
      )}
    </div>
  )
}

export default SSOProviderManager
