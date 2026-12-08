import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { createRole, deleteRole, fetchPermissionAreas, listRoles, updateRole } from '../../api/rbac'
import type { Role } from '../../types/rbac'
import { usePermissions } from '../../hooks/usePermissions'
import { RoleFormDialog } from './RoleFormDialog'
import { roleDescription, roleLabel } from './roleLabel'
import { ResultNotice } from './ResultNotice'
import { useActionResult } from './useActionResult'
import { ErrorBanner } from '../proxy-host-list/ErrorBanner'
import {
  Badge,
  Button,
  Card,
  EmptyState,
  IconButton,
  IconCopy,
  IconPlus,
  IconTrash,
  List,
  ListRow,
  PageHeader,
  Skeleton,
  useConfirm,
} from '../ui'

/** Verbs a write grant implies, mirroring model.verbImplications on the server so
 *  the editor cannot save a role that 403s on its own list endpoint. */
const IMPLIED: Record<string, string[]> = {
  write: ['read'],
  delete: ['write', 'read'],
  create: ['read'],
  restore: ['read', 'create'],
}

export default function RoleManager() {
  const { t } = useTranslation(['settings', 'common', 'navigation'])
  const queryClient = useQueryClient()
  const confirm = useConfirm()
  const { user: me, can } = usePermissions()
  const canWrite = can('role:write')
  const noPermission = canWrite ? undefined : t('common:noPermission')
  const [editing, setEditing] = useState<Role | null>(null)
  const [creating, setCreating] = useState(false)
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [formError, setFormError] = useState<string | null>(null)
  const [result, setResult, clearResult] = useActionResult()

  const { data: areasData } = useQuery({ queryKey: ['permission-areas'], queryFn: fetchPermissionAreas })
  const { data, isLoading, error: loadError, refetch } = useQuery({ queryKey: ['roles'], queryFn: listRoles })
  const areas = useMemo(() => areasData?.areas ?? [], [areasData])
  const roles = data?.data ?? []

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['roles'] })
    // A role change can alter what the current user may see.
    queryClient.invalidateQueries({ queryKey: ['current-user'] })
  }

  const createMutation = useMutation({
    mutationFn: createRole,
    onMutate: () => setFormError(null),
    onSuccess: (_, req) => {
      invalidate()
      closeForm()
      setResult({ type: 'success', text: t('roles.messages.created', { name: req.name }) })
    },
    onError: (e: Error) => setFormError(e.message),
  })
  const updateMutation = useMutation({
    mutationFn: ({ id, ...rest }: { id: string; name?: string; description?: string; permissions?: string[] }) =>
      updateRole(id, rest),
    onMutate: () => setFormError(null),
    onSuccess: (_, req) => {
      invalidate()
      closeForm()
      setResult({ type: 'success', text: t('roles.messages.updated', { name: req.name }) })
    },
    onError: (e: Error) => setFormError(e.message),
  })
  const deleteMutation = useMutation({
    mutationFn: (role: Role) => deleteRole(role.id),
    onMutate: clearResult,
    onSuccess: (_, role) => {
      invalidate()
      setResult({ type: 'success', text: t('roles.messages.deleted', { name: roleLabel(role.name, t) }) })
    },
    onError: (e: Error) => setResult({ type: 'error', text: e.message }),
  })
  function openCreate() {
    setCreating(true)
    setEditing(null)
    setName('')
    setDescription('')
    setSelected(new Set())
    setFormError(null)
  }

  function openEdit(role: Role) {
    setEditing(role)
    setCreating(false)
    setName(role.name)
    setDescription(role.description)
    setSelected(new Set(role.permissions ?? []))
    setFormError(null)
  }

  /** Duplicate: pre-fill from a built-in role, which is the only way to base a
   *  custom role on one since built-ins are immutable. */
  function openDuplicate(role: Role) {
    setCreating(true)
    setEditing(null)
    setName('')
    setDescription(roleDescription(role, t))
    setSelected(new Set(role.permissions ?? []))
    setFormError(null)
  }

  function closeForm() {
    setCreating(false)
    setEditing(null)
    setFormError(null)
  }

  function toggle(permission: string, checked: boolean) {
    const [area, verb] = permission.split(':')
    setSelected((prev) => {
      const next = new Set(prev)
      if (checked) {
        next.add(permission)
        // Grant the implied lesser verbs so the role is coherent.
        for (const lesser of IMPLIED[verb] ?? []) {
          if (areas.find((a) => a.Key === area)?.Verbs.includes(lesser)) {
            next.add(`${area}:${lesser}`)
          }
        }
      } else {
        next.delete(permission)
        // Removing read also removes what implied it, otherwise the saved role
        // would silently get read back from the server's verb hierarchy.
        if (verb === 'read') {
          for (const higher of ['write', 'delete', 'create', 'restore']) {
            next.delete(`${area}:${higher}`)
          }
        }
      }
      return next
    })
  }

  const remove = async (role: Role) => {
    const ok = await confirm({
      title: t('roles.deleteConfirmTitle', { name: roleLabel(role.name, t) }),
      description: t('roles.deleteConfirmBody'),
      confirmLabel: t('common:buttons.delete'),
      tone: 'danger',
    })
    if (ok) deleteMutation.mutate(role)
  }

  const save = () => {
    const permissions = Array.from(selected)
    if (editing) {
      updateMutation.mutate({ id: editing.id, name, description, permissions })
    } else {
      createMutation.mutate({ name, description, permissions })
    }
  }

  const formOpen = creating || !!editing

  let body: React.ReactNode
  if (isLoading) {
    body = (
      <Card className="flex flex-col gap-3">
        <Skeleton className="h-12" />
        <Skeleton className="h-12" />
      </Card>
    )
  } else if (loadError) {
    body = (
      <ErrorBanner
        title={t('roles.loadFailed')}
        detail={loadError instanceof Error ? loadError.message : undefined}
        onRetry={() => refetch()}
      />
    )
  } else if (roles.length === 0) {
    body = (
      <Card padding="none">
        <EmptyState title={t('roles.empty')} />
      </Card>
    )
  } else {
    body = (
      <List>
        <ul className="flex flex-col" data-testid="role-list">
          {roles.map((role) => {
            const label = roleLabel(role.name, t)
            const deleteBlocked = role.is_builtin || !!role.user_count
            return (
              <ListRow key={role.id} as="li" className="flex-wrap gap-y-2">
                <div className="flex min-w-0 flex-1 basis-60 flex-col gap-1">
                  <div className="flex min-w-0 flex-wrap items-center gap-2">
                    <span title={label} className="min-w-0 truncate text-[0.9375rem] font-semibold text-fg">
                      {label}
                    </span>
                    {role.is_superuser && <Badge tone="warning">{t('roles.superuser')}</Badge>}
                    {role.is_builtin && <Badge>{t('roles.builtinBadge')}</Badge>}
                    {role.id === me?.role_id && <Badge tone="accent">{t('users.you')}</Badge>}
                  </div>
                  <div className="flex flex-wrap items-center gap-x-2 text-sm text-fg-muted">
                    {role.description && (
                      <>
                        <span>{roleDescription(role, t)}</span>
                        <span aria-hidden="true" className="text-fg-subtle">
                          ·
                        </span>
                      </>
                    )}
                    <span>
                      {role.is_superuser
                        ? t('roles.allPermissions')
                        : t('roles.permissionCount', { count: role.permissions?.length ?? 0 })}
                    </span>
                    <span aria-hidden="true" className="text-fg-subtle">
                      ·
                    </span>
                    <span>{t('roles.userCount', { count: role.user_count })}</span>
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-1">
                  {/* Built-ins and a read-only viewer open the same dialog to look. */}
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => openEdit(role)}
                    title={role.is_builtin ? t('roles.viewOnly') : undefined}
                  >
                    {role.is_builtin || !canWrite ? t('common:buttons.view') : t('common:buttons.edit')}
                  </Button>
                  <IconButton
                    variant="ghost"
                    size="sm"
                    icon={<IconCopy />}
                    aria-label={`${t('roles.duplicate')}: ${label}`}
                    title={noPermission ?? t('roles.duplicate')}
                    disabled={!canWrite}
                    onClick={() => openDuplicate(role)}
                  />
                  <IconButton
                    variant="ghost"
                    size="sm"
                    icon={<IconTrash />}
                    aria-label={`${t('common:buttons.delete')}: ${label}`}
                    title={
                      noPermission ??
                      (role.is_builtin
                        ? t('roles.builtinLocked')
                        : role.user_count
                          ? t('roles.deleteBlocked', { count: role.user_count })
                          : t('common:buttons.delete'))
                    }
                    disabled={deleteBlocked || !canWrite || deleteMutation.isPending}
                    onClick={() => remove(role)}
                  />
                </div>
              </ListRow>
            )
          })}
        </ul>
      </List>
    )
  }

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={t('navigation:subTabs.settings.roles')}
        count={data ? roles.length : undefined}
        description={t('roles.subtitle')}
        actions={
          <Button variant="primary" leadingIcon={<IconPlus />} onClick={openCreate} disabled={!canWrite} title={noPermission}>
            {t('roles.add')}
          </Button>
        }
      />

      <ResultNotice result={result} onDismiss={clearResult} />

      {body}

      {formOpen && (
        <RoleFormDialog
          editing={editing}
          areas={areas}
          name={name}
          description={description}
          selected={selected}
          onName={setName}
          onDescription={setDescription}
          onToggle={toggle}
          myRoleId={me?.role_id}
          canWrite={canWrite}
          pending={createMutation.isPending || updateMutation.isPending}
          error={formError}
          onSave={save}
          onClose={closeForm}
        />
      )}
    </div>
  )
}
