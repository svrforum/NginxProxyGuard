import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  assignUserRole,
  createUser,
  deleteUser,
  listRoles,
  listUsers,
  setUserPassword,
} from '../../api/rbac'
import type { UserSummary } from '../../types/rbac'
import { usePermissions } from '../../hooks/usePermissions'
import { UserDetailModal } from './UserDetailModal'
import { UserCreateDialog, UserPasswordDialog } from './UserDialogs'
import { roleLabel } from './roleLabel'
import { ResultNotice } from './ResultNotice'
import { useActionResult } from './useActionResult'
import { ErrorBanner } from '../proxy-host-list/ErrorBanner'
import { formatDateTime } from '../../utils/dateTime'
import {
  Badge,
  Button,
  Card,
  EmptyState,
  IconButton,
  IconLock,
  IconPlus,
  IconTrash,
  List,
  ListRow,
  Notice,
  PageHeader,
  Select,
  Skeleton,
  useConfirm,
} from '../ui'

export default function UserManager() {
  const { t } = useTranslation(['settings', 'common', 'navigation'])
  const queryClient = useQueryClient()
  const confirm = useConfirm()
  const { user: me, can } = usePermissions()
  const canWrite = can('user:write')
  // The role picker lists roles, which is role:read; without it the row shows the name only.
  const canListRoles = can('role:read')
  const noPermission = canWrite ? undefined : t('common:noPermission')

  const [creating, setCreating] = useState(false)
  const [newUsername, setNewUsername] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [newRoleId, setNewRoleId] = useState('')
  const [resetting, setResetting] = useState<UserSummary | null>(null)
  const [resetPassword, setResetPassword] = useState('')
  const [dialogError, setDialogError] = useState<string | null>(null)
  const [detailUserId, setDetailUserId] = useState<string | null>(null)
  const [result, setResult, clearResult] = useActionResult()

  const { data: usersData, isLoading, error: loadError, refetch } = useQuery({ queryKey: ['users'], queryFn: listUsers })
  const { data: rolesData } = useQuery({ queryKey: ['roles'], queryFn: listRoles, enabled: canListRoles })

  const roles = rolesData?.data ?? []
  const users = usersData?.data ?? []
  const roleName = (id: string) => roleLabel(roles.find((r) => r.id === id)?.name ?? '', t)

  const invalidate = () => queryClient.invalidateQueries({ queryKey: ['users'] })
  const failed = (e: Error) => setResult({ type: 'error', text: e.message })

  const createMutation = useMutation({
    mutationFn: createUser,
    onMutate: () => setDialogError(null),
    onSuccess: (_, req) => {
      invalidate()
      setCreating(false)
      setNewUsername('')
      setNewPassword('')
      setResult({ type: 'success', text: t('users.messages.created', { username: req.username }) })
    },
    onError: (e: Error) => setDialogError(e.message),
  })
  const assignMutation = useMutation({
    mutationFn: ({ id, roleId }: { id: string; roleId: string; username: string }) => assignUserRole(id, roleId),
    onMutate: clearResult,
    onSuccess: (_, v) => {
      invalidate()
      setResult({ type: 'success', text: t('users.messages.roleChanged', { username: v.username, role: roleName(v.roleId) }) })
    },
    onError: failed,
  })
  const passwordMutation = useMutation({
    mutationFn: ({ id, password }: { id: string; password: string; username: string }) => setUserPassword(id, password),
    onMutate: () => setDialogError(null),
    onSuccess: (_, v) => {
      invalidate()
      setResetting(null)
      setResetPassword('')
      setResult({ type: 'success', text: t('users.messages.passwordReset', { username: v.username }) })
    },
    onError: (e: Error) => setDialogError(e.message),
  })
  const deleteMutation = useMutation({
    mutationFn: (u: UserSummary) => deleteUser(u.id),
    onMutate: clearResult,
    onSuccess: (_, u) => {
      invalidate()
      setResult({ type: 'success', text: t('users.messages.deleted', { username: u.username }) })
    },
    onError: failed,
  })

  const changeRole = async (u: UserSummary, roleId: string) => {
    if (!roleId || roleId === u.role_id) return
    const ok = await confirm({
      title: t('users.roleConfirmTitle', { username: u.username, role: roleName(roleId) }),
      description: t('users.roleConfirmBody'),
      confirmLabel: t('users.roleConfirm'),
    })
    if (ok) assignMutation.mutate({ id: u.id, roleId, username: u.username })
  }

  const remove = async (u: UserSummary) => {
    const ok = await confirm({
      title: t('users.deleteConfirmTitle', { username: u.username }),
      description: (
        <>
          <p>{t('users.deleteConfirmBody')}</p>
          {/* The API token count is the part that silently breaks automation,
              so it is stated with the real number. (#222 D8) */}
          {!!u.api_token_count && (
            <Notice tone="warning" className="mt-3">
              {t('users.deleteTokenWarning', { count: u.api_token_count })}
            </Notice>
          )}
        </>
      ),
      confirmLabel: t('common:buttons.delete'),
      tone: 'danger',
    })
    if (ok) deleteMutation.mutate(u)
  }

  const openCreate = () => {
    setNewUsername('')
    setNewPassword('')
    setNewRoleId(roles[0]?.id ?? '')
    setDialogError(null)
    setCreating(true)
  }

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
        title={t('users.loadFailed')}
        detail={loadError instanceof Error ? loadError.message : undefined}
        onRetry={() => refetch()}
      />
    )
  } else if (users.length === 0) {
    body = (
      <Card padding="none">
        <EmptyState title={t('users.empty')} />
      </Card>
    )
  } else {
    body = (
      <List>
        <ul className="flex flex-col" data-testid="user-list">
          {users.map((u) => {
            const isSelf = me?.id === u.id
            return (
              <ListRow key={u.id} as="li" className="flex-wrap gap-y-2">
                <div className="flex min-w-0 flex-1 basis-56 flex-col gap-1">
                  <div className="flex min-w-0 flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setDetailUserId(u.id)}
                      className="min-w-0 truncate rounded-badge text-start text-[0.9375rem] font-semibold text-fg hover:text-accent hover:underline"
                      title={`${u.username} · ${t('users.openDetail')}`}
                    >
                      {u.username}
                    </button>
                    {isSelf && <Badge tone="accent">{t('users.you')}</Badge>}
                    {u.totp_enabled && <Badge tone="success">2FA</Badge>}
                    {u.must_change_password && <Badge tone="warning">{t('users.mustChangePassword')}</Badge>}
                  </div>
                  <div className="flex flex-wrap items-center gap-x-2 text-sm text-fg-muted tabular-nums">
                    <span>
                      {u.last_login_at
                        ? t('users.lastLoginAt', { when: formatDateTime(u.last_login_at) })
                        : t('users.neverLoggedIn')}
                    </span>
                    {!!u.api_token_count && (
                      <>
                        <span aria-hidden="true" className="text-fg-subtle">
                          ·
                        </span>
                        <span>{t('users.apiTokens', { count: u.api_token_count })}</span>
                      </>
                    )}
                  </div>
                </div>

                <div className="flex shrink-0 items-center gap-1">
                  {/* Changing your own role is refused server-side, so it is
                      disabled here rather than offering an action that 409s. */}
                  {canListRoles ? (
                    <div className="w-44">
                      <Select
                        size="sm"
                        aria-label={t('users.roleFor', { username: u.username })}
                        data-testid={`role-for-${u.username}`}
                        title={isSelf ? t('users.cannotChangeOwnRole') : noPermission}
                        value={u.role_id ?? ''}
                        disabled={isSelf || !canWrite || assignMutation.isPending}
                        onChange={(e) => changeRole(u, e.target.value)}
                      >
                        {roles.map((r) => (
                          <option key={r.id} value={r.id}>
                            {roleLabel(r.name, t)}
                          </option>
                        ))}
                      </Select>
                    </div>
                  ) : (
                    <Badge className="me-2">{roleLabel(u.role_name, t)}</Badge>
                  )}
                  <IconButton
                    variant="ghost"
                    size="sm"
                    icon={<IconLock />}
                    aria-label={`${t('users.resetPassword')}: ${u.username}`}
                    title={noPermission ?? t('users.resetPassword')}
                    disabled={!canWrite}
                    onClick={() => {
                      setResetting(u)
                      setResetPassword('')
                      setDialogError(null)
                    }}
                  />
                  <IconButton
                    variant="ghost"
                    size="sm"
                    icon={<IconTrash />}
                    aria-label={`${t('common:buttons.delete')}: ${u.username}`}
                    title={noPermission ?? (isSelf ? t('users.cannotDeleteSelf') : t('common:buttons.delete'))}
                    disabled={isSelf || !canWrite || deleteMutation.isPending}
                    onClick={() => remove(u)}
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
        title={t('navigation:subTabs.settings.users')}
        count={usersData ? users.length : undefined}
        description={t('users.subtitle')}
        actions={
          <Button
            variant="primary"
            leadingIcon={<IconPlus />}
            onClick={openCreate}
            disabled={!canWrite || roles.length === 0}
            title={noPermission}
          >
            {t('users.add')}
          </Button>
        }
      />

      <ResultNotice result={result} onDismiss={clearResult} />

      {body}

      <UserDetailModal userId={detailUserId} onClose={() => setDetailUserId(null)} />

      {creating && (
        <UserCreateDialog
          roles={roles}
          username={newUsername}
          password={newPassword}
          roleId={newRoleId}
          onUsername={setNewUsername}
          onPassword={setNewPassword}
          onRoleId={setNewRoleId}
          pending={createMutation.isPending}
          error={dialogError}
          onSubmit={() => createMutation.mutate({ username: newUsername, password: newPassword, role_id: newRoleId })}
          onClose={() => setCreating(false)}
        />
      )}

      {resetting && (
        <UserPasswordDialog
          username={resetting.username}
          password={resetPassword}
          onPassword={setResetPassword}
          pending={passwordMutation.isPending}
          error={dialogError}
          onSubmit={() => passwordMutation.mutate({ id: resetting.id, password: resetPassword, username: resetting.username })}
          onClose={() => setResetting(null)}
        />
      )}
    </div>
  )
}
