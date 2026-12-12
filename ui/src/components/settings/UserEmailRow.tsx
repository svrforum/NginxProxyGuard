import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { setUserEmail } from '../../api/rbac'
import { Badge, Button, Input } from '../ui'
import { usePermissions } from '../../hooks/usePermissions'

/** Addresses NPG makes up for accounts that were never given one. They keep the
 *  column populated but can never match an identity provider, so the row says
 *  so rather than presenting them as a working address.
 *
 *  Two forms exist: `<username>@localhost`, which the current seed and every
 *  admin-created account without an address get, and `admin@nginx-guard.local`,
 *  which older installs were seeded with. (#240) */
function isPlaceholder(email: string): boolean {
  return email.endsWith('@localhost') || email === 'admin@nginx-guard.local'
}

/**
 * The address SSO links this account by, with an inline edit.
 *
 * Editing is admin-only on the server, deliberately: SSO matches a verified
 * provider email to a local account and then syncs the role from the provider's
 * groups, so a user able to set their own address could claim an
 * administrator's before that administrator first signs in.
 */
export function UserEmailRow({ userId, email }: { userId: string; email: string }) {
  const { t } = useTranslation(['settings', 'common'])
  const queryClient = useQueryClient()
  const canWrite = usePermissions().can('user:write')
  const [editing, setEditing] = useState(false)
  const [value, setValue] = useState(email)
  const [error, setError] = useState('')

  const save = useMutation({
    mutationFn: () => setUserEmail(userId, value.trim()),
    onSuccess: () => {
      setEditing(false)
      setError('')
      queryClient.invalidateQueries({ queryKey: ['user-detail', userId] })
    },
    onError: (e: unknown) => setError(e instanceof Error ? e.message : t('users.emailSaveFailed')),
  })

  if (editing) {
    return (
      <div className="py-2">
        <form
          onSubmit={(e) => {
            e.preventDefault()
            save.mutate()
          }}
          className="flex flex-wrap items-center gap-2"
        >
          <div className="min-w-0 flex-1 basis-56">
            <Input
              type="email"
              size="sm"
              value={value}
              autoFocus
              aria-label={t('users.email')}
              aria-invalid={error ? true : undefined}
              onChange={(e) => setValue(e.target.value)}
              placeholder={t('users.emailPlaceholder')}
            />
          </div>
          <Button type="submit" variant="primary" size="sm" disabled={!value.trim() || value.trim() === email} loading={save.isPending}>
            {t('common:buttons.save')}
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={() => {
              setEditing(false)
              setValue(email)
              setError('')
            }}
          >
            {t('common:buttons.cancel')}
          </Button>
        </form>
        {error && (
          <p role="alert" className="mt-1.5 text-caption text-danger">
            {error}
          </p>
        )}
      </div>
    )
  }

  return (
    <div className="flex items-center justify-between gap-2 py-2">
      <span className="text-body text-fg-muted">{t('users.email')}</span>
      <span className="flex min-w-0 items-center gap-2">
        <span className="truncate font-mono text-sm text-fg" title={email}>
          {email || '—'}
        </span>
        {isPlaceholder(email) && (
          <Badge tone="warning" className="shrink-0" title={t('users.emailPlaceholderHint')}>
            {t('users.emailPlaceholderBadge')}
          </Badge>
        )}
        <Button
          variant="ghost"
          size="sm"
          onClick={() => setEditing(true)}
          disabled={!canWrite}
          title={canWrite ? undefined : t('common:noPermission')}
        >
          {t('common:buttons.edit')}
        </Button>
      </span>
    </div>
  )
}
