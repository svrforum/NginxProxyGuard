import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import type { Role } from '../../types/rbac'
import { useDiscardGuard } from '../../hooks/useDiscardGuard'
import { Button, Field, Input, ModalBody, ModalFooter, ModalHeader, ModalShell, Notice, Select } from '../ui'
import { roleLabel } from './roleLabel'

interface UserCreateDialogProps {
  roles: Role[]
  username: string
  password: string
  roleId: string
  onUsername: (v: string) => void
  onPassword: (v: string) => void
  onRoleId: (v: string) => void
  pending: boolean
  error: string | null
  onSubmit: () => void
  onClose: () => void
}

export function UserCreateDialog({
  roles,
  username,
  password,
  roleId,
  onUsername,
  onPassword,
  onRoleId,
  pending,
  error,
  onSubmit,
  onClose,
}: UserCreateDialogProps) {
  const { t } = useTranslation(['settings', 'common'])
  const titleId = useId()
  // Esc and × ask before typed input is thrown away; Cancel stays a plain close.
  const requestClose = useDiscardGuard(
    JSON.stringify([username, password]),
    onClose,
    { title: t('users.discardConfirm'), confirmLabel: t('common:buttons.discard') },
    pending,
  )

  return (
    <ModalShell isOpen onClose={requestClose} closeOnBackdrop={false} panelClassName="max-w-md" labelledById={titleId}>
      <ModalHeader titleId={titleId} title={t('users.createTitle')} onClose={requestClose} closeLabel={t('common:buttons.close')} />
      <form
        onSubmit={(e) => {
          e.preventDefault()
          onSubmit()
        }}
      >
        <ModalBody variant="surface">
          <Field label={t('users.username')}>
            <Input
              type="text"
              data-testid="new-username"
              autoComplete="off"
              value={username}
              onChange={(e) => onUsername(e.target.value)}
            />
          </Field>
          <Field label={t('users.password')} hint={t('users.passwordHint')}>
            <Input
              type="password"
              data-testid="new-password"
              autoComplete="new-password"
              value={password}
              onChange={(e) => onPassword(e.target.value)}
            />
          </Field>
          <Field label={t('users.role')}>
            <Select data-testid="new-user-role" value={roleId} onChange={(e) => onRoleId(e.target.value)}>
              {roles.map((r) => (
                <option key={r.id} value={r.id}>
                  {roleLabel(r.name, t)}
                </option>
              ))}
            </Select>
          </Field>
          {error && (
            <Notice role="alert" tone="danger">
              {error}
            </Notice>
          )}
        </ModalBody>
        <ModalFooter>
          <Button type="button" onClick={onClose}>
            {t('common:buttons.cancel')}
          </Button>
          <Button type="submit" variant="primary" disabled={!username || !password || !roleId} loading={pending}>
            {t('common:buttons.create')}
          </Button>
        </ModalFooter>
      </form>
    </ModalShell>
  )
}

interface UserPasswordDialogProps {
  username: string
  password: string
  onPassword: (v: string) => void
  pending: boolean
  error: string | null
  onSubmit: () => void
  onClose: () => void
}

export function UserPasswordDialog({ username, password, onPassword, pending, error, onSubmit, onClose }: UserPasswordDialogProps) {
  const { t } = useTranslation(['settings', 'common'])
  const titleId = useId()
  const requestClose = useDiscardGuard(
    password,
    onClose,
    { title: t('users.discardConfirm'), confirmLabel: t('common:buttons.discard') },
    pending,
  )

  return (
    <ModalShell isOpen onClose={requestClose} closeOnBackdrop={false} panelClassName="max-w-md" labelledById={titleId}>
      <ModalHeader
        titleId={titleId}
        title={t('users.resetTitle')}
        subtitle={t('users.resetMessage', { username })}
        onClose={requestClose}
        closeLabel={t('common:buttons.close')}
      />
      <form
        onSubmit={(e) => {
          e.preventDefault()
          onSubmit()
        }}
      >
        <ModalBody variant="surface">
          <Field label={t('users.password')}>
            <Input
              type="password"
              data-testid="reset-password"
              autoComplete="new-password"
              value={password}
              onChange={(e) => onPassword(e.target.value)}
            />
          </Field>
          {/* Said before saving: the reset signs the user out everywhere. */}
          <Notice tone="warning">{t('users.resetHint')}</Notice>
          {error && (
            <Notice role="alert" tone="danger">
              {error}
            </Notice>
          )}
        </ModalBody>
        <ModalFooter>
          <Button type="button" onClick={onClose}>
            {t('common:buttons.cancel')}
          </Button>
          <Button type="submit" variant="primary" disabled={!password} loading={pending}>
            {t('common:buttons.save')}
          </Button>
        </ModalFooter>
      </form>
    </ModalShell>
  )
}
