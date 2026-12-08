import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import type { Role } from '../../types/rbac'
import { useDiscardGuard } from '../../hooks/useDiscardGuard'
import { Button, Checkbox, Field, Input, ModalBody, ModalFooter, ModalHeader, ModalShell, Notice } from '../ui'
import { roleDescription, roleLabel } from './roleLabel'

interface MatrixProps {
  areas: { Key: string; Verbs: string[] }[]
  selected: Set<string>
  readOnly: boolean
  onToggle: (permission: string, checked: boolean) => void
}

/** The area × verb grid. Rendered from the server's area table (not a hardcoded
 *  list) so a permission added server-side shows up without a UI change. */
/** Header cells stay at the top of the dialog body while the matrix scrolls, so the
 *  verb a checkbox stands for is always in view. Sticky stops at the scroll area's
 *  padding edge, so -top-2.5 cancels ModalBody's surface `pt-2.5`; with top-0 the rows
 *  show through a 10px strip above the header. The line under them is a shadow: a
 *  collapsed table border stays behind when the cell sticks. */
const stickyHead = 'sticky -top-2.5 z-[1] bg-well shadow-[inset_0_-1px_0_var(--border-subtle)]'

function PermissionMatrix({ areas, selected, readOnly, onToggle }: MatrixProps) {
  const { t } = useTranslation('settings')
  const allVerbs = ['read', 'write', 'delete', 'create', 'restore']
  const usedVerbs = allVerbs.filter((v) => areas.some((a) => a.Verbs.includes(v)))

  return (
    // overflow-clip, not overflow-auto: a scrolling wrapper would capture the sticky
    // header, which has to stick to the dialog body's scroll area instead. All
    // columns fit at 390, so nothing needs a horizontal scroll.
    <div className="overflow-clip rounded-control border border-subtle">
      <table className="w-full text-body">
        <thead>
          <tr>
            <th scope="col" className={`${stickyHead} ps-3 pe-2 py-2 text-start text-label font-semibold text-fg-muted`}>
              {t('roles.area')}
            </th>
            {usedVerbs.map((v) => (
              <th key={v} scope="col" className={`${stickyHead} px-1 py-2 text-center text-caption font-semibold text-fg-muted sm:px-3 sm:text-label`}>
                {t(`roles.verbs.${v}`)}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-subtle">
          {areas.map((area) => {
            const areaName = t(`roles.areas.${area.Key}`, { defaultValue: area.Key })
            return (
              <tr key={area.Key}>
                <th scope="row" className="ps-3 pe-2 py-2 text-start font-normal text-fg">
                  {areaName}
                </th>
                {usedVerbs.map((verb) => {
                  const perm = `${area.Key}:${verb}`
                  const supported = area.Verbs.includes(verb)
                  return (
                    <td key={verb} className="px-1 py-2 text-center sm:px-3">
                      {supported ? (
                        <Checkbox
                          aria-label={`${areaName} ${t(`roles.verbs.${verb}`)}`}
                          data-permission={perm}
                          checked={selected.has(perm)}
                          disabled={readOnly}
                          onChange={(e) => onToggle(perm, e.target.checked)}
                          className="align-middle"
                        />
                      ) : (
                        <span aria-hidden="true" className="text-fg-disabled">
                          –
                        </span>
                      )}
                    </td>
                  )
                })}
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

interface RoleFormDialogProps {
  /** The role being edited or viewed; null when creating. */
  editing: Role | null
  areas: { Key: string; Verbs: string[] }[]
  name: string
  description: string
  selected: Set<string>
  onName: (v: string) => void
  onDescription: (v: string) => void
  onToggle: (permission: string, checked: boolean) => void
  /** The signed-in user's role id, to warn before they edit their own role. */
  myRoleId?: string
  /** role:write; without it every role opens read-only. */
  canWrite: boolean
  pending: boolean
  error: string | null
  onSave: () => void
  onClose: () => void
}

export function RoleFormDialog({
  editing,
  areas,
  name,
  description,
  selected,
  onName,
  onDescription,
  onToggle,
  myRoleId,
  canWrite,
  pending,
  error,
  onSave,
  onClose,
}: RoleFormDialogProps) {
  const { t } = useTranslation(['settings', 'common'])
  const titleId = useId()
  const readOnly = !!editing?.is_builtin || !canWrite
  const requestClose = useDiscardGuard(
    JSON.stringify([name, description, [...selected].sort()]),
    onClose,
    { title: t('roles.discardConfirm'), confirmLabel: t('common:buttons.discard') },
    pending || readOnly,
  )

  return (
    <ModalShell
      isOpen
      onClose={requestClose}
      closeOnBackdrop={readOnly}
      panelClassName="max-w-2xl"
      labelledById={titleId}
      bodyScroll
    >
      <ModalHeader
        titleId={titleId}
        title={editing ? (readOnly ? t('roles.viewTitle') : t('roles.editTitle')) : t('roles.createTitle')}
        onClose={requestClose}
        closeLabel={t('common:buttons.close')}
      />
      <form
        onSubmit={(e) => {
          e.preventDefault()
          onSave()
        }}
        className="flex min-h-0 flex-1 flex-col"
      >
        <ModalBody variant="surface">
          {editing?.is_builtin ? <Notice>{t('roles.builtinHint')}</Notice> : readOnly && <Notice>{t('common:noPermission')}</Notice>}
          {/* Said before saving: a change reaches people who are signed in. */}
          {!readOnly && editing && editing.id === myRoleId && <Notice tone="warning">{t('roles.ownRoleWarning')}</Notice>}
          {!readOnly && editing && editing.id !== myRoleId && !!editing.user_count && (
            <Notice tone="warning">{t('roles.affectsUsers', { count: editing.user_count })}</Notice>
          )}

          <Field label={t('roles.name')}>
            <Input
              type="text"
              data-testid="role-name"
              value={readOnly ? roleLabel(name, t) : name}
              onChange={(e) => onName(e.target.value)}
              disabled={readOnly}
            />
          </Field>
          <Field label={t('roles.description')}>
            <Input
              type="text"
              data-testid="role-description"
              value={editing?.is_builtin ? roleDescription(editing, t) : description}
              onChange={(e) => onDescription(e.target.value)}
              disabled={readOnly}
            />
          </Field>

          {editing?.is_superuser ? (
            <Notice tone="warning">{t('roles.superuserHint')}</Notice>
          ) : (
            <PermissionMatrix areas={areas} selected={selected} readOnly={readOnly} onToggle={onToggle} />
          )}

          {error && (
            <Notice role="alert" tone="danger">
              {error}
            </Notice>
          )}
        </ModalBody>
        <ModalFooter>
          <Button type="button" onClick={onClose}>
            {readOnly ? t('common:buttons.close') : t('common:buttons.cancel')}
          </Button>
          {!readOnly && (
            <Button type="submit" variant="primary" disabled={!name.trim()} loading={pending}>
              {t('common:buttons.save')}
            </Button>
          )}
        </ModalFooter>
      </form>
    </ModalShell>
  )
}
