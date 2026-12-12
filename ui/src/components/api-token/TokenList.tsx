import { useTranslation } from 'react-i18next';
import type { APIToken } from '../../api/api-tokens';
import type { TokenFormData } from './types';
import type { PermissionsData } from './TokenPermissionPicker';
import { TokenEditForm } from './TokenEditForm';
import { formatDateTime } from '../../utils/dateTime';
import { Badge, Button, EmptyState, IconButton, IconLock, IconMore, IconTrash, Menu, MenuItem } from '../ui';

interface TokenListProps {
  tokens: APIToken[];
  permissionsData?: PermissionsData;
  editingToken: string | null;
  editData: Partial<TokenFormData>;
  setEditData: React.Dispatch<React.SetStateAction<Partial<TokenFormData>>>;
  editSelectedGroup: string | null;
  setEditSelectedGroup: (group: string | null) => void;
  updatePending: boolean;
  updateError?: string | null;
  onStartEdit: (token: APIToken) => void;
  onCancelEdit: () => void;
  onUpdate: (id: string) => void;
  onRevoke: (token: APIToken) => void;
  onDelete: (token: APIToken) => void;
  canWrite: boolean;
}

function TokenStatus({ token }: { token: APIToken }) {
  const { t } = useTranslation('settings');
  if (token.is_expired) return <Badge tone="danger" dot>{t('apiTokens.status.expired')}</Badge>;
  if (token.is_active) return <Badge tone="success" dot>{t('apiTokens.status.active')}</Badge>;
  return <Badge dot>{t('apiTokens.status.revoked')}</Badge>;
}

export function TokenList({
  tokens,
  permissionsData,
  editingToken,
  editData,
  setEditData,
  editSelectedGroup,
  setEditSelectedGroup,
  updatePending,
  updateError,
  onStartEdit,
  onCancelEdit,
  onUpdate,
  onRevoke,
  onDelete,
  canWrite,
}: TokenListProps) {
  const { t } = useTranslation(['settings', 'common']);
  const noPermission = canWrite ? undefined : t('common:noPermission');

  if (tokens.length === 0) {
    return (
      <div data-testid="api-token-empty" className="rounded-card border border-subtle">
        <EmptyState icon={<IconLock />} title={t('apiTokens.table.empty')} />
      </div>
    );
  }

  return (
    <ul aria-label={t('apiTokens.title')} className="flex flex-col divide-y divide-subtle rounded-card border border-subtle">
      {tokens.map((token) => {
        const editing = editingToken === token.id;
        const perms = editing ? (editData.permissions ?? token.permissions) : token.permissions;
        return (
          <li key={token.id} data-testid="api-token-row" className="flex min-w-0 flex-col">
            <div className="flex min-w-0 flex-wrap items-start gap-x-4 gap-y-2 px-3.5 py-3">
              <div className="flex min-w-0 flex-1 basis-64 flex-col gap-1.5">
                <div className="flex min-w-0 flex-wrap items-center gap-2">
                  <span title={token.name} className="min-w-0 truncate text-[0.9375rem] font-semibold text-fg">
                    {token.name}
                  </span>
                  <TokenStatus token={token} />
                </div>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-fg-muted">
                  <code className="rounded-badge bg-chip px-1.5 py-0.5 font-mono text-caption text-fg-muted">
                    {token.token_prefix}...
                  </code>
                  <span data-testid="api-token-last-used" className="tabular-nums">
                    {t('apiTokens.table.lastUsed')}:{' '}
                    {token.last_used_at ? (
                      <>
                        {formatDateTime(token.last_used_at)}
                        {token.last_used_ip && <span className="font-mono"> · {token.last_used_ip}</span>}
                      </>
                    ) : (
                      t('apiTokens.status.never')
                    )}
                  </span>
                </div>
                <div className="flex flex-wrap gap-1">
                  {perms.slice(0, 3).map((perm) => (
                    <Badge key={perm} tone="accent">
                      {t(`apiTokens.permissions.${perm}`, { defaultValue: perm, nsSeparator: false })}
                    </Badge>
                  ))}
                  {perms.length > 3 && (
                    <Badge>
                      +{perms.length - 3} {t('apiTokens.more')}
                    </Badge>
                  )}
                </div>
              </div>
              <div className="flex shrink-0 items-center gap-1">
                <Button
                  variant="ghost"
                  size="sm"
                  aria-expanded={editing}
                  onClick={() => (editing ? onCancelEdit() : onStartEdit(token))}
                  disabled={!canWrite}
                  title={noPermission}
                >
                  {t('apiTokens.buttons.edit')}
                </Button>
                {token.is_active && !token.is_expired && (
                  <Button variant="ghost" size="sm" onClick={() => onRevoke(token)} disabled={!canWrite} title={noPermission}>
                    {t('apiTokens.buttons.revoke')}
                  </Button>
                )}
                <Menu
                  trigger={
                    <IconButton
                      variant="ghost"
                      size="sm"
                      icon={<IconMore />}
                      aria-label={t('apiTokens.buttons.moreActions')}
                      title={noPermission ?? t('apiTokens.buttons.moreActions')}
                      disabled={!canWrite}
                    />
                  }
                >
                  <MenuItem icon={<IconTrash />} danger onSelect={() => onDelete(token)}>
                    {t('apiTokens.buttons.delete')}
                  </MenuItem>
                </Menu>
              </div>
            </div>
            {editing && (
              <TokenEditForm
                token={token}
                permissionsData={permissionsData}
                editData={editData}
                setEditData={setEditData}
                editSelectedGroup={editSelectedGroup}
                setEditSelectedGroup={setEditSelectedGroup}
                pending={updatePending}
                error={updateError}
                onSave={() => onUpdate(token.id)}
                onCancel={onCancelEdit}
              />
            )}
          </li>
        );
      })}
    </ul>
  );
}
