import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import type { Certificate } from '../../types/certificate';
import { usePermissions } from '../../hooks/usePermissions';
import {
  Badge,
  Button,
  IconButton,
  IconDownload,
  IconEdit,
  IconEye,
  IconMore,
  IconRefresh,
  IconTrash,
  ListRow,
  Menu,
  MenuItem,
  Notice,
} from '../ui';
import { HOUR_MINUTE, formatDateTime } from '../../utils/dateTime';
import { ClampedText } from './ClampedText';
import { certificateFailure } from './failure';
import { DomainCell, ExpiryBadge, LinkedHostsCell, ProviderBadge, StatusBadge } from './CertificateBadges';

// One certificate in the list. Line one is the domain, line two the state
// (status, expiry, auto-renew, provider) and the dates, then the hosts that use
// it. A stored error sits under the row in full, so nobody has to open a
// dialog or hover a word to read why issuance or renewal failed.
//
// Frequent actions (view, renew or replace, download) are buttons with text
// from the container's 3xl width and icon-only below it; delete is in the menu.

interface CertificateRowProps {
  cert: Certificate;
  formatDate: (d?: string) => string;
  onView: () => void;
  onUpdate: () => void;
  onRenew: () => void;
  onRetry: () => void;
  onDownload: () => void;
  onDelete: () => void;
  onDismissError: () => void;
  downloading: boolean;
  renewPending: boolean;
  deletePending: boolean;
  dismissPending: boolean;
}

function RowAction({ icon, label, ...rest }: { icon: ReactNode; label: string } & Omit<Parameters<typeof Button>[0], 'children'>) {
  return (
    <Button
      variant="ghost"
      size="sm"
      leadingIcon={icon}
      aria-label={label}
      title={rest.title ?? label}
      className="@max-3xl:w-8 @max-3xl:px-0"
      {...rest}
    >
      <span className="hidden @3xl:inline">{label}</span>
    </Button>
  );
}

function StoredError({ cert, canWrite, canDismiss, onRetry, retryPending, onDismiss, dismissPending }: {
  cert: Certificate;
  canWrite: boolean;
  canDismiss: boolean;
  onRetry: () => void;
  retryPending: boolean;
  onDismiss: () => void;
  dismissPending: boolean;
}) {
  const { t, i18n } = useTranslation(['certificates', 'common', 'proxyHost']);
  // An issued certificate keeps working after a failed renewal: a warning, with
  // a way to clear it. A certificate in the error state never got issued.
  const renewalFailure = cert.status === 'issued';
  const ordered = cert.provider === 'letsencrypt';
  const again = cert.next_retry && new Date(cert.next_retry) > new Date()
    ? t('proxyHost:https.nextTry', { time: formatDateTime(cert.next_retry, HOUR_MINUTE, i18n.language) })
    : '';

  return (
    <Notice
      tone={renewalFailure ? 'warning' : 'danger'}
      className="col-span-full"
      action={
        renewalFailure ? (
          <Button size="sm" onClick={onDismiss} loading={dismissPending} disabled={!canDismiss} title={canDismiss ? undefined : t('common:noPermission')}>
            {t('list.dismissError')}
          </Button>
        ) : (
          ordered && (
            <Button size="sm" onClick={onRetry} loading={retryPending} disabled={!canWrite} title={canWrite ? undefined : t('common:noPermission')}>
              {t('proxyHost:https.retry')}
            </Button>
          )
        )
      }
    >
      <p className="font-semibold">{renewalFailure ? t('list.renewalFailed') : t('list.error')}</p>
      {ordered && <p className="mt-0.5">{[certificateFailure(t, cert.error_code), again].filter(Boolean).join(' ')}</p>}
      <ClampedText text={cert.error_message ?? ''} className="mt-0.5" />
    </Notice>
  );
}

export function CertificateRow({
  cert,
  formatDate,
  onView,
  onUpdate,
  onRenew,
  onRetry,
  onDownload,
  onDelete,
  onDismissError,
  downloading,
  renewPending,
  deletePending,
  dismissPending,
}: CertificateRowProps) {
  const { t } = useTranslation(['certificates', 'common']);
  const { can } = usePermissions();
  const canWrite = can('certificate:write');
  const canDelete = can('certificate:delete');
  const noPermission = t('common:noPermission');
  const issued = cert.status === 'issued';
  const days = cert.days_until_expiry;
  const hosts = cert.linked_hosts ?? [];
  const writeTitle = (label: string) => (canWrite ? label : noPermission);

  return (
    <ListRow
      as="li"
      interactive={false}
      data-testid="certificate-row"
      className="grid grid-cols-1 items-start gap-x-3 gap-y-2 py-3.5 @xl:grid-cols-[minmax(0,1fr)_auto]"
    >
      <div className="flex min-w-0 flex-col gap-2">
        <DomainCell domains={cert.domain_names} />
        <div className="flex flex-wrap items-center gap-1.5">
          <StatusBadge status={cert.status} />
          {issued && <ExpiryBadge days={days} title={`${t('list.expires')}: ${formatDate(cert.expires_at)}`} />}
          <ProviderBadge provider={cert.provider} />
          {cert.test && <Badge tone="warning" title={t('list.testHint')}>{t('list.test')}</Badge>}
          {cert.provider !== 'custom' && (
            <Badge>{cert.auto_renew ? t('detail.autoRenew') : `${t('detail.autoRenew')} ${t('common:status.off')}`}</Badge>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm text-fg-subtle">
          {cert.expires_at && (
            <span className="whitespace-nowrap tabular-nums">
              {t('list.expires')} {formatDate(cert.expires_at)}
            </span>
          )}
          <LinkedHostsCell hosts={hosts} label={t('detail.linkedHosts')} />
        </div>
      </div>

      {/* Under the details on a narrow screen (after any error), beside them from @xl. */}
      <div className="order-last -ms-2 flex items-center gap-0.5 @xl:order-none @xl:ms-0">
        <RowAction icon={<IconEye />} label={t('list.view')} onClick={onView} />
        {issued && cert.provider === 'custom' && (
          <RowAction
            icon={<IconEdit />}
            label={t('list.update')}
            title={writeTitle(t('list.update'))}
            disabled={!canWrite}
            onClick={onUpdate}
          />
        )}
        {issued && cert.provider !== 'custom' && (
          <RowAction
            icon={<IconRefresh />}
            label={t('list.renew')}
            title={writeTitle(t('list.renew'))}
            disabled={!canWrite || renewPending}
            onClick={onRenew}
          />
        )}
        {issued && (
          <RowAction
            icon={<IconDownload />}
            label={downloading ? t('list.downloading') : t('list.download')}
            title={canWrite ? undefined : t('list.downloadPublic')}
            loading={downloading}
            onClick={onDownload}
          />
        )}
        <Menu
          trigger={
            <IconButton
              variant="ghost"
              size="sm"
              icon={<IconMore />}
              aria-label={t('list.moreActions')}
              title={canDelete ? t('list.moreActions') : noPermission}
              disabled={!canDelete}
            />
          }
        >
          <MenuItem icon={<IconTrash />} danger disabled={deletePending} onSelect={onDelete}>
            {t('list.delete')}
          </MenuItem>
        </Menu>
      </div>

      {cert.error_message && (
        <StoredError
          cert={cert}
          canWrite={canWrite}
          canDismiss={canDelete}
          onRetry={onRetry}
          retryPending={renewPending}
          onDismiss={onDismissError}
          dismissPending={dismissPending}
        />
      )}
    </ListRow>
  );
}
