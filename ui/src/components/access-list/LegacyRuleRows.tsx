import { useTranslation } from 'react-i18next';
import { Badge, Button, IconButton, IconX, Section } from '../ui';
import { canMoveToDomain, errorTextKey, type AccessRuleRow, type RowError } from './accessListItems';

interface LegacyRuleRowsProps {
  /** The legacy rows, in form order. */
  rows: AccessRuleRow[];
  errors: Record<string, RowError>;
  onMove: (key: string) => void;
  onRemove: (key: string) => void;
}

/**
 * Rules an older version saved with a name in the address (#320).
 * nginx never got the allows, and a deny is enforced as "deny all" in its place.
 * They are shown read-only and saved back unchanged; only "Move to domain" (an
 * allow whose name passes the rules) turns one into a domain entry, so an
 * unrelated save never creates new trust.
 */
export function LegacyRuleRows({ rows, errors, onMove, onRemove }: LegacyRuleRowsProps) {
  const { t } = useTranslation(['accessControl', 'dnsEntries']);
  if (rows.length === 0) return null;

  return (
    <Section title={t('form.legacyTitle')} description={t('form.legacyHelp')}>
      <ul className="flex flex-col gap-2.5">
        {rows.map((row) => {
          const error = errors[row.key];
          const key = error ? errorTextKey(error.code) : null;
          return (
            <li key={row.key} data-testid="legacy-rule" className="flex min-w-0 flex-col gap-1 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone={row.legacy === 'deny_all' ? 'danger' : 'warning'}>
                  {row.legacy === 'deny_all' ? t('form.legacyDenyAll') : t('form.legacyIgnored')}
                </Badge>
                <span className="min-w-0 font-mono break-all text-fg">
                  {row.directive} {row.address}
                </span>
                {row.description && <span className="text-fg-subtle">- {row.description}</span>}
                <span className="ms-auto flex items-center gap-1">
                  {canMoveToDomain(row) && (
                    <Button size="sm" onClick={() => onMove(row.key)}>
                      {t('form.moveToDomain')}
                    </Button>
                  )}
                  <IconButton
                    variant="ghost"
                    size="sm"
                    icon={<IconX />}
                    aria-label={t('form.removeLegacy')}
                    title={t('form.removeLegacy')}
                    onClick={() => onRemove(row.key)}
                  />
                </span>
              </div>
              {error && (
                <p className="text-caption text-danger">{key ? t(key, { detail: error.message ?? '' }) : error.message}</p>
              )}
            </li>
          );
        })}
      </ul>
    </Section>
  );
}
