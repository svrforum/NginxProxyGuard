import { useTranslation } from 'react-i18next';
import { movableName } from './dnsListField';
import { Button, IconButton, IconX } from '../../ui';

interface IgnoredEntriesProps {
  /**
   * Entries of a list's IP field that the configs leave out (the GET's
   * *_ignored), still in the field: not an address, saved by an older version.
   */
  entries: string[];
  /** Moves an entry out of the IP field into the domains, as name. */
  onMove: (entry: string, name: string) => void;
  /** Removes an entry from the IP field. */
  onRemove: (entry: string) => void;
  /** Read-only: the entries without their buttons. */
  disabled?: boolean;
}

/**
 * "Entries not applied" of an IP field (#320): what an older version saved
 * there that is not an address, such as a DDNS name, which nginx never used.
 * Each stays as it is until the operator acts: "Move to domain" (only for an
 * entry that passes the name rules) turns it into a domain, so an unrelated
 * save never starts trusting a name.
 */
export function IgnoredEntries({ entries, onMove, onRemove, disabled = false }: IgnoredEntriesProps) {
  const { t } = useTranslation('dnsEntries');
  if (entries.length === 0) return null;

  return (
    <div data-testid="dns-ignored-entries" className="rounded-control bg-warning-subtle px-3.5 py-3">
      <h5 className="text-label text-warning">{t('ignored.title')}</h5>
      <p className="mt-0.5 text-caption text-fg-muted">{t('ignored.help')}</p>
      <ul className="mt-2 space-y-1.5">
        {entries.map((entry) => {
          const name = movableName(entry);
          return (
            <li key={entry} data-testid="dns-ignored-entry" data-entry={entry} className="flex flex-wrap items-center gap-2 text-sm">
              <span className="min-w-0 break-all font-mono text-fg">{entry}</span>
              {!disabled && (
                <span className="ms-auto flex items-center gap-1">
                  {name && (
                    <Button size="sm" onClick={() => onMove(entry, name)}>
                      {t('ignored.move')}
                    </Button>
                  )}
                  <IconButton
                    variant="ghost"
                    size="sm"
                    icon={<IconX />}
                    onClick={() => onRemove(entry)}
                    aria-label={t('ignored.remove')}
                    title={t('ignored.remove')}
                  />
                </span>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}
