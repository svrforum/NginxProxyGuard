import { useState, type KeyboardEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { isIPOrCIDR } from '../../proxy-host/tabs/security/priorityAllowEntries';
import { Button, IconX, Input } from '../../ui';
import { normalizeDnsName, toAsciiName } from './dnsName';
import { dnsErrorTextKey, type DnsNamesError } from './dnsListField';

interface DnsNameInputProps {
  /** The names as they are sent and stored: lower case, xn-- for a non-ASCII name. */
  names: string[];
  onChange: (names: string[]) => void;
  /**
   * A save's refusals. One with a name marks that chip (and goes away with
   * it); one without is about the list, such as the domain limit.
   */
  errors?: readonly DnsNamesError[];
  /** Holds adding and removing (a save on its way); the text box keeps its focus. */
  disabled?: boolean;
  /** Without the list's write permission: the chips only. */
  readOnly?: boolean;
}

const CHIP = 'inline-flex h-7 max-w-full items-center gap-1 rounded-full ps-2.5 pe-1 text-caption';
const CHIP_OK = 'bg-chip text-fg';
const CHIP_BAD = 'bg-danger-subtle text-danger';

/**
 * The chip input of a list's domains (#320, spec §15.1).
 *
 * What is typed is checked as typed first (toAsciiName): the URL parser that
 * makes the xn-- form drops a user part, a path or a port without a word, so
 * "ü@evil.example" would quietly become "evil.example". An IP address is sent
 * back to the IP field. A chip shows the name that is sent and trusted, with
 * what was typed as its tooltip. The server checks the same rules; a name it
 * refuses comes back through errors and marks its chip.
 *
 * Enter adds the name and never submits the form around the input.
 */
export function DnsNameInput({ names, onChange, errors = [], disabled = false, readOnly = false }: DnsNameInputProps) {
  const { t } = useTranslation('dnsEntries');
  const [draft, setDraft] = useState('');
  const [inputError, setInputError] = useState<string | null>(null);
  // What was typed for a name added here, shown as its chip's tooltip.
  const [typed, setTyped] = useState<Record<string, string>>({});

  const errorText = (e: DnsNamesError) => {
    const key = dnsErrorTextKey(e.code);
    return key ? t(key, { detail: e.message ?? '' }) : (e.message ?? '');
  };
  const chipErrors = new Map<string, DnsNamesError>();
  for (const e of errors) {
    if (e.name && names.includes(e.name) && !chipErrors.has(e.name)) chipErrors.set(e.name, e);
  }
  const listErrors = errors.filter((e) => !e.name);

  const add = () => {
    const raw = draft.trim();
    if (raw === '' || disabled) return;
    if (isIPOrCIDR(raw)) {
      setInputError(t('input.ipInNameField'));
      return;
    }
    const result = toAsciiName(raw);
    if ('code' in result) {
      setInputError(t(`nameErrors.${result.code}`));
      return;
    }
    if (names.includes(result.ascii)) {
      setInputError(t('input.duplicate'));
      return;
    }
    if (raw !== result.ascii) setTyped((prev) => ({ ...prev, [result.ascii]: raw }));
    onChange([...names, result.ascii]);
    setDraft('');
    setInputError(null);
  };

  const onKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      add();
    }
  };

  // A non-ASCII name is sent in its xn-- form: say so before it is added.
  const preview = draft.trim() === '' ? null : toAsciiName(draft);
  const savedAs = preview && 'ascii' in preview && preview.ascii !== normalizeDnsName(draft) ? preview.ascii : null;

  return (
    <div data-testid="dns-name-input" className="flex min-w-0 flex-col gap-2">
      {names.length > 0 ? (
        <ul className="flex flex-wrap gap-1.5">
          {names.map((name) => {
            const raw = typed[name];
            return (
              <li
                key={name}
                data-testid="dns-name-chip"
                data-hostname={name}
                title={raw ? t('input.typed', { raw }) : name}
                className={`${CHIP} ${chipErrors.has(name) ? CHIP_BAD : CHIP_OK}`}
              >
                <span className="break-all font-mono">{name}</span>
                {!readOnly && (
                  <button
                    type="button"
                    disabled={disabled}
                    onClick={() => onChange(names.filter((n) => n !== name))}
                    aria-label={t('input.remove', { name })}
                    title={t('input.remove', { name })}
                    className="inline-grid size-5 place-items-center rounded-full text-fg-subtle transition-[background-color,color] duration-150 ease-out enabled:hover:bg-control-hover enabled:hover:text-fg disabled:cursor-not-allowed disabled:text-fg-disabled"
                  >
                    <IconX size={12} strokeWidth={2.25} />
                  </button>
                )}
              </li>
            );
          })}
        </ul>
      ) : (
        <p className="text-caption text-fg-subtle">{t('input.empty')}</p>
      )}

      {[...chipErrors.entries()].map(([name, e]) => (
        <p key={name} role="alert" className="break-all text-caption text-danger">
          <span className="font-mono">{name}</span>: {errorText(e)}
        </p>
      ))}
      {listErrors.map((e, i) => (
        <p key={i} role="alert" className="break-all text-caption text-danger">
          {errorText(e)}
        </p>
      ))}

      {!readOnly && (
        <div className="flex flex-col gap-1">
          <div className="flex gap-2">
            <Input
              type="text"
              value={draft}
              onChange={(e) => {
                setDraft(e.target.value);
                setInputError(null);
              }}
              onKeyDown={onKeyDown}
              placeholder={t('input.placeholder')}
              aria-label={t('field.title')}
              invalid={!!inputError}
              autoComplete="off"
              spellCheck={false}
              className="flex-1"
            />
            <Button onClick={add} disabled={disabled || draft.trim() === ''}>
              {t('input.add')}
            </Button>
          </div>
          {inputError ? (
            <p role="alert" className="text-caption text-danger">
              {inputError}
            </p>
          ) : (
            savedAs && (
              <p className="break-all font-mono text-caption text-fg-subtle">
                {t('input.savedAs', { name: savedAs })}
              </p>
            )
          )}
        </div>
      )}
    </div>
  );
}
