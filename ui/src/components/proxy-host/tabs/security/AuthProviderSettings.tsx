import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import { Field, Select, Textarea } from '../../../ui';

interface Props {
  availableAuthProviders: Array<{ id: string; name: string; type: string }>;
  selectedProviderId: string;
  bypassPaths: string[];
  challengeActive: boolean; // geo/cloud challenge currently enabled
  onSelect: (id: string) => void;
  onBypassChange: (paths: string[]) => void;
}

export function AuthProviderSettings({ availableAuthProviders, selectedProviderId, bypassPaths, challengeActive, onSelect, onBypassChange }: Props) {
  const { t } = useTranslation('authProvider');
  const fid = useId();
  // Mirror the server-side rule (model.ValidateAuthBypassPath): must start with
  // "/" and contain no whitespace or nginx-breaking chars. Surface invalid lines
  // inline so the user isn't surprised by a 400 on save. (#181 follow-up)
  const invalid = bypassPaths.filter((p) => !/^\/[^\s;{}#]*$/.test(p));
  return (
    <>
      <Field label={t('title')} hint={challengeActive ? <span className="text-warning">{t('help.challengeConflict')}</span> : undefined}>
        <Select value={selectedProviderId} disabled={challengeActive} onChange={(e) => onSelect(e.target.value)}>
          <option value="">{availableAuthProviders.length === 0 ? t('list.empty') : t('list.none')}</option>
          {availableAuthProviders.map((p) => (
            <option key={p.id} value={p.id}>{p.name} ({p.type})</option>
          ))}
        </Select>
      </Field>
      {selectedProviderId && (
        <Field
          htmlFor={`${fid}-bypass`}
          label={t('form.bypassPaths')}
          error={invalid.length > 0 ? t('form.bypassPathsInvalid', { paths: invalid.join(', ') }) : undefined}
        >
          <Textarea
            id={`${fid}-bypass`}
            value={bypassPaths.join('\n')}
            onChange={(e) => onBypassChange(e.target.value.split('\n').map((s) => s.trim()).filter(Boolean))}
            rows={3}
            spellCheck={false}
            placeholder="/api&#10;/healthz"
            className="font-mono"
          />
        </Field>
      )}
    </>
  );
}
