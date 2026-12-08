import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useState, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { getGeoRestriction, setGeoRestriction, deleteGeoRestriction, getCountryCodes } from '../api/access';
import type { CreateGeoRestrictionRequest } from '../types/access';
import { Badge, Button, Checkbox, IconX, Notice, Radio, SearchInput, Section, Skeleton, cx, useConfirm } from './ui';

interface GeoRestrictionPanelProps {
  proxyHostId: string;
}

// Not mounted anywhere at the moment: the host form's security tab carries
// the GeoIP restriction. Kept on the shared components and translated so it
// is not the one screen that talks English if it comes back.
export default function GeoRestrictionPanel({ proxyHostId }: GeoRestrictionPanelProps) {
  const { t } = useTranslation(['proxyHost', 'common']);
  const confirm = useConfirm();
  const queryClient = useQueryClient();
  const [isEditing, setIsEditing] = useState(false);
  const [mode, setMode] = useState<'whitelist' | 'blacklist'>('blacklist');
  const [selectedCountries, setSelectedCountries] = useState<string[]>([]);
  const [enabled, setEnabled] = useState(true);
  const [challengeMode, setChallengeMode] = useState(false);
  const [searchTerm, setSearchTerm] = useState('');
  const [error, setError] = useState('');
  const g = (key: string) => t(`form.security.geoip.${key}`);

  const { data: geoRestriction, isLoading: isLoadingGeo } = useQuery({
    queryKey: ['geo-restriction', proxyHostId],
    queryFn: () => getGeoRestriction(proxyHostId).catch(() => null),
  });

  const { data: countryCodes, isLoading: isLoadingCountries } = useQuery({
    queryKey: ['country-codes'],
    queryFn: getCountryCodes,
  });

  useEffect(() => {
    if (geoRestriction) {
      setMode(geoRestriction.mode);
      setSelectedCountries(geoRestriction.countries || []);
      setEnabled(geoRestriction.enabled);
      setChallengeMode(geoRestriction.challenge_mode || false);
    }
  }, [geoRestriction]);

  const failed = (err: unknown) => setError(err instanceof Error ? err.message : t('common:messages.saveFailed'));

  const saveMutation = useMutation({
    mutationFn: (data: CreateGeoRestrictionRequest) => setGeoRestriction(proxyHostId, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['geo-restriction', proxyHostId] });
      setIsEditing(false);
      setError('');
    },
    onError: failed,
  });

  const deleteMutation = useMutation({
    mutationFn: () => deleteGeoRestriction(proxyHostId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['geo-restriction', proxyHostId] });
      setSelectedCountries([]);
      setMode('blacklist');
      setEnabled(true);
      setChallengeMode(false);
      setError('');
    },
    onError: failed,
  });

  const handleSave = () => {
    if (selectedCountries.length === 0) {
      setError(g('noCountries'));
      return;
    }
    saveMutation.mutate({
      mode,
      countries: selectedCountries,
      enabled,
      challenge_mode: challengeMode,
    });
  };

  const handleDelete = async () => {
    const ok = await confirm({
      title: g('removeConfirm'),
      confirmLabel: t('common:buttons.remove'),
      tone: 'danger',
    });
    if (ok) deleteMutation.mutate();
  };

  const handleCancel = () => {
    setIsEditing(false);
    setError('');
    if (geoRestriction) {
      setMode(geoRestriction.mode);
      setSelectedCountries(geoRestriction.countries || []);
      setEnabled(geoRestriction.enabled);
      setChallengeMode(geoRestriction.challenge_mode || false);
    }
  };

  const toggleCountry = (code: string) => {
    setSelectedCountries(prev =>
      prev.includes(code)
        ? prev.filter(c => c !== code)
        : [...prev, code]
    );
  };

  const filteredCountries = countryCodes
    ? Object.entries(countryCodes).filter(([code, name]) =>
        code.toLowerCase().includes(searchTerm.toLowerCase()) ||
        name.toLowerCase().includes(searchTerm.toLowerCase())
      )
    : [];

  if (isLoadingGeo || isLoadingCountries) {
    return (
      <Section aria-busy="true">
        <Skeleton className="h-5 w-40" />
        <Skeleton className="h-16 w-full" />
      </Section>
    );
  }

  const hasRestriction = geoRestriction && geoRestriction.countries?.length > 0;

  return (
    <Section
      title={g('title')}
      description={!isEditing && !hasRestriction ? g('description') : undefined}
      action={
        !isEditing && (
          <div className="flex items-center gap-2">
            {hasRestriction && (
              <Button size="sm" variant="danger" onClick={handleDelete} loading={deleteMutation.isPending}>
                {t('common:buttons.remove')}
              </Button>
            )}
            <Button size="sm" onClick={() => setIsEditing(true)}>
              {hasRestriction ? t('common:buttons.edit') : t('common:buttons.configure')}
            </Button>
          </div>
        )
      }
    >
      {error && (
        <Notice tone="danger" role="alert">
          {error}
        </Notice>
      )}

      {!isEditing ? (
        hasRestriction && (
          <dl className="grid grid-cols-[auto_1fr] items-center gap-x-4 gap-y-2 text-sm">
            <dt className="text-fg-subtle">{g('mode')}</dt>
            <dd className="text-fg">{geoRestriction.mode === 'whitelist' ? g('modeAllowDescription') : g('modeBlockDescription')}</dd>
            <dt className="text-fg-subtle">{t('common:labels.status')}</dt>
            <dd>
              <Badge tone={geoRestriction.enabled ? 'success' : 'neutral'}>
                {geoRestriction.enabled ? t('common:status.enabled') : t('common:status.disabled')}
              </Badge>
            </dd>
            <dt className="text-fg-subtle">{g('challengeMode')}</dt>
            <dd className="text-fg">{geoRestriction.challenge_mode ? t('common:status.on') : t('common:status.off')}</dd>
            <dt className="self-start text-fg-subtle">
              {g('selectedCountries')} ({geoRestriction.countries?.length || 0})
            </dt>
            <dd className="flex flex-wrap gap-1">
              {geoRestriction.countries?.map(code => (
                <Badge key={code} title={countryCodes?.[code]}>
                  {code}
                </Badge>
              ))}
            </dd>
          </dl>
        )
      ) : (
        <div className="flex flex-col gap-4">
          <div role="radiogroup" aria-label={g('mode')} className="flex flex-wrap gap-x-5 gap-y-2">
            <Radio name={`geo-mode-${proxyHostId}`} checked={mode === 'blacklist'} onChange={() => setMode('blacklist')} label={g('modeBlockDescription')} />
            <Radio name={`geo-mode-${proxyHostId}`} checked={mode === 'whitelist'} onChange={() => setMode('whitelist')} label={g('modeAllowDescription')} />
          </div>

          <div className="flex flex-col gap-2">
            <Checkbox checked={enabled} onChange={(e) => setEnabled(e.target.checked)} label={g('enabled')} />
            <Checkbox checked={challengeMode} onChange={(e) => setChallengeMode(e.target.checked)} label={g('challengeMode')} />
            {challengeMode && <p className="ps-8 text-caption text-fg-subtle">{g('challengeModeDescription')}</p>}
          </div>

          <SearchInput
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            aria-label={g('searchCountries')}
            placeholder={g('searchCountries')}
          />

          {selectedCountries.length > 0 && (
            <div className="flex flex-col gap-1.5">
              <span className="text-label text-fg-muted">
                {g('selectedCountries')} ({selectedCountries.length})
              </span>
              <div className="flex flex-wrap gap-1.5">
                {selectedCountries.map(code => (
                  <span key={code} className="inline-flex items-center gap-1 rounded-badge bg-chip py-0.5 ps-2 pe-1 text-caption font-semibold text-fg">
                    {code}
                    <button
                      type="button"
                      onClick={() => toggleCountry(code)}
                      aria-label={`${t('common:buttons.remove')} ${code}`}
                      className="grid size-4 place-items-center rounded-full text-fg-subtle hover:text-fg"
                    >
                      <IconX size={12} />
                    </button>
                  </span>
                ))}
              </div>
            </div>
          )}

          <div className="max-h-48 overflow-y-auto rounded-control bg-well p-1.5">
            {filteredCountries.length === 0 ? (
              <p className="p-2 text-caption text-fg-subtle">{g('noCountries')}</p>
            ) : (
              <div className="grid grid-cols-2 gap-0.5 sm:grid-cols-3">
                {filteredCountries.map(([code, name]) => (
                  <label
                    key={code}
                    className={cx(
                      'flex min-w-0 cursor-pointer items-center gap-2 rounded-control-sm px-2 py-1.5 text-sm text-fg',
                      selectedCountries.includes(code) ? 'bg-accent-subtle' : 'hover:bg-hover',
                    )}
                  >
                    <Checkbox checked={selectedCountries.includes(code)} onChange={() => toggleCountry(code)} />
                    <span className="truncate" title={name}>{code} - {name}</span>
                  </label>
                ))}
              </div>
            )}
          </div>

          <div className="flex justify-end gap-2 border-t border-subtle pt-3">
            <Button onClick={handleCancel}>{t('common:buttons.cancel')}</Button>
            <Button variant="primary" onClick={handleSave} loading={saveMutation.isPending}>
              {t('common:buttons.save')}
            </Button>
          </div>
        </div>
      )}
    </Section>
  );
}
