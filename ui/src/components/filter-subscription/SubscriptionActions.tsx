import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import { PRESET_LISTS } from './presets';
import { TypeBadge } from './SubscriptionTable';
import { Button, IconChevronRight, IconExternalLink, IconPlus, Section, cx } from '../ui';

interface HowItWorksProps {
  open: boolean;
  onToggle: () => void;
}

/** A quiet disclosure: the steps matter once, the list every visit. */
export function HowItWorks({ open, onToggle }: HowItWorksProps) {
  const { t } = useTranslation('filterSubscription');
  const panelId = useId();
  return (
    <div className="flex flex-col gap-2">
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={open}
        aria-controls={panelId}
        className="inline-flex items-center gap-1.5 self-start rounded-control-sm py-1 text-sm font-semibold text-fg-muted hover:text-fg"
      >
        <IconChevronRight
          size={16}
          className={cx('transition-[rotate] duration-150 motion-reduce:transition-none', open && 'rotate-90')}
        />
        {t('howItWorks.title')}
      </button>
      {open && (
        <ol id={panelId} className="flex flex-col gap-1.5 ps-6 text-sm text-fg-muted">
          <li>{t('howItWorks.step1')}</li>
          <li>{t('howItWorks.step2')}</li>
          <li>{t('howItWorks.step3')}</li>
          <li>{t('howItWorks.step4')}</li>
        </ol>
      )}
    </div>
  );
}

interface PresetListProps {
  availablePresets: ReadonlyArray<(typeof PRESET_LISTS)[number]>;
  /** The preset being added, if any. */
  pendingUrl?: string;
  onAdd: (preset: (typeof PRESET_LISTS)[number]) => void;
  /** False for a role without waf:write: the presets are listed, not offered. */
  canWrite?: boolean;
}

export function PresetList({ availablePresets, pendingUrl, onAdd, canWrite = true }: PresetListProps) {
  const { t } = useTranslation('filterSubscription');
  if (availablePresets.length === 0) return null;
  return (
    <Section title={t('presets.title')} level={2}>
      <ul className="flex flex-col divide-y divide-subtle">
        {availablePresets.map(preset => (
          <li key={preset.url} className="flex flex-wrap items-center gap-x-4 gap-y-2 py-3 first:pt-0 last:pb-0">
            <div className="min-w-0 flex-1 basis-72">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm font-semibold text-fg">{preset.name}</span>
                <TypeBadge type={preset.type} />
                <a
                  href={preset.site}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 text-caption text-accent hover:underline"
                >
                  {t('presets.visitSite')}
                  <IconExternalLink size={12} />
                </a>
              </div>
              <p className="mt-1 text-sm text-fg-muted">{t(preset.description)}</p>
              <p className="mt-0.5 text-caption text-fg-subtle">{t(preset.detail)}</p>
            </div>
            <Button
              size="sm"
              leadingIcon={<IconPlus />}
              onClick={() => onAdd(preset)}
              loading={pendingUrl === preset.url}
              disabled={!canWrite || (!!pendingUrl && pendingUrl !== preset.url)}
              title={canWrite ? undefined : t('common:noPermission')}
            >
              {t('presets.add')}
            </Button>
          </li>
        ))}
      </ul>
    </Section>
  );
}
