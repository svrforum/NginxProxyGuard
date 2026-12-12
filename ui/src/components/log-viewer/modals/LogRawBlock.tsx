import { useTranslation } from 'react-i18next';
import { Button, Section } from '../../ui';
import { CopyButton } from './CopyButton';

export function LogRawBlock({ rawLog }: { rawLog?: string }) {
  const { t } = useTranslation('logs');
  if (!rawLog) return null;
  return (
    <Section level={4} title={t('detail.rawLog')} action={<CopyButton value={rawLog} />}>
      <pre className="max-h-60 overflow-auto whitespace-pre-wrap wrap-anywhere rounded-control bg-well p-3 font-mono text-caption text-fg">
        {rawLog}
      </pre>
    </Section>
  );
}

export function ErrorMessageBlock({ errorMessage }: { errorMessage?: string }) {
  const { t } = useTranslation('logs');
  return (
    <Section level={4} title={t('detail.errorMessage')} action={errorMessage ? <CopyButton value={errorMessage} /> : undefined}>
      <p className="wrap-anywhere rounded-control bg-well p-3 font-mono text-sm text-danger">{errorMessage || '-'}</p>
    </Section>
  );
}

interface ViewAccessLogButtonProps {
  onClick: () => void;
}

export function ViewAccessLogButton({ onClick }: ViewAccessLogButtonProps) {
  const { t } = useTranslation('logs');
  return (
    <Button block onClick={onClick} aria-haspopup="dialog">
      {t('detail.viewAccessLog')}
    </Button>
  );
}
