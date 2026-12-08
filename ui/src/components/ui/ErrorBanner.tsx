import { useTranslation } from 'react-i18next';
import { Button } from './Button';
import { IconButton } from './IconButton';
import { IconX } from './icons';
import { Notice } from './Notice';

interface ErrorBannerProps {
  title: string;
  detail?: string;
  onRetry?: () => void;
  onDismiss?: () => void;
  className?: string;
}

// An error the operator can act on: what failed, the server's reason, and a
// way out (retry or dismiss).
export function ErrorBanner({ title, detail, onRetry, onDismiss, className }: ErrorBannerProps) {
  const { t } = useTranslation('common');

  return (
    <Notice
      role="alert"
      tone="danger"
      className={className}
      action={
        (onRetry || onDismiss) && (
          <div className="flex items-center gap-1">
            {onRetry && (
              <Button size="sm" onClick={onRetry}>
                {t('buttons.retry')}
              </Button>
            )}
            {onDismiss && (
              <IconButton
                variant="ghost"
                size="sm"
                icon={<IconX />}
                aria-label={t('buttons.close')}
                title={t('buttons.close')}
                onClick={onDismiss}
              />
            )}
          </div>
        )
      }
    >
      <p className="font-semibold">{title}</p>
      {detail && <p className="mt-0.5 text-caption [overflow-wrap:anywhere]">{detail}</p>}
    </Notice>
  );
}
