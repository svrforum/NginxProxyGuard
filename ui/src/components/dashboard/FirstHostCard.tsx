import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { EmptyState, IconGlobe, Section, buttonClasses } from '../ui';

/** On an install without hosts: what to do first, and what it takes. */
export function FirstHostCard() {
  const { t } = useTranslation('dashboard');
  return (
    <Section>
      <EmptyState
        icon={<IconGlobe />}
        title={t('firstHost.title')}
        description={t('firstHost.description')}
        action={
          <Link to="/proxy-hosts/new" className={buttonClasses({ variant: 'primary' })}>
            {t('firstHost.action')}
          </Link>
        }
        className="py-6"
      />
    </Section>
  );
}
