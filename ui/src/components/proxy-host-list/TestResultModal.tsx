import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import type { ProxyHost, ProxyHostTestResult } from '../../types/proxy-host';
import { SummaryTab } from './TestResultSummary';
import { SSLTab, HTTPTab, CacheTab } from './TestResultDetails';
import { SecurityTab, HeadersTab } from './TestResultLogs';
import { formatDateTime } from '../../utils/dateTime';
import {
  Button,
  IconAlert,
  IconRefresh,
  ModalBody,
  ModalHeader,
  ModalShell,
  ModalTabs,
  Section,
  Spinner,
  Tab,
  cx,
} from '../ui';

interface TestResultModalProps {
  host: ProxyHost;
  result: ProxyHostTestResult | null;
  isLoading: boolean;
  error: string | null;
  onClose: () => void;
  onRetest: () => void;
}

type TabId = 'summary' | 'ssl' | 'http' | 'cache' | 'security' | 'headers';

export function TestResultModal({
  host,
  result,
  isLoading,
  error,
  onClose,
  onRetest,
}: TestResultModalProps) {
  const { t } = useTranslation(['proxyHost', 'common', 'ddns']);
  const ddnsState = (state?: string) =>
    state === 'ok' ? t('ddns:statusOk') : state === 'error' ? t('ddns:statusError') : state || '-';
  const titleId = useId();
  const tabsId = useId();
  const [activeTab, setActiveTab] = useState<TabId>('summary');
  const isStream = host.proxy_type === 'stream';
  const tabs: { id: TabId; label: string }[] = isStream
    ? [{ id: 'summary', label: t('test.tabs.summary') }]
    : [
      { id: 'summary', label: t('test.tabs.summary') },
      { id: 'ssl', label: t('test.tabs.ssl') },
      { id: 'http', label: t('test.tabs.http') },
      { id: 'cache', label: t('test.tabs.cache') },
      { id: 'security', label: t('test.tabs.security') },
      { id: 'headers', label: t('test.tabs.headers') },
    ];
  const showResult = result && !isLoading;

  return (
    <ModalShell isOpen onClose={onClose} labelledById={titleId} panelClassName="max-w-3xl" bodyScroll>
      <ModalHeader
        titleId={titleId}
        title={t('test.title')}
        subtitle={isStream ? `${(host.stream_protocol || 'tcp').toUpperCase()} :${host.stream_listen_port || '?'}` : host.domain_names[0]}
        onClose={onClose}
        closeLabel={t('common:buttons.close')}
      >
        <Button variant="ghost" size="sm" leadingIcon={<IconRefresh />} loading={isLoading} onClick={onRetest}>
          {t('test.retest')}
        </Button>
      </ModalHeader>

      {showResult && (
        <ModalTabs overflow="scroll" aria-label={t('test.title')}>
          {tabs.map((tab) => (
            <Tab
              key={tab.id}
              id={`${tabsId}-${tab.id}`}
              aria-controls={`${tabsId}-panel`}
              selected={activeTab === tab.id}
              onClick={() => setActiveTab(tab.id)}
            >
              {tab.label}
            </Tab>
          ))}
        </ModalTabs>
      )}

      <ModalBody
        id={`${tabsId}-panel`}
        role={showResult ? 'tabpanel' : undefined}
        aria-labelledby={showResult ? `${tabsId}-${activeTab}` : undefined}
        className={cx(!showResult && 'items-center justify-center py-16')}
      >
        {isLoading && (
          <div role="status" className="flex flex-col items-center gap-3">
            <Spinner size={32} className="text-accent" />
            <p className="text-fg-muted">{t('test.testing')}</p>
          </div>
        )}

        {error && !isLoading && (
          <div role="alert" className="flex max-w-md flex-col items-center gap-2 text-center">
            <span aria-hidden="true" className="grid size-12 place-items-center rounded-full bg-danger-subtle text-danger">
              <IconAlert size={24} />
            </span>
            <p className="font-semibold text-danger">{t('test.failed')}</p>
            <p className="text-sm break-words text-fg-muted">{error}</p>
          </div>
        )}

        {showResult && (
          <>
            {activeTab === 'summary' && <SummaryTab result={result} host={host} />}
            {activeTab === 'ssl' && <SSLTab result={result} />}
            {activeTab === 'http' && <HTTPTab result={result} host={host} />}
            {activeTab === 'cache' && <CacheTab result={result} host={host} />}
            {activeTab === 'security' && <SecurityTab result={result} />}
            {activeTab === 'headers' && <HeadersTab result={result} />}

            {result.ddns?.enabled && (
              <Section title={t('test.ddns.title')} level={3} className="text-sm">
                <div className="flex flex-col gap-1 text-fg-muted">
                  <div>
                    {t('test.ddns.provider')}: {result.ddns.provider_name} ({result.ddns.provider_type})
                  </div>
                  <div className={result.ddns.credentials_valid ? 'text-success' : 'text-danger'}>
                    {t('test.ddns.credentials')}:{' '}
                    {result.ddns.credentials_valid
                      ? t('test.ddns.valid')
                      : `${t('test.ddns.invalid')}${result.ddns.credential_error ? ` (${result.ddns.credential_error})` : ''}`}
                  </div>
                  <div>
                    {t('test.ddns.lastSync')}:{' '}
                    {result.ddns.last_synced_at
                      ? `${formatDateTime(result.ddns.last_synced_at)} · ${result.ddns.last_ip || '-'} · ${ddnsState(result.ddns.last_status)}`
                      : t('test.ddns.never')}
                  </div>
                </div>
              </Section>
            )}
          </>
        )}
      </ModalBody>
    </ModalShell>
  );
}
