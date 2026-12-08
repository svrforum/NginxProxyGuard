import { useTranslation } from 'react-i18next';
import { HelpTip } from '../common/HelpTip';
import { Field, Input, Notice, RadioCard, Select, Switch, Textarea } from '../ui';
import { SettingField, CheckboxField, SettingGroup } from './SettingFields';
import ErrorPageLanguageSection from './ErrorPageLanguageSection';
import InstanceNameSection from './InstanceNameSection';
import type { TabContentProps } from './types';

const DIRECT_IP_OPTIONS = [
  { value: 'allow', key: 'allow' },
  { value: 'block_403', key: 'block403' },
  { value: 'block_444', key: 'block444' },
] as const;

/** A switch row inside a limit group: title (+ help) and description, the switch on the right. */
function LimitHeader({
  title,
  description,
  help,
  checked,
  onChange,
}: {
  title: string;
  description: string;
  help: string;
  checked?: boolean;
  onChange?: (checked: boolean) => void;
}) {
  return (
    <div className="flex items-start justify-between gap-4">
      <div className="min-w-0">
        <span className="inline-flex items-center gap-1.5 text-body font-semibold text-fg">
          {title}
          <HelpTip contentKey={help} ns="settings" />
        </span>
        <p className="text-caption text-fg-subtle">{description}</p>
      </div>
      {onChange && <Switch className="shrink-0" checked={Boolean(checked)} onChange={onChange} aria-label={title} />}
    </div>
  );
}

export default function AdvancedTab({ getStringValue, getNumberValue, getBoolValue, handleChange }: TabContentProps) {
  const { t } = useTranslation('settings');
  const directIp = getStringValue('direct_ip_access_action', 'allow');

  return (
    <div className="flex flex-col gap-8">
      {/* Direct IP Access Settings */}
      <SettingGroup title={t('global.advanced.directIpAccess.title')} description={t('global.advanced.directIpAccess.description')}>
        <div role="radiogroup" aria-label={t('global.advanced.directIpAccess.title')} className="grid gap-2 md:grid-cols-3">
          {DIRECT_IP_OPTIONS.map((opt) => (
            <RadioCard
              key={opt.value}
              name="direct_ip_access"
              checked={directIp === opt.value}
              onChange={() => handleChange('direct_ip_access_action', opt.value)}
              title={t(`global.advanced.directIpAccess.options.${opt.key}.label`)}
              description={t(`global.advanced.directIpAccess.options.${opt.key}.description`)}
            />
          ))}
        </div>
        <Notice tone="warning">
          <p className="font-semibold">{t('global.advanced.directIpAccess.note.title')}</p>
          <p className="mt-1">{t('global.advanced.directIpAccess.note.description')}</p>
        </Notice>
      </SettingGroup>

      {/* IPv6 Settings */}
      <SettingGroup divided title={t('global.advanced.ipv6.title')} description={t('global.advanced.ipv6.description')}>
        <div className="flex items-start justify-between gap-4">
          <div className="min-w-0">
            <span className="text-body font-semibold text-fg">{t('global.advanced.ipv6.enabled')}</span>
            <p className="text-caption text-fg-subtle">{t('global.advanced.ipv6.enabledDescription')}</p>
          </div>
          <Switch
            className="shrink-0"
            checked={getBoolValue('enable_ipv6')}
            onChange={(checked) => handleChange('enable_ipv6', checked)}
            aria-label={t('global.advanced.ipv6.enabled')}
          />
        </div>
        <Notice tone="warning">{t('global.advanced.ipv6.warning')}</Notice>
      </SettingGroup>

      {/* Instance name for the header (system_settings, #369) */}
      <InstanceNameSection />

      {/* Public Error Page Language (system_settings) */}
      <ErrorPageLanguageSection />

      <SettingGroup divided>
        <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
          <SettingField settingKey="resolver">
            <Input
              type="text"
              value={getStringValue('resolver', '8.8.8.8 8.8.4.4 valid=300s')}
              onChange={(e) => handleChange('resolver', e.target.value)}
            />
          </SettingField>
          <SettingField settingKey="error_log_level">
            <Select value={getStringValue('error_log_level', 'warn')} onChange={(e) => handleChange('error_log_level', e.target.value)}>
              <option value="debug">{t('global.advanced.errorLogLevels.debug')}</option>
              <option value="info">{t('global.advanced.errorLogLevels.info')}</option>
              <option value="notice">{t('global.advanced.errorLogLevels.notice')}</option>
              <option value="warn">{t('global.advanced.errorLogLevels.warn')}</option>
              <option value="error">{t('global.advanced.errorLogLevels.error')}</option>
              <option value="crit">{t('global.advanced.errorLogLevels.crit')}</option>
            </Select>
          </SettingField>
        </div>
      </SettingGroup>

      <SettingGroup divided>
        <CheckboxField
          settingKey="access_log_enabled"
          checked={getBoolValue('access_log_enabled')}
          onChange={(checked) => handleChange('access_log_enabled', checked)}
        />
        <CheckboxField
          settingKey="access_log_strip_query"
          checked={getBoolValue('access_log_strip_query')}
          onChange={(checked) => handleChange('access_log_strip_query', checked)}
        />
        <SettingField settingKey="custom_http_config">
          <Textarea
            value={getStringValue('custom_http_config', '')}
            onChange={(e) => handleChange('custom_http_config', e.target.value)}
            rows={5}
            className="font-mono"
            placeholder={t('global.advanced.customConfigPlaceholder')}
          />
        </SettingField>
      </SettingGroup>

      {/* DDoS Protection Settings */}
      <SettingGroup divided title={t('global.advanced.ddos.title')} description={t('global.advanced.ddos.description')}>
        {/* Connection Limiting */}
        <div className="flex flex-col gap-4 rounded-control border border-subtle p-4">
          <LimitHeader
            title={t('global.advanced.ddos.connectionLimit.title')}
            description={t('global.advanced.ddos.connectionLimit.description')}
            help="help.global.ddos.connectionLimit"
            checked={getBoolValue('limit_conn_enabled')}
            onChange={(checked) => handleChange('limit_conn_enabled', checked)}
          />
          {getBoolValue('limit_conn_enabled') && (
            <div className="grid grid-cols-1 gap-4 border-t border-subtle pt-4 sm:grid-cols-2">
              <Field label={t('global.advanced.ddos.connectionLimit.perIp')}>
                <Input
                  type="number"
                  min="1"
                  max="10000"
                  value={getNumberValue('limit_conn_per_ip', 100)}
                  onChange={(e) => handleChange('limit_conn_per_ip', parseInt(e.target.value) || 100)}
                />
              </Field>
              <Field label={t('global.advanced.ddos.connectionLimit.zoneSize')}>
                <Input
                  type="text"
                  value={getStringValue('limit_conn_zone_size', '10m')}
                  onChange={(e) => handleChange('limit_conn_zone_size', e.target.value)}
                />
              </Field>
            </div>
          )}
        </div>

        {/* Request Limiting */}
        <div className="flex flex-col gap-4 rounded-control border border-subtle p-4">
          <LimitHeader
            title={t('global.advanced.ddos.requestLimit.title')}
            description={t('global.advanced.ddos.requestLimit.description')}
            help="help.global.ddos.requestLimit"
            checked={getBoolValue('limit_req_enabled')}
            onChange={(checked) => handleChange('limit_req_enabled', checked)}
          />
          {getBoolValue('limit_req_enabled') && (
            <div className="grid grid-cols-1 gap-4 border-t border-subtle pt-4 sm:grid-cols-3">
              <Field label={t('global.advanced.ddos.requestLimit.rate')}>
                <Input
                  type="number"
                  min="1"
                  max="10000"
                  value={getNumberValue('limit_req_rate', 20)}
                  onChange={(e) => handleChange('limit_req_rate', parseInt(e.target.value) || 20)}
                />
              </Field>
              <Field label={t('global.advanced.ddos.requestLimit.burst')}>
                <Input
                  type="number"
                  min="0"
                  max="1000"
                  value={getNumberValue('limit_req_burst', 10)}
                  onChange={(e) => handleChange('limit_req_burst', parseInt(e.target.value) || 10)}
                />
              </Field>
              <Field label={t('global.advanced.ddos.requestLimit.zoneSize')}>
                <Input
                  type="text"
                  value={getStringValue('limit_req_zone_size', '10m')}
                  onChange={(e) => handleChange('limit_req_zone_size', e.target.value)}
                />
              </Field>
            </div>
          )}
        </div>

        {/* Bandwidth Limiting */}
        <div className="flex flex-col gap-4 rounded-control border border-subtle p-4">
          <LimitHeader
            title={t('global.advanced.ddos.bandwidthLimit.title')}
            description={t('global.advanced.ddos.bandwidthLimit.description')}
            help="help.global.ddos.bandwidthLimit"
          />
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <Field label={t('global.advanced.ddos.bandwidthLimit.rate')}>
              <Input
                type="number"
                min="0"
                value={getNumberValue('limit_rate', 0)}
                onChange={(e) => handleChange('limit_rate', parseInt(e.target.value) || 0)}
                placeholder={t('global.advanced.ddos.bandwidthLimit.ratePlaceholder')}
              />
            </Field>
            <Field label={t('global.advanced.ddos.bandwidthLimit.after')}>
              <Input
                type="text"
                value={getStringValue('limit_rate_after', '')}
                onChange={(e) => handleChange('limit_rate_after', e.target.value)}
                placeholder="500k, 1m"
              />
            </Field>
          </div>
        </div>

        {/* Warning for nginx.conf level settings */}
        <Notice tone="info">
          <p className="font-semibold">{t('global.advanced.nginxConfNote.title')}</p>
          <p className="mt-1">{t('global.advanced.nginxConfNote.description')}</p>
        </Notice>

        {/* Reset Timedout Connection */}
        <CheckboxField
          settingKey="reset_timedout_connection"
          checked={getBoolValue('reset_timedout_connection')}
          onChange={(checked) => handleChange('reset_timedout_connection', checked)}
        />
      </SettingGroup>

      {/* Resolver Timeout */}
      <SettingGroup divided>
        <SettingField settingKey="resolver_timeout" className="md:max-w-[calc(50%-12px)]">
          <Input
            type="text"
            value={getStringValue('resolver_timeout', '30s')}
            onChange={(e) => handleChange('resolver_timeout', e.target.value)}
            placeholder="30s"
          />
        </SettingField>
      </SettingGroup>

      {/* Custom Stream Config */}
      <SettingGroup divided>
        <SettingField settingKey="custom_stream_config">
          <Textarea
            value={getStringValue('custom_stream_config', '')}
            onChange={(e) => handleChange('custom_stream_config', e.target.value)}
            rows={5}
            className="font-mono"
            placeholder={t('global.advanced.customStreamConfigPlaceholder')}
          />
        </SettingField>
      </SettingGroup>
    </div>
  );
}
