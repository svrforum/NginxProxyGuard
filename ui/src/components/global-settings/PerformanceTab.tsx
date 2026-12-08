import { useTranslation } from 'react-i18next';
import { SettingField, CheckboxField, SettingGroup } from './SettingFields';
import { Input, Notice, Select } from '../ui';
import type { TabContentProps } from './types';

export default function PerformanceTab({ getStringValue, getNumberValue, getBoolValue, handleChange }: TabContentProps) {
  const { t } = useTranslation('settings');

  return (
    <div className="flex flex-col gap-8">
      {/* Proxy Buffer Section */}
      <SettingGroup title={t('global.performance.buffer.title')} description={t('global.performance.buffer.description')}>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <SettingField settingKey="proxy_buffer_size">
            <Input
              type="text"
              value={getStringValue('proxy_buffer_size', '8k')}
              onChange={(e) => handleChange('proxy_buffer_size', e.target.value)}
              placeholder="8k"
            />
          </SettingField>
          <SettingField settingKey="proxy_buffers">
            <Input
              type="text"
              value={getStringValue('proxy_buffers', '8 32k')}
              onChange={(e) => handleChange('proxy_buffers', e.target.value)}
              placeholder="8 32k"
            />
          </SettingField>
          <SettingField settingKey="proxy_busy_buffers_size">
            <Input
              type="text"
              value={getStringValue('proxy_busy_buffers_size', '64k')}
              onChange={(e) => handleChange('proxy_busy_buffers_size', e.target.value)}
              placeholder="64k"
            />
          </SettingField>
          <SettingField settingKey="proxy_max_temp_file_size">
            <Input
              type="text"
              value={getStringValue('proxy_max_temp_file_size', '1024m')}
              onChange={(e) => handleChange('proxy_max_temp_file_size', e.target.value)}
              placeholder="1024m"
            />
          </SettingField>
          <SettingField settingKey="proxy_temp_file_write_size">
            <Input
              type="text"
              value={getStringValue('proxy_temp_file_write_size', '64k')}
              onChange={(e) => handleChange('proxy_temp_file_write_size', e.target.value)}
              placeholder="64k"
            />
          </SettingField>
          <SettingField
            settingKey="proxy_buffering"
            note={
              getStringValue('proxy_buffering', '') === 'off' && (
                <p className="text-caption text-warning">{t('global.performance.buffer.bufferingOffCacheNote')}</p>
              )
            }
          >
            <Select
              value={getStringValue('proxy_buffering', '')}
              onChange={(e) => handleChange('proxy_buffering', e.target.value)}
            >
              <option value="">{t('global.performance.buffer.useNginxDefault', 'Use nginx default (on)')}</option>
              <option value="on">{t('global.performance.buffer.bufferingOn', 'On (buffer responses)')}</option>
              <option value="off">{t('global.performance.buffer.bufferingOff', 'Off (stream directly)')}</option>
            </Select>
          </SettingField>
          <SettingField settingKey="proxy_request_buffering">
            <Select
              value={getStringValue('proxy_request_buffering', '')}
              onChange={(e) => handleChange('proxy_request_buffering', e.target.value)}
            >
              <option value="">{t('global.performance.buffer.useNginxDefault', 'Use nginx default (on)')}</option>
              <option value="on">{t('global.performance.buffer.requestBufferingOn', 'On (buffer entire request)')}</option>
              <option value="off">{t('global.performance.buffer.requestBufferingOff', 'Off (stream to upstream)')}</option>
            </Select>
          </SettingField>
        </div>
      </SettingGroup>

      {/* Open File Cache Section */}
      <SettingGroup divided title={t('global.performance.openFileCache.title')}>
        <CheckboxField
          settingKey="open_file_cache_enabled"
          checked={getBoolValue('open_file_cache_enabled')}
          onChange={(checked) => handleChange('open_file_cache_enabled', checked)}
        />
        {getBoolValue('open_file_cache_enabled') && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <SettingField settingKey="open_file_cache_max">
              <Input
                type="number"
                value={getNumberValue('open_file_cache_max', 1000)}
                onChange={(e) => handleChange('open_file_cache_max', parseInt(e.target.value))}
                placeholder="1000"
              />
            </SettingField>
            <SettingField settingKey="open_file_cache_inactive">
              <Input
                type="text"
                value={getStringValue('open_file_cache_inactive', '20s')}
                onChange={(e) => handleChange('open_file_cache_inactive', e.target.value)}
                placeholder="20s"
              />
            </SettingField>
            <SettingField settingKey="open_file_cache_valid">
              <Input
                type="text"
                value={getStringValue('open_file_cache_valid', '30s')}
                onChange={(e) => handleChange('open_file_cache_valid', e.target.value)}
                placeholder="30s"
              />
            </SettingField>
            <SettingField settingKey="open_file_cache_min_uses">
              <Input
                type="number"
                value={getNumberValue('open_file_cache_min_uses', 2)}
                onChange={(e) => handleChange('open_file_cache_min_uses', parseInt(e.target.value))}
                placeholder="2"
              />
            </SettingField>
          </div>
        )}
        {getBoolValue('open_file_cache_enabled') && (
          <CheckboxField
            settingKey="open_file_cache_errors"
            checked={getBoolValue('open_file_cache_errors')}
            onChange={(checked) => handleChange('open_file_cache_errors', checked)}
          />
        )}
      </SettingGroup>

      {/* Proxy Buffer Tips */}
      <Notice tone="info">{t('global.performance.tips')}</Notice>
    </div>
  );
}
