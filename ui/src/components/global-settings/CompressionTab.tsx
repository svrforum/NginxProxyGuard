import { useTranslation } from 'react-i18next';
import { SettingField, CheckboxField, SettingGroup } from './SettingFields';
import { Input, Notice, Textarea } from '../ui';
import type { TabContentProps } from './types';

export default function CompressionTab({ getNumberValue, getStringValue, getBoolValue, handleChange }: TabContentProps) {
  const { t } = useTranslation('settings');

  return (
    <div className="flex flex-col gap-8">
      {/* Gzip Section */}
      <SettingGroup title="Gzip">
        <CheckboxField
          settingKey="gzip_enabled"
          checked={getBoolValue('gzip_enabled')}
          onChange={(checked) => handleChange('gzip_enabled', checked)}
        />
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <SettingField settingKey="gzip_comp_level">
            <Input
              type="number"
              min="1"
              max="9"
              value={getNumberValue('gzip_comp_level', 6)}
              onChange={(e) => handleChange('gzip_comp_level', parseInt(e.target.value))}
            />
          </SettingField>
          <SettingField settingKey="gzip_min_length">
            <Input
              type="number"
              value={getNumberValue('gzip_min_length', 256)}
              onChange={(e) => handleChange('gzip_min_length', parseInt(e.target.value))}
            />
          </SettingField>
        </div>
        <SettingField settingKey="gzip_types">
          <Textarea
            value={getStringValue('gzip_types', '')}
            onChange={(e) => handleChange('gzip_types', e.target.value)}
            rows={2}
            className="font-mono"
          />
        </SettingField>
        <CheckboxField
          settingKey="gzip_vary"
          checked={getBoolValue('gzip_vary')}
          onChange={(checked) => handleChange('gzip_vary', checked)}
        />
      </SettingGroup>

      {/* Brotli Section */}
      <SettingGroup divided title="Brotli">
        <CheckboxField
          settingKey="brotli_enabled"
          checked={getBoolValue('brotli_enabled')}
          onChange={(checked) => handleChange('brotli_enabled', checked)}
        />
        <CheckboxField
          settingKey="brotli_static"
          checked={getBoolValue('brotli_static')}
          onChange={(checked) => handleChange('brotli_static', checked)}
        />
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <SettingField settingKey="brotli_comp_level">
            <Input
              type="number"
              min="1"
              max="11"
              value={getNumberValue('brotli_comp_level', 6)}
              onChange={(e) => handleChange('brotli_comp_level', parseInt(e.target.value))}
            />
          </SettingField>
          <SettingField settingKey="brotli_min_length">
            <Input
              type="number"
              min="0"
              value={getNumberValue('brotli_min_length', 1000)}
              onChange={(e) => handleChange('brotli_min_length', parseInt(e.target.value))}
            />
          </SettingField>
        </div>
        <SettingField settingKey="brotli_types">
          <Textarea
            value={getStringValue('brotli_types', '')}
            onChange={(e) => handleChange('brotli_types', e.target.value)}
            rows={2}
            className="font-mono"
          />
        </SettingField>
      </SettingGroup>

      {/* Compression Tips */}
      <Notice tone="info">{t('global.tips.compression')}</Notice>
    </div>
  );
}
