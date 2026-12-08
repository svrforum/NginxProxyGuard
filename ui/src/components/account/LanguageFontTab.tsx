import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import { Select } from '../ui';

// Font family options (shared with AccountSettings)
export const FONT_OPTIONS = [
  { value: 'system', label: 'System Default', labelKo: '시스템 기본' },
  { value: 'gowun-batang', label: 'Gowun Batang', labelKo: '고운 바탕' },
  { value: 'noto-sans-kr', label: 'Noto Sans KR', labelKo: 'Noto Sans KR' },
  { value: 'pretendard', label: 'Pretendard', labelKo: 'Pretendard' },
  { value: 'inter', label: 'Inter', labelKo: 'Inter' },
];

interface LanguageFontTabProps {
  currentLanguage: string;
  supportedLanguages: readonly string[];
  languageNames: Record<string, string>;
  changeLanguage: (lang: 'ko' | 'en') => void;
  currentFontFamily: string;
  changingFont: boolean;
  onFontFamilyChange: (fontFamily: string) => Promise<void>;
}

/** Two more cells of the account info grid: language and font. Both apply on change. */
export function LanguageFontTab({
  currentLanguage,
  supportedLanguages,
  languageNames,
  changeLanguage,
  currentFontFamily,
  changingFont,
  onFontFamilyChange,
}: LanguageFontTabProps) {
  const { t } = useTranslation(['auth', 'navigation']);
  const languageId = useId();
  const fontId = useId();

  return (
    <>
      <div className="flex flex-col gap-1.5 rounded-control bg-well p-4">
        <label htmlFor={languageId} className="text-caption text-fg-subtle">
          {t('navigation:account.language')}
        </label>
        <Select
          id={languageId}
          name="language"
          size="sm"
          value={currentLanguage}
          onChange={(e) => changeLanguage(e.target.value as 'ko' | 'en')}
        >
          {supportedLanguages.map((lang) => (
            <option key={lang} value={lang}>
              {languageNames[lang]}
            </option>
          ))}
        </Select>
      </div>
      <div className="flex flex-col gap-1.5 rounded-control bg-well p-4">
        <label htmlFor={fontId} className="text-caption text-fg-subtle">
          {t('account.info.fontFamily', '폰트')}
        </label>
        <Select
          id={fontId}
          name="font"
          size="sm"
          value={currentFontFamily}
          onChange={(e) => onFontFamilyChange(e.target.value)}
          disabled={changingFont}
        >
          {FONT_OPTIONS.map((font) => (
            <option key={font.value} value={font.value}>
              {currentLanguage === 'ko' ? font.labelKo : font.label}
            </option>
          ))}
        </Select>
      </div>
    </>
  );
}
