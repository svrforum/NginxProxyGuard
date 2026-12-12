import { useMemo } from 'react'
import { useTranslation } from 'react-i18next'

/**
 * Country names in the UI language from their ISO 3166-1 alpha-2 code
 * ("US" → "미국" / "United States"). The name the API sent is the fallback
 * when the code is missing, not two letters ("--" for LAN), or unknown to the
 * browser.
 */
export function useCountryName(): (code: string | undefined, apiName: string) => string {
  const { i18n } = useTranslation()
  const language = i18n.resolvedLanguage || i18n.language
  return useMemo(() => {
    let names: Intl.DisplayNames | undefined
    try {
      names = new Intl.DisplayNames([language], { type: 'region', fallback: 'none' })
    } catch {
      names = undefined
    }
    return (code, apiName) => {
      if (!names || !code || !/^[a-z]{2}$/i.test(code)) return apiName
      try {
        return names.of(code.toUpperCase()) ?? apiName
      } catch {
        return apiName
      }
    }
  }, [language])
}
