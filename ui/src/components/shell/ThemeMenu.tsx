import { useTranslation } from 'react-i18next'
import { THEMES, setTheme, useTheme, type Theme } from '../../theme'
import { IconButton, IconPalette, Menu, MenuItem } from '../ui'

/** A theme as a dot: its accent, or for the colourful one its hues. */
function Swatch({ theme }: { theme: Theme }) {
  return <span aria-hidden="true" data-theme={theme} className="theme-swatch block size-[18px] rounded-full" />
}

/** The colour theme, from the foot of the sidebar. A choice applies at once and the menu stays open. */
export function ThemeMenu({ className }: { className?: string }) {
  const { t } = useTranslation('navigation')
  const current = useTheme()
  return (
    <Menu
      trigger={
        <IconButton
          variant="ghost"
          size="md"
          icon={<IconPalette />}
          aria-label={t('theme.title')}
          title={t('theme.title')}
          className={className}
        />
      }
    >
      {THEMES.map((theme) => (
        <MenuItem key={theme} icon={<Swatch theme={theme} />} checked={theme === current} onSelect={() => setTheme(theme)}>
          {t(`theme.${theme}`)}
        </MenuItem>
      ))}
    </Menu>
  )
}
