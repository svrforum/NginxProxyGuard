import type { TFunction } from 'i18next'

/** Built-in roles have translated names; custom roles show what the admin typed. */
export function roleLabel(name: string, t: TFunction<['settings', 'common']> | TFunction): string {
  if (name.startsWith('builtin.')) {
    return String((t as TFunction)(`roles.builtin.${name.slice('builtin.'.length)}`, { defaultValue: name }))
  }
  return name || '—'
}
