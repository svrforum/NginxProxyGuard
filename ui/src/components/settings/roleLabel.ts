import type { TFunction } from 'i18next'

/** Built-in roles have translated names; custom roles show what the admin typed. */
export function roleLabel(name: string, t: TFunction<['settings', 'common']> | TFunction): string {
  if (name.startsWith('builtin.')) {
    return String((t as TFunction)(`roles.builtin.${name.slice('builtin.'.length)}`, { defaultValue: name }))
  }
  return name || '—'
}

/** Built-in roles ship an English description in the database; show the translated one. */
export function roleDescription(role: { name: string; description: string }, t: TFunction<['settings', 'common']> | TFunction): string {
  if (role.name.startsWith('builtin.')) {
    const slug = role.name.slice('builtin.'.length)
    return String((t as TFunction)(`roles.builtinDescription.${slug}`, { defaultValue: role.description }))
  }
  return role.description
}
