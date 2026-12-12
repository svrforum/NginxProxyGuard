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

/**
 * The role shown in the account area: named exactly as Settings › Roles names
 * it. Falls back to the legacy `role` ("admin"/"user") only when the server
 * did not send a role name (an older API, or an account without a role).
 */
export function accountRoleLabel(
  user: { role: string; role_name?: string },
  t: TFunction<['settings', 'common']> | TFunction,
): string {
  return user.role_name ? roleLabel(user.role_name, t) : user.role
}
