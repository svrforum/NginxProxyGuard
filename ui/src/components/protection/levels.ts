import type { HostProtection, ProtectionLevel, WafState } from '../../types/protection'

export type NamedLevel = Exclude<ProtectionLevel, 'custom' | 'default'>

/** What a level is a name for. The server has the same table (model/protection.go); a Go test compares the two. */
export const LEVELS: Record<NamedLevel, { exploits: boolean; sensitivity: number; score: number }> = {
  off: { exploits: false, sensitivity: 0, score: 0 },
  minimal: { exploits: true, sensitivity: 0, score: 0 },
  normal: { exploits: true, sensitivity: 1, score: 5 },
  strong: { exploits: true, sensitivity: 2, score: 5 },
}

export interface LevelValues {
  exploits: boolean
  waf: WafState
  sensitivity: number
  score: number
}

export function levelOf(v: LevelValues): ProtectionLevel {
  const off = v.waf === 'off'
  return (Object.keys(LEVELS) as NamedLevel[]).find((name) => {
    const level = LEVELS[name]
    return level.exploits === v.exploits && (off ? level.sensitivity === 0 : level.sensitivity === v.sensitivity && level.score === v.score)
  }) ?? 'custom'
}

/**
 * The values of a level for a host that runs `now`. One that blocks goes on
 * blocking unless the level is stricter: what it has let through until now
 * must not be blocked unseen. Every other host only logs at first.
 */
export function valuesOf(name: NamedLevel, now?: HostProtection): Partial<LevelValues> & { waf: WafState } {
  const { exploits, sensitivity, score } = LEVELS[name]
  if (sensitivity === 0) return { exploits, waf: 'off' }
  const blocks = now?.waf === 'blocking' && sensitivity <= (now.sensitivity ?? 1) && score >= (now.score ?? 5)
  return { exploits, waf: blocks ? 'blocking' : 'log_only', sensitivity, score }
}
