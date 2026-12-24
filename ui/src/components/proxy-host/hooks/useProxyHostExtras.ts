import { useQueryClient } from '@tanstack/react-query'
import { deleteGeoRestriction, getGeoRestriction, setGeoRestriction } from '../../../api/access'
import { updateBotFilter } from '../../../api/security'
import { api } from '../../../api/client'
import type { CreateBotFilterRequest } from '../../../types/security'
import type { BotFilterState, GeoDataState } from '../types'

/** What blocks requests from cloud providers on a host. */
export interface CloudState {
  blocked_providers: string[]
  challenge_mode: boolean
  allow_search_bots: boolean
  cloud_disable_global: boolean
}

/**
 * Maps the UI-only `disableGlobal` tri-state flag onto the API's
 * `disable_global` field and drops the UI-only key. Mirrors how the geo
 * restriction payload threads its own disable_global (#198).
 */
function botFilterPayload(data: BotFilterState): CreateBotFilterRequest {
  const { disableGlobal, ...rest } = data
  return { ...rest, disable_global: disableGlobal === true }
}

function asError(err: unknown): Error {
  return err instanceof Error ? err : new Error(String(err))
}

interface SaveExtrasArgs {
  hostId: string
  /** Left out: unchanged, and not sent. */
  botFilter?: BotFilterState
  geo?: GeoDataState
  cloud?: CloudState
  /**
   * The geo restriction as stored: cleared settings delete the record of a
   * host that has one, and there is nothing to delete for one that never did.
   */
  existingGeoRestriction: Awaited<ReturnType<typeof getGeoRestriction>> | null | undefined
}

/** What could not be saved, by setting. */
export interface ExtrasErrors {
  botFilter?: Error
  geo?: Error
  cloud?: Error
}

/**
 * Saves the settings of a host that have endpoints of their own: bot filter,
 * country rules and cloud providers. Each with `skip_reload=true`, so that the
 * caller regenerates the config once for all of them.
 */
export function useProxyHostExtras() {
  const queryClient = useQueryClient()

  async function saveGeo(hostId: string, geo: GeoDataState, existing: SaveExtrasArgs['existingGeoRestriction']) {
    const blocks = geo.enabled && geo.countries.length > 0
    // Domains alone keep the record too: deleting it deletes them (#320).
    const allows = (geo.allowed_ips?.length ?? 0) > 0 || (geo.allowed_hostnames?.length ?? 0) > 0
    if (blocks || allows || geo.disableGlobal === true) {
      // A record for the host's own rules, its priority list, or an explicit
      // "off here". Without it the host follows the default for all hosts, so
      // "off" has to be stored.
      await setGeoRestriction(
        hostId,
        {
          mode: geo.mode,
          countries: geo.countries,
          allowed_ips: geo.allowed_ips,
          // Left out until the record is read, which keeps the stored domains.
          allowed_hostnames: geo.allowed_hostnames,
          allow_private_ips: geo.allow_private_ips,
          allow_search_bots: geo.allow_search_bots,
          enabled: blocks,
          challenge_mode: geo.challenge_mode,
          disable_global: geo.disableGlobal === true,
        },
        true,
      )
    } else if (existing?.id) {
      // A host without a record reads back as defaults without an id.
      await deleteGeoRestriction(hostId, true)
    }
  }

  async function saveExtras({ hostId, botFilter, geo, cloud, existingGeoRestriction }: SaveExtrasArgs): Promise<ExtrasErrors> {
    const errors: ExtrasErrors = {}
    if (botFilter) {
      await updateBotFilter(hostId, botFilterPayload(botFilter), true)
        .then(() => queryClient.invalidateQueries({ queryKey: ['botFilter', hostId] }))
        .catch((err) => { errors.botFilter = asError(err) })
    }
    // The country rules and the cloud providers share a database row: one after
    // the other, or the second writes back what the first has just changed.
    if (geo) {
      await saveGeo(hostId, geo, existingGeoRestriction)
        .then(() => queryClient.invalidateQueries({ queryKey: ['geoRestriction', hostId] }))
        .catch((err) => { errors.geo = asError(err) })
    }
    if (cloud) {
      await api
        .put(`/api/v1/proxy-hosts/${hostId}/blocked-cloud-providers?skip_reload=true`, cloud)
        .then(() => queryClient.invalidateQueries({ queryKey: ['blockedCloudProviders', hostId] }))
        .catch((err) => { errors.cloud = asError(err) })
    }
    return errors
  }

  return { saveExtras }
}

/** Public return type, inferred. */
export type ProxyHostExtras = ReturnType<typeof useProxyHostExtras>
