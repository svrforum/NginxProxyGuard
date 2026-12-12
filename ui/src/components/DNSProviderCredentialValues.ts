// Credential values of a DNS provider form and how they map onto the API's
// credentials object. Kept apart from the fields so the component file only
// exports components.

export type DNSProviderType = 'cloudflare' | 'route53' | 'duckdns' | 'dynu' | 'infomaniak' | 'ionos' | 'ovh' | 'manual'

export interface CredentialValues {
  cfApiToken: string
  cfApiKey: string
  cfEmail: string
  cfZoneId: string
  awsAccessKeyId: string
  awsSecretAccessKey: string
  awsRegion: string
  awsHostedZoneId: string
  awsUseDefaultCredentials: boolean
  duckdnsToken: string
  dynuApiKey: string
  infomaniakUsername: string
  infomaniakPassword: string
  ionosKeyPrefix: string
  ionosApiKey: string
  ovhEndpoint: string
  ovhAppKey: string
  ovhAppSecret: string
  ovhConsumerKey: string
}

export function initialCredentials(useDefaultCredentials: boolean, endpoint?: string): CredentialValues {
  return {
    cfApiToken: '', cfApiKey: '', cfEmail: '', cfZoneId: '',
    awsAccessKeyId: '', awsSecretAccessKey: '', awsRegion: 'us-east-1', awsHostedZoneId: '',
    awsUseDefaultCredentials: useDefaultCredentials,
    duckdnsToken: '', dynuApiKey: '',
    infomaniakUsername: '', infomaniakPassword: '',
    ionosKeyPrefix: '', ionosApiKey: '',
    ovhEndpoint: endpoint || 'ovh-eu', ovhAppKey: '', ovhAppSecret: '', ovhConsumerKey: '',
  }
}

/** Only the fields that were filled in, under the API's names. */
export function buildCredentials(type: DNSProviderType, v: CredentialValues): Record<string, string | boolean> {
  const pick = (pairs: [string, string][]) => Object.fromEntries(pairs.filter(([, value]) => value))
  switch (type) {
    case 'cloudflare':
      return pick([['api_token', v.cfApiToken], ['api_key', v.cfApiKey], ['email', v.cfEmail], ['zone_id', v.cfZoneId]])
    case 'route53':
      return {
        ...(v.awsUseDefaultCredentials
          ? { use_default_credentials: true }
          : pick([['access_key_id', v.awsAccessKeyId], ['secret_access_key', v.awsSecretAccessKey]])),
        ...pick([['region', v.awsRegion], ['hosted_zone_id', v.awsHostedZoneId]]),
      }
    case 'duckdns':
      return pick([['token', v.duckdnsToken]])
    case 'dynu':
      return pick([['api_key', v.dynuApiKey]])
    case 'infomaniak':
      return { username: v.infomaniakUsername, password: v.infomaniakPassword }
    case 'ionos':
      return pick([['api_key_prefix', v.ionosKeyPrefix], ['api_key', v.ionosApiKey]])
    case 'ovh':
      return {
        endpoint: v.ovhEndpoint,
        ...pick([['application_key', v.ovhAppKey], ['application_secret', v.ovhAppSecret], ['consumer_key', v.ovhConsumerKey]]),
      }
    default:
      return {}
  }
}
