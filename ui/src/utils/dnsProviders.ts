/**
 * Providers a certificate can be issued with. Infomaniak's DynDNS only updates
 * addresses, and "manual" has nothing that could create the TXT record.
 */
export const canIssueCertificate = (provider: { provider_type: string }) =>
  provider.provider_type !== 'infomaniak' && provider.provider_type !== 'manual';
