// The Cloudflare dashboard shows the connector token embedded in a full
// install command (`sudo cloudflared service install eyJhFAKE...` or
// `docker run ... --token eyJhFAKE...`), and users paste the whole command.
// Extract the longest base64url blob starting with "eyJ" (the base64 of the
// token's {"a":... JSON header). If nothing matches, return the trimmed input
// unchanged so bare tokens and invalid input still flow to server-side
// validation.
export function extractTunnelToken(input: string): string {
  const trimmed = input.trim()
  const matches = trimmed.match(/eyJ[A-Za-z0-9_=-]{30,}/g)
  if (!matches) return trimmed
  return matches.reduce((longest, m) => (m.length > longest.length ? m : longest))
}
