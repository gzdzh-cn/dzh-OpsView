import type { Config } from './api'

export type LibraryCertificate = {
  id: string
  domains: string[]
  source: 'letsencrypt' | 'caddy' | 'uploaded'
  method?: 'http' | 'dns-manual' | 'dns-auto'
  owner?: string
  renewalSource?: 'caddy' | 'panel'
  caddySite?: string
  issuer: string
  expires: string
  notBefore: string
  fingerprint: string
}
export type CertificateDeployment = { id: string; name: string; fingerprint: string }
export type ManualDNSOrder = {
  id: string
  domains: string[]
  records: { host: string; value: string }[] | null
  expires?: string
  renewal: boolean
  closed: boolean
}
export type CertificateLibrary = {
  rows: LibraryCertificate[]
  manualOrders?: ManualDNSOrder[]
  deployments: Record<string, CertificateDeployment[]>
}
export type DNSProfile = { id: string; name: string; zones: string[]; provider: string }

export function certificateCoversSite(certificate: LibraryCertificate, config: Config) {
  const now = Date.now()
  if (
    certificate.owner ||
    !(Date.parse(certificate.notBefore) <= now && now < Date.parse(certificate.expires))
  )
    return false
  const domains = String(config.domains || '')
    .split(/\s+/)
    .filter(Boolean)
    .map((domain) =>
      domain.startsWith('[')
        ? domain.substring(1, domain.indexOf(']'))
        : domain.split(':').length === 2
          ? domain.replace(/:\d+$/, '')
          : domain,
    )
  const names = domains.concat(
    (config.subdirectoryBindings || []).map((binding: { host: string }) => binding.host),
  )
  return (
    names.length > 0 &&
    names.every((name) =>
      certificate.domains.some((domain) => {
        const host = name.toLowerCase()
        const pattern = domain.toLowerCase()
        return (
          host === pattern ||
          (!host.startsWith('*.') &&
            pattern.startsWith('*.') &&
            host.slice(host.indexOf('.')) === pattern.slice(1))
        )
      }),
    )
  )
}
