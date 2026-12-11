import type { Config } from './api'

export type LibraryCertificate = {
  id: string
  domains: string[]
  name?: string
  saasAlias?: string
  source: 'letsencrypt' | 'caddy' | 'uploaded' | 'self-signed'
  profileId?: string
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
  siteId?: string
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

export function certificateDNSNames(certificate: LibraryCertificate) {
  // The library combines DNS SANs with canonical IP SANs in the domains field.
  return certificate.domains.filter(
    (name) => name && !name.includes(':') && !/^(?:\d{1,3}\.){3}\d{1,3}\.?$/.test(name),
  )
}

export function certificateCoversSite(certificate: LibraryCertificate, config: Config) {
  const now = Date.now()
  if (
    certificate.owner ||
    !(Date.parse(certificate.notBefore) <= now && now < Date.parse(certificate.expires))
  )
    return false
  const names = siteCertificateDomains(config)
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


export function siteCertificateDomains(config: Config): string[] {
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
  return Array.from(new Set(domains.concat(
    (config.subdirectoryBindings || []).map((binding: { host: string }) => binding.host),
  ).map((name) => name.toLowerCase())))
}

export const certificateSources = {
  letsencrypt: 'Let’s Encrypt',
  caddy: 'Caddy 自动 HTTPS',
  uploaded: 'PEM 导入',
  'self-signed': '本机自签名',
} as const

export function certificateLifetime(expires?: string, now = Date.now()) {
  const remaining = Date.parse(expires || '') - now
  if (!Number.isFinite(remaining)) return '待核验'
  if (remaining <= 0) return '已过期'
  const days = Math.floor(remaining / 86400_000)
  return days ? `剩余 ${days} 天` : '不足 1 天'
}
