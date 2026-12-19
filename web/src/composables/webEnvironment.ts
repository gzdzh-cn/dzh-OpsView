import { computed } from 'vue'
import { usePanel } from '../stores/panel'
import { usePageQuery } from './pageQuery'

interface SystemWebServices {
  externalWebService?: string
  existing?: { name: string }[]
}

export function useWebEnvironment() {
  const { data, load, busy, error } = usePageQuery<SystemWebServices>('/system', {})
  const external = computed(() => data.value.externalWebService || '')
  const externalLabel = computed(() => external.value === 'nginx' ? 'Nginx' : external.value === 'caddy' ? 'Caddy' : '')
  function systemInstalled(name: string) {
    return ['nginx', 'caddy'].includes(name) &&
      (external.value === name || data.value.existing?.some(item => item.name === name))
  }
  // The local UI preview runs without a Linux executor socket.
  const panel = usePanel()
  const detectionError = computed(() => panel.auth.development ? '' : error.value)
  return { external, externalLabel, systemInstalled, load, busy, error: detectionError }
}
