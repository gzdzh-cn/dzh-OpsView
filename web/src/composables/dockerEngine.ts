import { computed, watch } from 'vue'
import { ElMessageBox } from 'element-plus'
import { usePageQuery } from './pageQuery'
import { post, type Task } from '../lib/api'
import { useInstallationMonitoring, installationLabel } from '../stores/installations'

type DockerEngine = {
  status: 'ready' | 'not_installed' | 'stopped' | 'error' | 'incompatible'
  reason: string
  engineVersion?: string
  apiVersion?: string
  composeVersion?: string
  composeAvailable?: boolean
}

export function useDockerEngine(enabled: () => boolean = () => true) {
  const installations = useInstallationMonitoring()
  const probe = usePageQuery<DockerEngine | null>(() => enabled() ? '/docker/status' : '', null, 0)
  const state = computed(() => installations.state('docker'))
  const locked = computed(() => installations.locked('docker'))
  const label = computed(() => installationLabel(state.value, state.value.task?.operation === 'system.start-docker'))
  watch(() => [state.value.task?.id, state.value.task?.state], () => {
    if (!locked.value) void probe.load(true)
  })

  async function run(operation: 'install' | 'start') {
    if (locked.value) return
    if (operation === 'install') {
      try {
        await ElMessageBox.confirm(
          '将从 Docker 官方软件源安装 Docker Engine 与 Compose，适用于未安装引擎的 Ubuntu/Debian。',
          '安装 Docker',
          { confirmButtonText: '安装', cancelButtonText: '取消' },
        )
      } catch {
        return
      }
    }
    try {
      await installations.submit('docker', () => post<Task>('/system/actions/' + operation + '-docker'))
    } catch {
      // The shared installation state exposes the error in either entry point.
    }
  }
  const taskError = computed(() => state.value.error || state.value.task?.error || '')
  return { ...probe, installations, state, locked, label, taskError, run }
}
