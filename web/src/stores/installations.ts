import { defineStore } from 'pinia'
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { api, APIError, errorText, type Task } from '../lib/api'
import { usePanel } from './panel'

type InstallationTask = Task & {
  software?: string
  version?: string
  pluginId?: string
}
type InstallationState = {
  key: string
  task?: InstallationTask
  submitting?: boolean
  error?: string
}
export function lifecycleInProgress(state: InstallationState) {
  return !!state.submitting || state.task?.state === 'queued' || state.task?.state === 'running'
}

function keys(task: InstallationTask) {
  if (task.resourceId === 'system-docker') return ['docker']
  if (task.pluginId) return ['plugin:' + task.pluginId, 'resource:' + task.resourceId]
  return task.software
    ? ['software:' + task.software, 'resource:' + task.resourceId]
    : ['resource:' + task.resourceId]
}

export const useInstallations = defineStore('installations', () => {
  const panel = usePanel()
  const tasks = ref<Record<string, InstallationTask>>({})
  const submitting = ref(new Set<string>())
  const failures = ref<Record<string, string>>({})
  const ready = ref(false)
  const error = ref('')
  let request: Promise<void> | undefined
  let controller = new AbortController()
  let consumers = 0
  let timer: ReturnType<typeof setInterval> | undefined
  const active = computed(() => Object.values(tasks.value).filter(isActive))

  function isActive(task: Task) {
    return task.state === 'queued' || task.state === 'running'
  }
  function state(key: string): InstallationState {
    const matches = Object.values(tasks.value).filter((task) => keys(task).includes(key))
    return {
      key,
      submitting: submitting.value.has(key),
      task: matches.find(isActive) || matches.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt))[0],
      error: failures.value[key],
    }
  }
  function locked(key: string) {
    const current = state(key)
    return !ready.value || !!current.submitting || !!(current.task && isActive(current.task))
  }
  async function read(signal: AbortSignal) {
    try {
      const live = await api<InstallationTask[]>('/installations/active', { signal })
      signal.throwIfAborted()
      const seen = new Set(live.map((task) => task.id))
      for (const task of live) tasks.value[task.id] = task
      const finished = await Promise.all(active.value.filter((old) => !seen.has(old.id)).map(async (old) => {
        const task = await api<Task>('/tasks/' + encodeURIComponent(old.id), { signal })
        return { ...old, ...task }
      }))
      signal.throwIfAborted()
      if (finished.some((task) => !isActive(task))) {
        await panel.refresh()
        signal.throwIfAborted()
      }
      for (const task of finished) {
        // A newer active snapshot or submission takes precedence over a stale status read.
        if (task.id in tasks.value) tasks.value[task.id] = task
      }
      ready.value = true
      error.value = ''
    } catch (err) {
      if (!signal.aborted) error.value = errorText(err)
    }
  }
  function refresh() {
    if (!request) {
      const signal = controller.signal
      request = read(signal).finally(() => {
        if (!signal.aborted) request = undefined
      })
    }
    return request
  }
  async function submit(key: string, send: () => Promise<InstallationTask>) {
    if (locked(key)) return
    const signal = controller.signal
    submitting.value.add(key)
    delete failures.value[key]
    for (const [id, task] of Object.entries(tasks.value)) {
      if (!isActive(task) && keys(task).includes(key)) delete tasks.value[id]
    }
    try {
      const task = await send()
      signal.throwIfAborted()
      // The submit response can arrive before the corresponding active-list entry.
      tasks.value[task.id] = { ...tasks.value[task.id], ...task }
      void refresh()
      return task
    } catch (err) {
      if (!signal.aborted) {
        await refresh()
        if (!(err instanceof APIError && err.status === 409 && active.value.some(
          (task) => keys(task).includes(key),
        ))) {
          failures.value[key] = errorText(err)
          throw err
        }
      }
    } finally {
      if (!signal.aborted) submitting.value.delete(key)
    }
  }
  function clear() {
    controller.abort()
    controller = new AbortController()
    request = undefined
    tasks.value = {}
    submitting.value.clear()
    failures.value = {}
    ready.value = false
    error.value = ''
  }
  function visibleRefresh() {
    if (!document.hidden && panel.auth.authenticated) void refresh()
  }
  function monitor() {
    if (++consumers === 1) {
      timer = setInterval(visibleRefresh, 1600)
      document.addEventListener('visibilitychange', visibleRefresh)
      window.addEventListener('opsview:refresh-page', visibleRefresh)
    }
    visibleRefresh()
    return () => {
      if (--consumers === 0) {
        clearInterval(timer)
        document.removeEventListener('visibilitychange', visibleRefresh)
        window.removeEventListener('opsview:refresh-page', visibleRefresh)
      }
    }
  }
  window.addEventListener('opsview:session-cleared', clear)

  return { ready, error, state, locked, refresh, submit, monitor }
})

export function useInstallationMonitoring() {
  const installations = useInstallations()
  let stop: (() => void) | undefined
  onMounted(() => { stop = installations.monitor() })
  onUnmounted(() => stop?.())
  return installations
}

export function installationLabel(state: InstallationState, start = false) {
  if (state.submitting && !state.task) return '正在提交…'
  const uninstall = state.task?.operation.endsWith('.uninstall')
  if (state.task?.state === 'queued') return uninstall ? '等待卸载' : start ? '等待启动' : '等待安装'
  if (state.task?.state === 'running') return uninstall ? '卸载中' : start ? '正在启动…' : '安装中'
  if (state.task?.state === 'failed') return uninstall ? '卸载失败' : start ? '启动失败' : '安装失败'
  if (state.task?.state === 'interrupted') return '任务已中断'
  if (state.task?.state === 'cancelled') return '任务已取消'
  if (state.error) return '提交失败'
  return ''
}
