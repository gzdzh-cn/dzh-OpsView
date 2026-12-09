import { api, type Task } from './api'

export async function waitForTask(id: string, signal?: AbortSignal) {
  for (;;) {
    signal?.throwIfAborted()
    const task = await api<Task>('/tasks/' + encodeURIComponent(id), { signal })
    if (task.state === 'succeeded') return task
    if (['failed', 'cancelled', 'interrupted'].includes(task.state)) {
      throw new Error(task.error || '任务未完成')
    }
    await new Promise<void>((resolve, reject) => {
      function cancel() {
        clearTimeout(timer)
        reject(signal?.reason)
      }
      const timer = setTimeout(() => {
        signal?.removeEventListener('abort', cancel)
        resolve()
      }, 1200)
      if (signal?.aborted) cancel()
      else signal?.addEventListener('abort', cancel, { once: true })
    })
  }
}
