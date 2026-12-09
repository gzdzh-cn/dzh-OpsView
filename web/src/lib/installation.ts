import type { Resource, Task } from './api'

export function isInstalled(resource?: Resource): boolean {
  if (
    !resource ||
    resource.status === 'uninstalled' ||
    resource.config.retainedData ||
    resource.config.installationIncomplete
  ) return false
  return !!resource.config.installedAt || ['ready', 'running', 'stopped'].includes(resource.status)
}

export function installInProgress(tasks: Task[], resource?: Resource): boolean {
  return !!resource && tasks.some(
    (task) =>
      task.resourceId === resource.id &&
      task.operation === resource.kind + '.install' &&
      ['queued', 'running'].includes(task.state),
  )
}

export function instancePasswordError(password: string): string {
  const length = new TextEncoder().encode(password).length
  return length < 12 || length > 128 || /[\x00\r\n]/.test(password)
    ? '密码须为 12–128 个 UTF-8 字节，不能包含 NUL 或换行'
    : ''
}

export function randomInstancePassword(): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
  return Array.from(crypto.getRandomValues(new Uint8Array(24)), (byte) => alphabet[byte % 64]).join('')
}
