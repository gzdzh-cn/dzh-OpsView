import { ElMessageBox, type ElMessageBoxOptions } from 'element-plus'
import { nextTick } from 'vue'

export function confirmAction(message: string, title: string, options: ElMessageBoxOptions = {}) {
  const destructive = options.confirmButtonType === 'danger' ||
    /^(?:卸载|删除|永久删除|清空|清除|移除|清理记录|撤销|销毁|强制删除)/.test(options.confirmButtonText || '')
  const decision = ElMessageBox.confirm(message, title, {
    ...options,
    customClass: ['ops-confirm', options.customClass].filter(Boolean).join(' '),
    ...(destructive ? { confirmButtonType: 'danger', autofocus: false } : {}),
  })
  if (!destructive) return decision

  // Element Plus can initially focus the dialog instead of its confirm button.
  // Once the focus trap starts, direct focus to the safe action in that dialog.
  const focusCancel = (event: FocusEvent) => {
    const box = (event.target as HTMLElement)?.closest('.el-message-box.ops-confirm')
    const cancel = box?.querySelector<HTMLButtonElement>('.el-message-box__btns .el-button:not(.el-button--danger)')
    if (!cancel) return
    document.removeEventListener('focusin', focusCancel)
    void nextTick(() => cancel.focus())
  }
  document.addEventListener('focusin', focusCancel)
  return decision.finally(() => document.removeEventListener('focusin', focusCancel))
}
