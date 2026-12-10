<script setup lang="ts">
import { computed, nextTick, ref } from 'vue'
import { ElMessage } from 'element-plus'
import AppDialog from './AppDialog.vue'
import { action, api, errorText, type Resource } from '../lib/api'
import { useInstallations } from '../stores/installations'
import { usePanel } from '../stores/panel'

const panel = usePanel()
const installations = useInstallations()
const visible = ref(false)
const choices = ref<Resource[]>([])
const selectedId = ref('')
const error = ref('')
const busy = ref(false)
const cancel = ref<{ $el: HTMLElement }>()
const selected = computed(() => choices.value.find((item) => item.id === selectedId.value))
const clean = computed(() => selected.value?.status === 'uninstalled')
const heading = computed(() => clean.value ? '清理记录' : choices.value[0]?.kind === 'plugin' ? '卸载插件' : '卸载实例')

function open(resources: Resource[], preferred?: string) {
  if (!resources.length || visible.value) return
  choices.value = resources
  selectedId.value = resources.find((item) => item.id === preferred)?.id
    ?? (resources.length === 1 ? resources[0].id : '')
  error.value = ''
  visible.value = true
}

async function confirm() {
  const resource = selected.value
  if (!resource || busy.value) return
  const pluginId = resource.kind === 'plugin' ? String(resource.config.pluginId || resource.name) : undefined
  const software = resource.kind === 'instance' ? String(resource.config.software) : undefined
  const key = pluginId ? 'plugin:' + pluginId : 'software:' + software
  if (installations.locked(key)) {
    error.value = '该资源已有任务正在处理，请查看任务详情。'
    return
  }
  error.value = ''
  busy.value = true
  try {
    if (resource.status === 'uninstalled') {
      await api('/resources/' + encodeURIComponent(resource.id), { method: 'DELETE' })
      await panel.refresh(['resources', 'tasks'])
      ElMessage.success('记录已清理')
    } else {
      const task = await installations.submit(key, async () => ({
        ...await action(resource.id, 'uninstall'),
        pluginId,
        software,
      }))
      if (!task) {
        error.value = '该资源已有任务正在处理，请查看任务详情。'
        return
      }
      ElMessage.success('卸载任务已提交')
    }
    visible.value = false
  } catch (err) {
    error.value = errorText(err)
  } finally {
    busy.value = false
  }
}

function resourceLabel(resource: Resource) {
  const version = String(resource.config.version || '')
  return version && !resource.name.endsWith(version)
    ? resource.name + ' · ' + version
    : resource.name
}

function focusCancel() {
  void nextTick(() => cancel.value?.$el.focus())
}

defineExpose({ open })
</script>

<template>
  <AppDialog
    v-model="visible"
    size="confirm"
    :class="{ 'ops-dialog--confirm-choice': choices.length > 1 }"
    :title="heading"
    :show-close="!busy"
    :close-on-click-modal="false"
    :close-on-press-escape="!busy"
    @opened="focusCancel"
  >
    <div class="uninstall-confirm-body">
      <select v-if="choices.length > 1" v-model="selectedId" aria-label="选择卸载实例" @change="error = ''">
        <option value="" disabled>请选择实例</option>
        <option v-for="item in choices" :key="item.id" :value="item.id">{{ resourceLabel(item) }}</option>
      </select>
      <p v-else-if="selected"><strong>{{ resourceLabel(selected) }}</strong></p>
      <p v-if="clean">清理记录并释放版本占用，业务数据保留。</p>
      <p v-else>卸载后自动清除实例记录，保留业务数据。有关联资源时会阻止卸载。</p>
      <p v-if="error" class="uninstall-error" role="alert">{{ error }}</p>
    </div>
    <template #footer>
      <el-button ref="cancel" :disabled="busy" @click="visible = false">取消</el-button>
      <el-button type="danger" :loading="busy" :disabled="!selected" @click="confirm">{{ clean ? '清理记录' : '卸载' }}</el-button>
    </template>
  </AppDialog>
</template>

<style scoped>
.uninstall-confirm-body p { margin: 0; }
.uninstall-confirm-body select {
  width: 100%;
  min-width: 0;
  min-height: var(--ops-control-height);
  padding-inline: 8px;
  border: 1px solid var(--el-border-color);
  border-radius: var(--el-border-radius-base);
  background: var(--el-fill-color-blank);
  color: var(--el-text-color-primary);
  font: inherit;
}
@media (max-width: 700px) {
  .uninstall-confirm-body select { min-height: 44px; }
}
.uninstall-confirm-body { display: grid; gap: 8px; }
.uninstall-error { color: var(--el-text-color-error, var(--el-color-danger)); }
</style>
