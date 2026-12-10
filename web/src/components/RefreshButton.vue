<script setup lang="ts">
import { Loading, Refresh } from '@element-plus/icons-vue'
import { ref } from 'vue'

const props = withDefaults(defineProps<{
  run: () => unknown
  label?: string
  busy?: boolean
  iconOnly?: boolean
}>(), { label: '刷新' })
const pending = ref(false)

async function refresh() {
  if (pending.value || props.busy) return
  pending.value = true
  const feedback = new Promise<void>((resolve) => setTimeout(resolve, 250))
  try {
    await props.run()
  } finally {
    await feedback
    pending.value = false
  }
}

defineExpose({ refresh })
</script>

<template>
  <el-button
    class="refresh-button"
    :class="{ 'refresh-button--pending': pending, 'refresh-button--icon-only': iconOnly }"
    :icon="pending ? Loading : Refresh"
    :disabled="pending || busy"
    :aria-busy="pending"
    :aria-label="label"
    :title="pending ? '刷新中…' : label"
    @click="refresh"
  >
    <template v-if="!iconOnly">{{ pending ? '刷新中…' : label }}</template>
    <span class="refresh-announcement" role="status">{{ pending ? '刷新中…' : '' }}</span>
  </el-button>
</template>

<style scoped>
.refresh-button--pending:disabled {
  color: var(--el-text-color-regular);
}
.refresh-button--pending :deep(.el-icon) {
  animation: rotating 1s linear infinite;
}
.refresh-button--icon-only :deep(.el-icon + span) {
  margin-inline-start: 0;
}
.refresh-announcement {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip-path: inset(50%);
  white-space: nowrap;
}
@media (prefers-reduced-motion: reduce) {
  .refresh-button--pending :deep(.el-icon) {
    animation: none;
  }
}
</style>
