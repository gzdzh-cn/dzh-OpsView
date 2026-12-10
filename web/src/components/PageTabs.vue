<script setup lang="ts">
import { nextTick, onMounted, ref, watch } from 'vue'

const props = defineProps<{
  label: string
  items: { name: string; label: string }[]
}>()
const model = defineModel<string>({ required: true })
const emit = defineEmits<{ change: [name: string] }>()
const strip = ref<HTMLElement>()

function revealSelected(focus = false) {
  const element = strip.value
  const selected = element?.querySelector<HTMLButtonElement>('[aria-selected="true"]')
  if (!element || !selected) return
  if (focus) selected.focus({ preventScroll: true })
  const bounds = element.getBoundingClientRect()
  const tab = selected.getBoundingClientRect()
  if (tab.left < bounds.left) element.scrollLeft += tab.left - bounds.left
  else if (tab.right > bounds.right) element.scrollLeft += tab.right - bounds.right
}
function select(name: string) {
  if (model.value === name) return
  model.value = name
  emit('change', name)
}
async function navigate(event: KeyboardEvent) {
  const index = props.items.findIndex((item) => item.name === model.value)
  const count = props.items.length
  if (event.altKey || event.ctrlKey || event.metaKey || !count) return
  let next: number
  switch (event.key) {
    case 'ArrowLeft': next = (index + count - 1) % count; break
    case 'ArrowRight': next = (index + 1) % count; break
    case 'Home': next = 0; break
    case 'End': next = count - 1; break
    default: return
  }
  event.preventDefault()
  select(props.items[next].name)
  await nextTick()
  revealSelected(true)
}
watch(model, () => revealSelected(), { flush: 'post' })
onMounted(() => revealSelected())
</script>

<template>
  <div ref="strip" class="page-tabs" role="tablist" :aria-label="label" @keydown="navigate">
    <button
      v-for="(item, index) in items"
      :key="item.name"
      type="button"
      role="tab"
      :aria-selected="model === item.name"
      :tabindex="model === item.name || (index === 0 && !items.some((tab) => tab.name === model)) ? 0 : -1"
      @click="select(item.name)"
    >{{ item.label }}</button>
  </div>
</template>

<style scoped>
.page-tabs {
  display: flex;
  min-width: 0;
  margin-bottom: 12px;
  overflow-x: auto;
  scrollbar-width: none;
  border-bottom: 1px solid var(--el-border-color-lighter);
}
.page-tabs button {
  flex: 0 0 auto;
  appearance: none;
  padding: 0 12px;
  height: 36px;
  border: 0;
  border-bottom: 2px solid transparent;
  background: transparent;
  color: var(--el-text-color-regular);
  white-space: nowrap;
  font: inherit;
  font-size: 12px;
  cursor: pointer;
}
.page-tabs button:hover,
.page-tabs button[aria-selected="true"] {
  color: var(--el-color-primary);
}
.page-tabs button[aria-selected="true"] {
  border-bottom-color: var(--el-color-primary);
}
.page-tabs button:focus-visible {
  outline: 2px solid var(--el-color-primary);
  outline-offset: -3px;
}
@media (max-width: 768px) {
  .page-tabs button { height: 44px; }
}
</style>
