<script setup lang="ts">
import RefreshButton from './RefreshButton.vue'
import { ref, watch } from 'vue'

const model = defineModel<string>({ required: true })
const props = defineProps<{ label: string; placeholder?: string; loading?: boolean; refresh: (query: string) => unknown }>()
const emit = defineEmits<{ search: [query: string] }>()
const draft = ref(model.value)
let composing = false
let blurredDuringComposition = false
watch(model, (query) => (draft.value = query))

function apply(force = false) {
  if (composing) return
  const query = draft.value.trim()
  draft.value = query
  const changed = query !== model.value
  if (changed) model.value = query
  if (force) return props.refresh(query)
  else if (changed) emit('search', query)
}

function enter(event: KeyboardEvent) {
  if (event.isComposing || event.keyCode === 229 || composing) return
  event.preventDefault()
  apply()
}

function blur() {
  if (composing) blurredDuringComposition = true
  else apply()
}

function compositionEnd() {
  composing = false
  if (blurredDuringComposition) {
    blurredDuringComposition = false
    // Element Plus updates the model at the end of the same event.
    queueMicrotask(() => apply())
  }
}
</script>

<template>
  <div class="toolbar-search">
    <el-input
      v-model="draft"
      clearable
      :placeholder="placeholder || label"
      :aria-label="label"
      @keydown.enter="enter"
      @blur="blur"
      @compositionstart="composing = true"
      @compositionend="compositionEnd"
    />
    <RefreshButton
      icon-only
      :busy="loading"
      :label="'刷新' + label.replace(/^搜索/, '')"
      :run="() => apply(true)"
      @mousedown.prevent
    />
  </div>
</template>
