<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from 'vue'
import type { EditorView as Editor } from '@codemirror/view'
const props = defineProps<{ modelValue: string; readonly?: boolean; scrollX?: boolean; label?: string }>(),
  emit = defineEmits(['update:modelValue']),
  el = ref<HTMLElement>()
let editor: Editor
let alive = true
onMounted(async () => {
  const [{ EditorView }, { basicSetup }, { EditorState }] = await Promise.all([
    import('@codemirror/view'),
    import('codemirror'),
    import('@codemirror/state'),
  ])
  if (!alive || !el.value) return
  editor = new EditorView({
    doc: props.modelValue,
    parent: el.value,
    extensions: [
      basicSetup,
      EditorState.readOnly.of(!!props.readonly),
      EditorView.editable.of(!props.readonly),
      ...(props.scrollX ? [] : [EditorView.lineWrapping]),
      ...(props.label ? [EditorView.contentAttributes.of({
        'aria-label': props.label,
        ...(props.readonly ? { tabindex: '0', 'aria-readonly': 'true' } : {}),
      })] : []),
      EditorView.theme({
        '&': { fontSize: '13px', minHeight: props.scrollX ? '0' : '280px' },
        '.cm-scroller': {
          fontFamily: 'var(--font-mono)',
          minHeight: props.scrollX ? '0' : '280px',
          maxHeight: 'var(--ops-code-editor-max-height, 480px)',
          overflow: 'auto',
        },
        '.cm-gutters': { border: 'none' },
      }),
      EditorView.updateListener.of((v) => {
        if (v.docChanged) emit('update:modelValue', v.state.doc.toString())
      }),
    ],
  })
})
watch(
  () => props.modelValue,
  (v) => {
    if (editor && v !== editor.state.doc.toString())
      editor.dispatch({ changes: { from: 0, to: editor.state.doc.length, insert: v } })
  },
)
onUnmounted(() => {
  alive = false
  editor?.destroy()
})
</script>
<template><div ref="el" class="code-editor"></div></template>
