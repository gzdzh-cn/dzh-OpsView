<script setup lang="ts">
import { nextTick, onMounted, onUnmounted, ref } from 'vue'
import { api, errorText } from '../lib/api'
import { confirmAction } from '../lib/confirm'
import ToolbarSearch from './ToolbarSearch.vue'

type Entry = { cursor: string; text: string }
type Journal = {
  entries: Entry[]
  before: string
  after: string
  hasNewer?: boolean
  reset?: boolean
}
type Direction = 'latest' | 'older' | 'newer'

const props = defineProps<{ instanceId: string }>()
const endpoint = `/instances/${encodeURIComponent(props.instanceId)}/logs`
const entries = ref<Entry[]>([])
const search = ref('')
const before = ref('')
const after = ref('')
const auto = ref(true)
const viewport = ref<HTMLElement>()
const error = ref('')
const loading = ref<Direction>()
const clearing = ref(false)
const newCount = ref(0)
let activeSearch = ''
let request: AbortController | undefined
let pending: Promise<void> | undefined
let timer: ReturnType<typeof setInterval>
let alive = true
let retryDirection: Direction = 'latest'

function atBottom() {
  const el = viewport.value
  return !el || el.scrollHeight - el.scrollTop - el.clientHeight < 30
}

function jumpToLatest() {
  const el = viewport.value
  if (el) el.scrollTop = el.scrollHeight
  newCount.value = 0
}

function reset(query = activeSearch) {
  request?.abort()
  pending = undefined
  loading.value = undefined
  entries.value = []
  before.value = ''
  after.value = ''
  activeSearch = query
  newCount.value = 0
  return read('latest')
}

function read(direction: Direction, follow = false): Promise<void> {
  if (!alive) return Promise.resolve()
  if (pending) return pending
  if (direction === 'older' && !before.value) return Promise.resolve()
  if (direction === 'newer' && !after.value) direction = 'latest'
  const reads = new AbortController()
  request = reads
  loading.value = direction
  error.value = ''
  pending = (async () => {
    try {
      do {
        const query = new URLSearchParams({ kind: 'service', search: activeSearch })
        if (direction === 'older') query.set('before', before.value)
        if (direction === 'newer') query.set('after', after.value)
        const page = await api<Journal>(endpoint + '?' + query, { signal: reads.signal })
        if (reads.signal.aborted) return
        if (page.reset) {
          void reset()
          return
        }
        const el = viewport.value
        const height = el?.scrollHeight || 0
        const top = el?.scrollTop || 0
        const shouldFollow = follow || atBottom()
        const seen = new Set(entries.value.map((row) => row.cursor))
        const added = page.entries.filter((row) => !seen.has(row.cursor))
        const oldAfter = after.value
        if (direction === 'older') {
          entries.value = [...added, ...entries.value]
          before.value = page.before
        } else if (direction === 'newer') {
          entries.value = [...entries.value, ...added]
          after.value = page.after
          if (!shouldFollow) newCount.value += added.length
        } else {
          entries.value = page.entries
          before.value = page.before
          after.value = page.after
        }
        await nextTick()
        if (reads.signal.aborted) return
        if (direction === 'older' && el) el.scrollTop = top + el.scrollHeight - height
        else if (direction === 'latest' || shouldFollow) jumpToLatest()
        if (!(direction === 'newer' && follow && page.hasNewer && page.after !== oldAfter)) break
      } while (!reads.signal.aborted)
    } catch (cause) {
      if (!reads.signal.aborted) {
        retryDirection = direction
        error.value = errorText(cause)
      }
    } finally {
      if (request === reads) {
        loading.value = undefined
        pending = undefined
      }
    }
  })()
  return pending
}

async function refresh(query: string) {
  if (clearing.value) return
  if (query !== activeSearch) return reset(query)
  if (pending) {
    const previous = request
    await pending
    if (previous?.signal.aborted || clearing.value) return
  }
  return read('newer', true)
}

function poll() {
  if (auto.value && !clearing.value && !document.hidden && !pending) void read('newer')
}

function handleScroll() {
  if (atBottom()) newCount.value = 0
  if (!pending && !clearing.value && viewport.value && viewport.value.scrollTop <= 24) void read('older')
}

async function clearLogs() {
  if (clearing.value) return
  clearing.value = true
  try {
    await confirmAction('清除后，此实例的日志页面只显示新的记录。系统日志将保留。', '清除 Caddy 日志', {
      confirmButtonText: '清除日志',
      cancelButtonText: '取消',
    })
    if (!alive) return
    const clear = new AbortController()
    request?.abort()
    request = clear
    pending = undefined
    loading.value = undefined
    await api(endpoint + '/clear', {
      method: 'POST', body: JSON.stringify({ confirmed: true }), signal: clear.signal,
    })
    if (!clear.signal.aborted) await reset(search.value)
  } catch (cause) {
    if (alive && cause !== 'cancel' && cause !== 'close') {
      retryDirection = 'newer'
      error.value = errorText(cause)
    }
  } finally {
    clearing.value = false
  }
}

function download() {
  const link = document.createElement('a')
  const url = URL.createObjectURL(new Blob([entries.value.map((row) => row.text).join('\n')], {
    type: 'text/plain;charset=utf-8',
  }))
  link.href = url
  link.download = 'caddy-logs.log'
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 0)
}

onMounted(() => {
  void read('latest')
  document.addEventListener('visibilitychange', poll)
  timer = setInterval(poll, 3000)
})
onUnmounted(() => {
  alive = false
  request?.abort()
  clearInterval(timer)
  document.removeEventListener('visibilitychange', poll)
})
</script>

<template>
  <div class="caddy-journal">
    <div class="page-toolbar journal-toolbar">
      <div class="journal-actions">
        <el-button :disabled="!entries.length || clearing" @click="download">下载当前结果</el-button>
        <el-button :disabled="clearing" @click="clearLogs">清除日志</el-button>
        <el-switch v-model="auto" aria-label="自动刷新（3 秒）" active-text="自动刷新（3 秒）" @change="poll" />
      </div>
      <ToolbarSearch
        v-model="search" label="搜索 Caddy 日志"
        :loading="clearing || !!loading"
        :refresh="refresh"
        @search="(query) => { if (!clearing) void reset(query) }"
      />
    </div>
    <div v-if="error" class="journal-feedback" role="alert">
      {{ error }} <el-button text type="primary" :disabled="clearing || !!loading" @click="read(retryDirection)">重新读取</el-button>
    </div>
    <div ref="viewport" class="journal-viewport" tabindex="0" aria-label="Caddy 运行日志" @scroll.passive="handleScroll">
      <div v-if="before" class="journal-feedback journal-older">
        <el-button text :loading="loading === 'older'" :disabled="clearing || !!loading" @click="read('older')">加载更早日志</el-button>
      </div>
      <pre v-if="entries.length" class="journal-lines"><span v-for="row in entries" :key="row.cursor">{{ row.text }}</span></pre>
      <p v-else class="journal-feedback">{{ loading ? '正在读取日志…' : search ? '暂无匹配日志' : '暂无运行日志' }}</p>
    </div>
    <div v-if="newCount" class="journal-feedback journal-new" aria-live="polite">
      <el-button text type="primary" @click="jumpToLatest">查看 {{ newCount }} 条新日志</el-button>
    </div>
  </div>
</template>

<style scoped>
.caddy-journal {
  display: grid;
  min-width: 0;
  gap: 12px;
}
.journal-toolbar, .journal-actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}
.journal-actions :deep(.el-button) {
  margin: 0;
}
.journal-toolbar :deep(.toolbar-search) {
  margin-inline-start: auto;
}
.journal-viewport {
  box-sizing: border-box;
  height: clamp(150px, 47vh, 480px);
  overflow: auto;
  overscroll-behavior: contain;
  overflow-anchor: none;
  background: var(--el-fill-color-light);
  border: 1px solid var(--el-border-color);
  border-radius: var(--el-border-radius-base);
}
.journal-lines {
  margin: 0;
  padding: 12px;
  font: 13px/1.55 var(--font-mono);
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
.journal-lines span {
  display: block;
}
.journal-feedback {
  padding: 0 12px;
  color: var(--el-text-color-regular);
}
.journal-older, .journal-new {
  text-align: center;
}
</style>
