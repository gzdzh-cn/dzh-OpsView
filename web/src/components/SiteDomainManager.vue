<script setup lang="ts">
import { copyOrSelect } from '../lib/clipboard'
import { confirmAction } from '../lib/confirm'
import { computed, ref, watch } from 'vue'
import { errorText, type Config } from '../lib/api'
const config = defineModel<Config>({ required: true })
const props = defineProps<{
  committed: Config
  siteId: string
  port: number
  busy: boolean
  child?: boolean
  managed?: boolean
  sslLabel?: string
  directories: string[]
  apply: () => Promise<boolean>
}>()
const input = ref(''),
  directory = ref(''),
  error = ref(''),
  checked = ref<string[]>([])
watch(
  () => [props.siteId, props.child],
  () => {
    input.value = ''
    error.value = ''
    checked.value = []
  },
)
function parse(value: string) {
  if (value.startsWith('[')) {
    const match = value.match(/^\[([^\]]+)\]:(\d+)$/)
    if (match) return { host: match[1]!, port: Number(match[2]) }
  }
  const match = value.match(/^([^:]+):(\d+)$/)
  return match ? { host: match[1]!, port: Number(match[2]) } : { host: value, port: props.port }
}
const rows = computed(() =>
  props.child
    ? (props.committed.subdirectoryBindings || []).map((b: Config, index: number) => ({
        ...b,
        key: String(index),
        port: b.port || props.port,
      }))
    : String(props.committed.domains || '')
        .split(/\s+/)
        .filter(Boolean)
        .map((value, index) => ({ ...parse(value), value, key: value, primary: index === 0 })),
)
function secureBinding(row: Config) {
  return !!props.committed.tls && (row.port === props.port || row.port === (props.committed.httpsPort || 443))
}
function publicPort(row: Config) {
  return secureBinding(row) ? Number(props.committed.publicHTTPSPort || props.committed.httpsPort || 443) : Number(row.port)
}
function registeredHost(row: Config) {
  const host = String(row.host || '').replace(/^\[(.+)\]$/, '$1')
  if (!host.startsWith('*.')) return host
  const suffix = host.slice(1).toLowerCase()
  const match = rows.value.find((candidate: Config) => {
    const name = String(candidate.host).toLowerCase()
    return candidate.port === row.port && name.endsWith(suffix) && /^[a-z0-9-]+$/.test(name.slice(0, -suffix.length))
  })
  return String(match?.host || '')
}
function link(row: Config) {
  const host = registeredHost(row)
  if (!host || /[\s*@/?#\\]/.test(host)) return ''
  const secure = secureBinding(row)
  const port = publicPort(row)
  if (!Number.isInteger(port) || port < 1 || port > 65535) return ''
  try {
    return new URL(`${secure ? 'https' : 'http'}://${host.includes(':') ? '[' + host + ']' : host}:${port}/`).href
  } catch { return '' }
}
async function add() {
  error.value = ''
  const values = input.value.toLowerCase().split(/\s+/).filter(Boolean)
  if (!values.length) {
    error.value = '请填写需要绑定的域名，每行一个'
    return
  }
  if (props.child && !directory.value) {
    error.value = '请选择子目录'
    return
  }
  if (props.child)
    config.value.subdirectoryBindings = [
      ...(props.committed.subdirectoryBindings || []),
      ...values.map((v) => ({ ...parse(v), directory: directory.value })),
    ]
  else
    config.value.domains = [
      ...String(props.committed.domains || '')
        .split(/\s+/)
        .filter(Boolean),
      ...values,
    ].join('\n')
  if (await props.apply()) {
    input.value = ''
    checked.value = []
  }
}
async function remove(keys: string[]) {
  try {
    await confirmAction(`将解除 ${keys.length} 个域名绑定，网站文件保留。`, '解除域名绑定', {
      confirmButtonText: '解除绑定',
      cancelButtonText: '取消',
    })
    if (props.child)
      config.value.subdirectoryBindings = (props.committed.subdirectoryBindings || []).filter(
        (_: Config, i: number) => !keys.includes(String(i)),
      )
    else
      config.value.domains = String(props.committed.domains || '')
        .split(/\s+/)
        .filter((v) => v && !keys.includes(v))
        .join('\n')
    if (await props.apply()) checked.value = []
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') error.value = errorText(e)
  }
}
</script>
<template>
  <div class="site-domain-manager">
    <el-alert v-if="committed.disabled || committed.runtimeStatus === 'stopped'" title="站点已停用" type="info" :closable="false" />
    <template v-if="!managed">
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <el-input
      v-model="input"
      aria-label="添加绑定域名"
      type="textarea"
      :rows="3"
      placeholder="每行一个域名，例如 www.example.com&#10;自定义端口：www.example.com:8080&#10;泛域名：*.example.com；IPv6：[地址]:8080"
      :disabled="busy"
    />
    <div class="page-toolbar">
      <el-select
        v-if="child"
        v-model="directory"
        filterable
        allow-create
        default-first-option
        placeholder="选择子目录"
        aria-label="绑定子目录"
      >
        <el-option v-for="dir in directories" :key="dir" :value="dir" :label="dir" />
      </el-select>
      <el-button type="primary" :loading="busy" @click="add">添加域名</el-button>
      <el-button :disabled="busy || !checked.length" @click="remove(checked)">批量解除</el-button>
      <small class="form-help">
        默认端口 {{ port }}；HTTPS 使用证书设置。{{
          child ? '目录相对于项目根目录。' : '首个域名为主域名。'
        }}
      </small>
    </div>
    </template>
    <div v-if="managed" class="managed-domains">
      <div v-for="row in rows" :key="row.key" class="managed-domain">
        <div>
          <a v-if="link(row)" :href="link(row)" target="_blank" rel="noopener noreferrer" :title="link(row)">{{ row.host }}<span aria-hidden="true"> ↗</span></a>
          <span v-else>{{ row.host }}</span>
          <el-tag v-if="row.primary" size="small" type="info">主域名</el-tag>
        </div>
        <span>端口 {{ publicPort(row) }}</span>
        <span>SSL {{ sslLabel }}</span>
        <el-button v-if="link(row)" link type="primary" @click="copyOrSelect(link(row))">复制地址</el-button>
      </div>
    </div>
    <el-table v-else
      :data="rows"
      row-key="key"
      @selection-change="(items: Config[]) => (checked = items.map((r) => r.key))"
    >
      <el-table-column type="selection" width="42" :selectable="(row: Config) => !row.primary" />
      <el-table-column label="域名" min-width="170" show-overflow-tooltip>
        <template #default="{ row }">
          <a v-if="link(row)" :href="link(row)" target="_blank" rel="noopener noreferrer" :title="link(row)">{{ row.host }}<span aria-hidden="true"> ↗</span></a>
          <span v-else :title="'请使用实际绑定的子域名访问'">{{ row.host }}</span>
          <el-tag v-if="row.primary" size="small" type="info">主域名</el-tag>
        </template>
      </el-table-column>
      <el-table-column label="端口" width="78"><template #default="{ row }">{{ publicPort(row) }}</template></el-table-column>
      <el-table-column
        v-if="child"
        label="目录"
        prop="directory"
        min-width="100"
        show-overflow-tooltip
      />
      <el-table-column label="操作" width="150">
        <template #default="{ row }">
          <el-button v-if="link(row)" link type="primary" @click="copyOrSelect(link(row))">复制地址</el-button>
          <template v-if="!row.primary">
          <el-button link type="danger" :disabled="busy" @click="remove([row.key])">
            解除
          </el-button>
          </template>
        </template>
      </el-table-column>
    </el-table>
    <small v-if="managed" class="form-help">域名由 SaaS 平台统一管理。</small>
  </div>
</template>
<style scoped>
.site-domain-manager {
  display: grid;
  gap: 12px;
  min-width: 0;
}
.site-domain-manager a {
  color: var(--el-color-primary);
  text-decoration: none;
}
.site-domain-manager .el-tag {
  margin-left: 6px;
}
.managed-domain {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto auto auto;
  align-items: center;
  gap: 12px;
  padding: 12px 0;
  border-bottom: 1px solid var(--el-border-color-lighter);
  overflow-wrap: anywhere;
}
.site-domain-manager a:hover { text-decoration: underline; }
@media (max-width: 767px) {
  .managed-domain { grid-template-columns: minmax(0, 1fr); gap: 4px; justify-items: start; }
  .managed-domain a { display: inline-block; min-height: 44px; padding-block: 10px; }
}
</style>
