<script setup lang="ts">
import RefreshButton from './RefreshButton.vue'
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { api, errorText, post } from '../lib/api'
import { copyText } from '../lib/browser'
import AppDialog from './AppDialog.vue'
import DataList from './DataList.vue'

type Candidate = { request: string; code: string; fingerprint: string }
type Connection = {
  id: string
  listen: string
  endpoint: string
  sources: string[]
  ingress_addresses?: string[]
  state: 'waiting' | 'pending' | 'expired' | 'bound' | 'revoked'
  fingerprint?: string
  principal?: string
  environment_allowed?: boolean
  listening: boolean
  adopt_principal?: string
  candidates?: Candidate[]
}
type Action = 'generate' | 'regenerate' | 'confirm' | 'delete'
const labels = { waiting: '待连接', pending: '待核对', expired: '凭证已过期', bound: '已绑定', revoked: '已撤销' }
const rows = ref<Connection[]>([])
const loadError = ref('')
const error = ref('')
const copyError = ref('')
const action = ref<Action>('generate')
const row = ref<Connection>()
const current = computed(() => rows.value.find(item => item.id === row.value?.id) || row.value)
const claim = ref<Candidate>()
const editing = ref(false)
const verifying = ref(false)
const showingCredential = ref(false)
const saving = ref(false)
const password = ref('')
const code = ref('')
const credential = ref('')
const credentialAddress = ref('')
const port = ref<number | undefined>(19447)
const sources = ref('')
const environmentAllowed = ref(true)
const suggestedPort = ref(19447)
const configured = computed(() => !!port.value && port.value >= 1024 && port.value <= 65535 && !!sources.value.trim())
const verificationTitle = computed(() => action.value === 'delete' ? '删除 SaaS 对接' : action.value === 'confirm' ? '确认 SaaS 身份' : '验证管理员身份')
const lifetime = new AbortController()
let timer: ReturnType<typeof setInterval>
let reading = false

async function load() {
  if (reading || document.hidden) return
  reading = true
  try {
    const result = await api<{ connections?: Connection[]; bound_suggested_port?: number }>('/settings/saas', { signal: lifetime.signal })
    rows.value = result.connections || []
    suggestedPort.value = result.bound_suggested_port || 19447
    loadError.value = ''
  } catch (err) {
    if (!lifetime.signal.aborted) loadError.value = errorText(err)
  } finally {
    reading = false
  }
}

onMounted(() => {
  void load()
  timer = setInterval(load, 3500)
})
onUnmounted(() => {
  lifetime.abort()
  clearInterval(timer)
  clearCredential()
})

function edit(item?: Connection) {
  row.value = item
  const occupied = new Set(rows.value.map(connection => Number(connection.listen.split(':').at(-1))))
  let available = suggestedPort.value
  while (occupied.has(available) && available <= 65535) available++
  port.value = item ? Number(item.listen.split(':').at(-1)) : available <= 65535 ? available : undefined
  sources.value = item?.sources.join('\n') || ''
  environmentAllowed.value = item ? !!item.environment_allowed : true
  editing.value = true
}

function verify(kind: Action, candidate?: Candidate) {
  action.value = kind
  claim.value = candidate
  error.value = ''
  password.value = ''
  code.value = ''
  verifying.value = true
}

function remove(item: Connection) {
  row.value = item
  verify('delete')
}

function clearCredential() {
  credential.value = ''
  credentialAddress.value = ''
  copyError.value = ''
}

async function submit() {
  if (!password.value || saving.value) return
  const generating = action.value === 'generate' || action.value === 'regenerate'
  if (generating && !configured.value) return
  const hostname = window.location.hostname
  const host = hostname.startsWith('[') ? '[::]' : '0.0.0.0'
  saving.value = true
  error.value = ''
  try {
    const out = await post<{ credential?: string; endpoint?: string }>('/settings/saas/connections', {
      action: action.value,
      id: row.value?.id,
      request: claim.value?.request,
      confirmation: claim.value?.code,
      password: password.value,
      code: code.value,
      ...(generating ? {
        listen: host + ':' + port.value,
        endpoint: 'https://' + hostname + ':' + port.value,
        sources: sources.value.trim().split(/[\s,，]+/),
        environment_allowed: environmentAllowed.value,
      } : {}),
    })
    if (lifetime.signal.aborted) return
    verifying.value = false
    editing.value = false
    if (out.credential) {
      credential.value = out.credential
      credentialAddress.value = out.endpoint || ''
      showingCredential.value = true
    } else {
      ElMessage.success(action.value === 'delete' ? '对接已删除' : '已确认 SaaS 身份')
    }
    await load()
  } catch (err) {
    error.value = errorText(err)
  } finally {
    saving.value = false
    password.value = ''
    code.value = ''
  }
}

async function copy() {
  if (await copyText(credential.value)) {
    ElMessage.success('已复制连接凭证')
  } else {
    copyError.value = '请选中文字手动复制'
  }
}
</script>

<template>
  <section class="surface">
    <div class="page-toolbar">
      <div class="page-toolbar-left">
        <h3>SaaS 对接</h3>
        <el-button type="primary" @click="edit()">添加</el-button>
      </div>
      <div class="page-toolbar-right"><RefreshButton :run="load" /></div>
    </div>
    <el-alert v-if="loadError" :title="loadError" type="error" :closable="false">
      <el-button link @click="load">重试</el-button>
    </el-alert>
    <DataList state-key="saas-connections" :rows="rows">
      <el-table-column label="监听端口" min-width="110">
        <template #default="{ row }">{{ row.listen.split(':').at(-1) }}</template>
      </el-table-column>
      <el-table-column prop="endpoint" label="可达地址" min-width="215" show-overflow-tooltip />
      <el-table-column label="允许的来源" min-width="150" show-overflow-tooltip>
        <template #default="{ row }">{{ row.sources.join('、') }}</template>
      </el-table-column>
      <el-table-column label="状态" min-width="120">
        <template #default="{ row }">{{ row.listening ? labels[row.state as Connection['state']] : '监听不可用' }}</template>
      </el-table-column>
      <el-table-column prop="fingerprint" label="SaaS 指纹" min-width="165" show-overflow-tooltip />
      <el-table-column label="操作" min-width="120">
        <template #default="{ row }">
          <el-button link type="primary" @click="edit(row)">编辑</el-button>
          <el-button link type="danger" @click="remove(row)">删除</el-button>
        </template>
      </el-table-column>
    </DataList>
  </section>

  <AppDialog v-model="editing" size="small" :title="row ? '编辑 SaaS 对接' : '添加 SaaS 对接'" :close-on-click-modal="false">
    <el-form id="saas-connection" label-position="top" @submit.prevent="configured && verify(row ? 'regenerate' : 'generate')">
      <el-form-item label="监听端口" required>
        <el-input-number v-model="port" :min="1024" :max="65535" :precision="0" />
      </el-form-item>
      <el-form-item label="允许的 SaaS 来源 IP / CIDR" required>
        <el-input v-model="sources" type="textarea" :rows="2" placeholder="每行填写一个 IP 或 CIDR" />
      </el-form-item>
      <el-checkbox v-model="environmentAllowed">允许此 SaaS 一键配置环境</el-checkbox>
      <p v-if="row?.fingerprint" class="form-help">重新生成会立即断开当前机器连接。请用原 SaaS 身份接入并核对校验码。</p>
      <section v-if="current?.candidates?.length">
        <p class="form-help">与 SaaS 显示的校验码核对一致后确认绑定。</p>
        <el-button v-for="candidate in current.candidates" :key="candidate.request" type="primary" plain @click="verify('confirm', candidate)">
          核对 {{ candidate.code }}
        </el-button>
      </section>
    </el-form>
    <template #footer>
      <el-button @click="editing = false">取消</el-button>
      <el-button type="primary" native-type="submit" form="saas-connection" :disabled="!configured">{{ row ? '重新生成' : '生成' }}</el-button>
    </template>
  </AppDialog>

  <AppDialog v-model="verifying" size="small" :title="verificationTitle" :close-on-click-modal="false"
    :close-on-press-escape="!saving" :show-close="!saving" @close="password = ''; code = ''">
    <el-form id="saas-connection-verification" label-position="top" :disabled="saving" @submit.prevent="submit">
      <el-alert v-if="error" type="error" :title="error" :closable="false" />
      <p v-if="action === 'delete'">删除 {{ row?.endpoint }} 后，SaaS 连接将失效。已上线网站继续运行。</p>
      <p v-if="claim">请确认 SaaS 显示的校验码为 <strong>{{ claim.code }}</strong>。</p>
      <el-form-item label="管理员密码" required>
        <el-input v-model="password" type="password" autocomplete="current-password" />
      </el-form-item>
      <el-form-item label="双因素验证码（如已启用）">
        <el-input v-model="code" inputmode="numeric" autocomplete="one-time-code" />
      </el-form-item>
    </el-form>
    <template #footer>
      <el-button :disabled="saving" @click="verifying = false">取消</el-button>
      <el-button :type="action === 'delete' ? 'danger' : 'primary'" native-type="submit" form="saas-connection-verification" :disabled="!password" :loading="saving">
        {{ action === 'delete' ? '确认删除' : '确认' }}
      </el-button>
    </template>
  </AppDialog>

  <AppDialog v-model="showingCredential" size="small" title="SaaS 连接凭证" destroy-on-close :close-on-click-modal="false" @close="clearCredential">
    <p class="form-help">连接地址 {{ credentialAddress }}</p>
    <p>请复制到 SaaS 的「添加子服务器」或「编辑」。凭证只显示一次，10 分钟内有效。</p>
    <el-input :model-value="credential" type="textarea" :rows="5" aria-label="SaaS 连接凭证" readonly />
    <p v-if="copyError" role="status">{{ copyError }}</p>
    <template #footer>
      <el-button @click="showingCredential = false">关闭</el-button>
      <el-button type="primary" @click="copy">复制凭证</el-button>
    </template>
  </AppDialog>
</template>
