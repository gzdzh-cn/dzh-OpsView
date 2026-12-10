<script setup lang="ts">
import RefreshButton from './RefreshButton.vue'
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { api, errorText, post } from '../lib/api'
import AppDialog from './AppDialog.vue'
import DataList from './DataList.vue'
import { usePanel } from '../stores/panel'

type Candidate = { request: string; code: string; fingerprint: string }
type Connection = {
  id: string
  listen: string
  endpoint: string
  sources: string[]
  ingress_addresses?: string[]
  state: 'waiting' | 'pending' | 'expired' | 'bound' | 'revoked'
  fingerprint?: string
  environment_allowed?: boolean
  listening: boolean
  adopt_principal?: string
  candidates?: Candidate[]
}
type Action = 'add' | 'confirm' | 'regenerate' | 'revoke' | 'authorize-environment' | 'update-ingress'
defineProps<{ legacyIdentities: { id: string }[] }>()
const labels = {
  waiting: '待连接',
  pending: '待核对',
  expired: '凭证已过期',
  bound: '已绑定',
  revoked: '已撤销',
}
const rows = ref<Connection[]>([])
const loadError = ref('')
const error = ref('')
const action = ref<Action>('add')
const row = ref<Connection>()
const claim = ref<Candidate>()
const open = ref(false)
const saving = ref(false)
const password = ref('')
const code = ref('')
const credential = ref('')
const port = ref(19447)
const listenIP = ref('')
const sources = ref('')
const endpoint = ref('')
const ingress = ref('')
const adoptPrincipal = ref('')
const panel = usePanel()
const environmentAllowed = ref(false)
const environmentMySQL = ref('')
const mysqlInstances = computed(() => panel.resources.filter(item =>
  item.kind === 'instance' && item.config.software === 'mysql' && item.config.mode === 'native' &&
  !item.config.installationIncomplete && ['ready', 'running', 'stopped'].includes(item.status),
))
const suggestedPort = ref(19447)
const advanced = ref(false)
const defaultEndpoint = computed(() => 'https://' + window.location.hostname + ':' + port.value)
const address = computed(() => endpoint.value.trim() || defaultEndpoint.value)
const words = (value: string) => value.trim().split(/[\s,，]+/).filter(Boolean)
const title = computed(() => ({
  add: '添加 SaaS 对接',
  confirm: '确认 SaaS 身份',
  regenerate: '重新生成连接凭证',
  revoke: '撤销 SaaS 连接',
  'authorize-environment': '一键配置环境授权',
  'update-ingress': '高级设置',
})[action.value])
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
})

function show(kind: Action, item?: Connection, candidate?: Candidate) {
  action.value = kind
  row.value = item
  claim.value = candidate
  error.value = ''
  credential.value = ''
  password.value = ''
  code.value = ''
  environmentAllowed.value = kind === 'authorize-environment' || !!item?.environment_allowed
  environmentMySQL.value = ''
  if (kind === 'confirm' || kind === 'authorize-environment') void panel.refresh(['resources'])
  if (kind === 'add') {
    const occupied = new Set(rows.value.map((item) => Number(item.listen.split(':').at(-1))))
    let available = suggestedPort.value
    while (occupied.has(available)) available++
    port.value = available
    listenIP.value = ''
    sources.value = ''
    endpoint.value = ''
    ingress.value = ''
    adoptPrincipal.value = ''
    advanced.value = false
  }
  if (kind === 'update-ingress') ingress.value = item?.ingress_addresses?.join('\n') || ''
  open.value = true
}

async function submit() {
  if (!password.value || saving.value) return
  const host = listenIP.value.trim().replace(/^\[|\]$/g, '') || (window.location.hostname.startsWith('[') ? '::' : '0.0.0.0')
  saving.value = true
  error.value = ''
  try {
    const out = await post<{ credential: string }>('/settings/saas/connections', {
      action: action.value,
      id: row.value?.id,
      request: claim.value?.request,
      confirmation: claim.value?.code,
      password: password.value,
      code: code.value,
      environment_allowed: environmentAllowed.value,
      environment_mysql: environmentAllowed.value ? environmentMySQL.value : undefined,
      ...(action.value === 'add' ? {
        listen: (host.includes(':') ? '[' + host + ']' : host) + ':' + port.value,
        endpoint: address.value,
        sources: words(sources.value),
        ingress_addresses: words(ingress.value),
        adopt_principal: adoptPrincipal.value || undefined,
      } : action.value === 'update-ingress' ? { ingress_addresses: words(ingress.value) } : {}),
    })
    credential.value = out.credential
    if (!out.credential) open.value = false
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
  try {
    await navigator.clipboard.writeText(credential.value)
    ElMessage.success('已复制连接凭证')
  } catch {
    error.value = '请选中文字手动复制'
  }
}
</script>

<template>
  <section class="surface">
    <div class="page-toolbar">
      <div class="page-toolbar-left">
        <h3>SaaS 对接</h3>
        <el-button type="primary" @click="show('add')">添加</el-button>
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
      <el-table-column label="操作" min-width="285">
        <template #default="{ row }">
          <el-button v-if="row.state !== 'bound'" link type="primary" @click="show('regenerate', row)">重新生成凭证</el-button>
          <el-button v-if="row.state === 'bound'" link type="primary" @click="show('authorize-environment', row)">{{ row.environment_allowed ? '环境授权' : '授权配置环境' }}</el-button>
          <el-button v-if="row.state !== 'revoked'" link @click="show('update-ingress', row)">高级设置</el-button>
          <el-button v-if="row.state === 'bound'" link type="danger" @click="show('revoke', row)">撤销</el-button>
          <el-button v-for="candidate in row.candidates || []" :key="candidate.request" link type="primary" @click="show('confirm', row, candidate)">
            核对 {{ candidate.code }}
          </el-button>
        </template>
      </el-table-column>
    </DataList>
  </section>
  <AppDialog v-model="open" size="small" :title="title" :close-on-click-modal="false" :show-close="!saving" :close-on-press-escape="!saving" @closed="credential = ''; password = ''; code = ''">
    <el-alert v-if="error" type="error" :title="error" :closable="false" />
    <template v-if="credential">
      <p>请将凭证粘贴到 SaaS 的「{{ (action === 'add' ? adoptPrincipal : row?.state !== 'revoked' && row?.adopt_principal) ? '以原身份接入' : '添加子服务器' }}」。凭证 10 分钟内有效。</p>
      <el-input v-model="credential" aria-label="SaaS 连接凭证" type="textarea" :rows="5" readonly />
    </template>
    <el-form v-else id="saas-connection" label-position="top" :disabled="saving" @submit.prevent="submit">
      <template v-if="action === 'add'">
        <el-form-item label="监听端口" required>
          <el-input-number v-model="port" :min="1024" :max="65535" :precision="0" />
        </el-form-item>
        <el-form-item label="允许的 SaaS 来源 IP / CIDR" required>
          <el-input v-model="sources" type="textarea" :rows="2" placeholder="每行填写一个 IP 或 CIDR" />
        </el-form-item>
        <p class="form-help">连接地址 {{ address }}</p>
        <el-button link type="primary" :aria-expanded="advanced" @click="advanced = !advanced">高级设置</el-button>
        <template v-if="advanced">
          <el-form-item label="本机监听 IP"><el-input v-model="listenIP" /></el-form-item>
          <el-form-item label="SaaS 可达地址"><el-input v-model="endpoint" :placeholder="defaultEndpoint" /></el-form-item>
          <el-form-item label="网站入口 IP"><el-input v-model="ingress" /></el-form-item>
          <el-form-item v-if="legacyIdentities.length" label="迁移原机器身份">
            <el-select v-model="adoptPrincipal" clearable placeholder="选择原机器身份">
              <el-option v-for="identity in legacyIdentities" :key="identity.id" :value="identity.id" :label="identity.id" />
            </el-select>
            <p class="form-help">SaaS 需使用原机器证书发起接入。完成并检查站点后，可关闭已停用的旧入口。</p>
          </el-form-item>
        </template>
      </template>
      <template v-if="action === 'update-ingress'">
        <p class="form-help">网站入口 IP 由本节点所有 SaaS 对接共用。保存将短暂重启机器监听。</p>
        <el-form-item label="网站入口 IP" required>
          <el-input v-model="ingress" type="textarea" :rows="3" placeholder="每行填写一个公网 IP" />
        </el-form-item>
      </template>
      <p v-if="claim">请确认 SaaS 正在显示校验码 <strong>{{ claim.code }}</strong>。</p>
      <template v-if="action === 'confirm' || action === 'authorize-environment'">
        <el-checkbox v-model="environmentAllowed">允许此 SaaS 一键配置环境</el-checkbox>
        <p class="form-help">允许安装或启动网站入口及 MySQL，补全证书申请设置。</p>
        <el-form-item v-if="environmentAllowed && mysqlInstances.length" label="授权复用的 MySQL">
          <el-select v-model="environmentMySQL" clearable placeholder="选择实例（可留空）">
            <el-option v-for="item in mysqlInstances" :key="item.id" :label="item.name" :value="item.id" />
          </el-select>
          <p class="form-help">获准的 SaaS 仅能在该实例上管理归属自己的站点库。</p>
        </el-form-item>
      </template>
      <p v-if="action === 'revoke'">撤销后，该 SaaS 将失去管理连接。已部署的网站继续运行。</p>
      <el-form-item label="管理员密码" required><el-input v-model="password" type="password" autocomplete="current-password" /></el-form-item>
      <el-form-item label="双因素验证码（如已启用）"><el-input v-model="code" inputmode="numeric" autocomplete="one-time-code" /></el-form-item>
    </el-form>
    <template #footer>
      <el-button :disabled="saving" @click="open = false">{{ credential ? '关闭' : '取消' }}</el-button>
      <el-button v-if="credential" type="primary" @click="copy">复制凭证</el-button>
      <el-button v-else native-type="submit" form="saas-connection" type="primary" :loading="saving" :disabled="!password || (action === 'add' && (!port || !sources.trim())) || (action === 'update-ingress' && !ingress.trim())">
        {{ action === 'add' ? '保存并生成凭证' : '确认' }}
      </el-button>
    </template>
  </AppDialog>
</template>
