<script setup lang="ts">
import RefreshButton from '../components/RefreshButton.vue'
import { confirmAction } from '../lib/confirm'
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { api, date, errorText, post, type Task } from '../lib/api'
import {
  certificateCoversSite,
  type CertificateLibrary,
  type DNSProfile,
  type LibraryCertificate,
  type ManualDNSOrder,
} from '../lib/certificates'
import { observeSiteTask } from '../lib/siteTask'
import { usePanel } from '../stores/panel'
import DataList from '../components/DataList.vue'
import LoadingContent from '../components/LoadingContent.vue'
import CertificateTerms from '../components/CertificateTerms.vue'
import PemFields from '../components/PemFields.vue'
import AppDialog from '../components/AppDialog.vue'

const panel = usePanel()
const lifetime = new AbortController()
const library = ref<CertificateLibrary>({ rows: [], deployments: {} })
const profiles = ref<DNSProfile[]>([])
const profilesLoading = ref(false)
const profilesError = ref('')
const returnDialog = ref<'issue' | 'configure'>('issue')
const fromIssue = ref(false)
const loading = ref(true)
const busy = ref(false)
const error = ref('')
const email = ref('')
const dialog = ref<'issue' | 'import' | 'dns' | 'deploy' | 'renew' | 'configure' | ''>('')
const selected = ref<LibraryCertificate>()
const siteId = ref('')
const issue = ref({ domains: '', method: 'http', profileId: '' })
const material = ref({ certificate: '', privateKey: '' })
const profile = ref({ name: '', provider: 'alidns', zones: '', accessKey: '', secretKey: '' })
const activeTask = ref<Task>()
const events = ref<string[]>([])
let stream: EventSource | undefined

const open = computed({
  get: () => !!dialog.value,
  set: (value) => {
    if (!value) leaveDialog()
  },
})
const titles = {
  issue: '申请免费证书',
  import: '导入 PEM 证书',
  dns: 'DNS 密钥配置',
  deploy: '部署证书',
  renew: '续期证书',
  configure: '设置续期验证',
}
const sources = { letsencrypt: 'Let’s Encrypt', caddy: 'Caddy 自动 HTTPS', uploaded: 'PEM 导入' }
const renewalTasks = computed(() => {
  const states = new Map<string, Task['state']>()
  for (const task of panel.tasks) {
    if (
      (task.operation === 'ssl.renew' || task.operation === 'ssl.dns-continue') &&
      !states.has(task.resourceId)
    ) {
      states.set(task.resourceId, task.state)
    }
  }
  return states
})
const sites = computed(() => {
  const certificate = selected.value
  if (!certificate) return []
  return panel
    .kind('site')
    .filter(
      (site) =>
        !site.config.saasPrepareProof &&
        !site.config.saasManagedRevision &&
        !site.config.saasPrepareDomainGroup &&
        ['ready', 'stopped', 'expired'].includes(site.status) &&
        certificateCoversSite(certificate, site.config),
    )
})

function renewal(row: LibraryCertificate) {
  if (row.owner === 'panel') return '由面板续期任务管理'
  if (row.owner) return '由原 SaaS 站点管理'
  if (row.renewalSource === 'caddy') return '由 Caddy 管理'
  if (!row.method) return '未配置续期'
  const state = renewalTasks.value.get(row.id)
  if (state === 'queued') return '续期排队中'
  if (state === 'running') return '续期中'
  if (library.value.manualOrders?.some((order) => order.id === row.id && order.renewal && !order.closed))
    return '待 DNS 验证'
  if (state === 'failed' || state === 'interrupted') return '上次续期失败'
  if (row.method === 'dns-manual')
    return Date.parse(row.expires) - Date.now() <= 30 * 86400_000
      ? '待手动 DNS 续期'
      : '手动 DNS'
  return '自动续期'
}
async function refresh() {
  loading.value = true
  error.value = ''
  try {
    library.value = await api<CertificateLibrary>('/ssl', { signal: lifetime.signal })
  } catch (err) {
    if (!lifetime.signal.aborted) error.value = errorText(err)
  } finally {
    loading.value = false
  }
}
const requestedDomains = computed(() => dialog.value === 'configure'
  ? selected.value?.domains || []
  : issue.value.domains.toLowerCase().trim().split(/\s+/).filter(Boolean))
const eligibleProfiles = computed(() => profiles.value.filter((item) =>
  requestedDomains.value.every((name) => {
    const host = name.replace(/^\*\./, '')
    return item.zones.some((zone) => host === zone || host.endsWith('.' + zone))
  }),
))
const needsTerms = computed(() =>
  ['issue', 'renew', 'configure'].includes(dialog.value) && issue.value.method !== 'none',
)
const validEmail = computed(() => /^[^\s@]+@[^\s@]+$/.test(email.value))
const canSubmit = computed(() => {
  if (dialog.value === 'deploy') return !!siteId.value
  if (needsTerms.value && !validEmail.value) return false
  if (dialog.value === 'issue' && !requestedDomains.value.length) return false
  if (['issue', 'configure'].includes(dialog.value) && issue.value.method === 'dns-auto')
    return !profilesLoading.value && !profilesError.value && eligibleProfiles.value.some((item) => item.id === issue.value.profileId)
  if (dialog.value === 'import') return !!material.value.certificate.trim() && !!material.value.privateKey.trim()
  return true
})
async function loadProfiles() {
  if (profilesLoading.value) return
  profilesLoading.value = true
  profilesError.value = ''
  try {
    profiles.value = (await api<{ rows: DNSProfile[] }>('/ssl/dns', { signal: lifetime.signal })).rows
  } catch (err) {
    if (!lifetime.signal.aborted) profilesError.value = errorText(err)
  } finally {
    profilesLoading.value = false
  }
}
function clearProfile() {
  profile.value = { name: '', provider: 'alidns', zones: '', accessKey: '', secretKey: '' }
}
function leaveDialog() {
  if (busy.value) return
  if (dialog.value === 'dns' && fromIssue.value) {
    fromIssue.value = false
    dialog.value = returnDialog.value
    clearProfile()
    error.value = ''
    return
  }
  close()
}
function close() {
  dialog.value = ''
  fromIssue.value = false
  stream?.close()
  material.value = { certificate: '', privateKey: '' }
  clearProfile()
  error.value = ''
}
function openDNSFromIssue() {
  if (dialog.value !== 'issue' && dialog.value !== 'configure') return
  returnDialog.value = dialog.value
  fromIssue.value = true
  clearProfile()
  error.value = ''
  dialog.value = 'dns'
}
function show(kind: Exclude<typeof dialog.value, ''>, row?: LibraryCertificate, target = '') {
  stream?.close()
  selected.value = row
  siteId.value = target
  dialog.value = kind
  issue.value = { domains: '', method: kind === 'configure' ? row?.method || 'none' : 'http', profileId: '' }
  activeTask.value = undefined
  events.value = []
  error.value = ''
  if (kind === 'dns' || kind === 'issue' || kind === 'configure') void loadProfiles()
}
async function watchTask(task: Task) {
  activeTask.value = task
  events.value = []
  if (dialog.value) {
    stream?.close()
    stream = new EventSource('/api/v1/tasks/' + encodeURIComponent(task.id) + '/events?stream=true')
    stream.onmessage = ({ data }) => {
      const event = JSON.parse(data)
      if (typeof event.message === 'string') events.value.push(event.message)
    }
  }
  const result = await observeSiteTask(task.id, lifetime.signal)
  stream?.close()
  activeTask.value = result
  await refresh()
  await panel.refresh(['resources', 'tasks'], true)
  if (result.state !== 'succeeded')
    throw new Error(result.error || '任务未完成，可在任务中心查看详情')
}
async function submit() {
  if (busy.value || !canSubmit.value) return
  busy.value = true
  error.value = ''
  try {
    if (dialog.value === 'dns') {
      await post('/ssl/dns', profile.value)
      clearProfile()
      if (fromIssue.value) {
        dialog.value = returnDialog.value
        fromIssue.value = false
      }
      await loadProfiles()
      ElMessage.success('DNS 配置已保存')
      return
    }
    let task: Task
    if (dialog.value === 'issue') task = await post('/ssl/issue', { ...issue.value, acceptTerms: true })
    else if (dialog.value === 'import') task = await post('/ssl/import', material.value)
    else if (dialog.value === 'configure' && selected.value)
      task = await post('/ssl/' + selected.value.id + '/renewal', { ...issue.value, acceptTerms: needsTerms.value })
    else if (dialog.value === 'renew' && selected.value)
      task = await post('/ssl/' + selected.value.id + '/renew', {
        acceptTerms: true,
      })
    else {
      const site = sites.value.find((item) => item.id === siteId.value)
      if (!site || !selected.value) throw new Error('请选择可部署的站点')
      task = await post('/ssl/' + selected.value.id + '/deploy', {
        siteId: site.id,
        revision: site.revision,
      })
    }
    material.value = { certificate: '', privateKey: '' }
    await watchTask(task)
    const order = library.value.manualOrders?.find((row) => row.id === task.resourceId && !row.closed)
    if (order) {
      ElMessage.success('已保存手动 DNS 订单')
      close()
    } else {
      ElMessage.success('证书任务已完成')
    }
    if (!events.value.length) close()
  } catch (err) {
    if (!lifetime.signal.aborted) error.value = errorText(err)
  } finally {
    busy.value = false
  }
}
async function updateDNSOrder(order: ManualDNSOrder, action: 'continue' | 'discard') {
  try {
    if (action === 'discard') {
      await confirmAction('放弃 ' + order.domains.join('、') + ' 的手动 DNS 订单？', '放弃订单', {
        type: 'warning',
      })
    }
    busy.value = true
    const path = '/ssl/' + order.id + '/dns-order'
    await watchTask(action === 'continue' ? await post(path) : await api<Task>(path, { method: 'DELETE' }))
    ElMessage.success(action === 'continue' ? '证书已签发，请查看任务中的 TXT 清理提示' : '订单已放弃')
  } catch (err) {
    if (err !== 'cancel' && err !== 'close' && !lifetime.signal.aborted)
      error.value = errorText(err)
  } finally {
    busy.value = false
  }
}
async function scan() {
  busy.value = true
  try {
    await watchTask(await post('/ssl/scan'))
    ElMessage.success('已同步现有站点和面板证书')
  } catch (err) {
    if (!lifetime.signal.aborted) error.value = errorText(err)
  } finally {
    busy.value = false
  }
}
async function remove(row: LibraryCertificate) {
  try {
    await confirmAction('删除证书 ' + row.domains.join('、') + '？', '删除证书', {
      type: 'warning',
    })
    busy.value = true
    await watchTask(await api<Task>('/ssl/' + row.id, { method: 'DELETE' }))
  } catch (err) {
    if (err !== 'cancel' && err !== 'close' && !lifetime.signal.aborted)
      error.value = errorText(err)
  } finally {
    busy.value = false
  }
}
onMounted(() => {
  void refresh()
  void api('/settings/groups/panel', { signal: lifetime.signal })
    .then((result) => {
      email.value = result.config?.certificateEmail || ''
    })
    .catch(() => {})
  window.addEventListener('opsview:refresh-page', refresh)
})
onUnmounted(() => {
  lifetime.abort()
  stream?.close()
  window.removeEventListener('opsview:refresh-page', refresh)
})
</script>

<template>
  <section class="surface">
    <div class="page-toolbar">
      <div class="page-toolbar-left">
        <el-button type="primary" :disabled="busy" @click="show('issue')">申请免费证书</el-button>
        <el-button :disabled="busy" @click="show('import')">导入 PEM</el-button>
        <el-button :disabled="busy" @click="show('dns')">DNS 密钥配置</el-button>
        <el-button :loading="busy && !dialog" @click="scan">同步现有证书</el-button>
      </div>
      <div class="page-toolbar-right"><RefreshButton :busy="loading" :run="refresh" /></div>
    </div>
    <el-alert v-if="error && !dialog" type="error" :title="error" :closable="false" />
    <LoadingContent :busy="loading" :ready="!loading">
      <DataList
        v-if="library.manualOrders?.length"
        :rows="library.manualOrders"
        state-key="ssl-manual-dns"
      >
        <el-table-column label="手动 DNS 订单" min-width="180">
          <template #default="{ row }">{{ row.domains.join('、') }}</template>
        </el-table-column>
        <el-table-column label="TXT 主机名与值" min-width="280">
          <template #default="{ row }">
            <div v-for="record in row.records || []" :key="record.host + record.value">
              {{ record.host }} = <code>{{ record.value }}</code>
            </div>
            <span v-if="!row.records?.length">待核对</span>
          </template>
        </el-table-column>
        <el-table-column label="状态" min-width="140">
          <template #default="{ row }">
            {{ row.closed ? '已失效' : (row.renewal ? '待验证续期' : '待验证签发') }}
            <div v-if="row.expires && !row.closed">{{ date(row.expires) }}</div>
          </template>
        </el-table-column>
        <el-table-column label="操作" min-width="148">
          <template #default="{ row }">
            <el-button link type="primary" :disabled="busy || row.closed || !email" @click="updateDNSOrder(row, 'continue')">
              继续验证
            </el-button>
            <el-button link type="danger" :disabled="busy" @click="updateDNSOrder(row, 'discard')">
              放弃
            </el-button>
          </template>
        </el-table-column>
      </DataList>
      <DataList :rows="library.rows" state-key="ssl-certificates" empty-text="暂无证书">
        <el-table-column label="证书域名" min-width="210">
          <template #default="{ row }">{{ row.domains.join('、') }}</template>
        </el-table-column>
        <el-table-column label="来源" min-width="126">
          <template #default="{ row }">
            {{ sources[row.source as LibraryCertificate['source']] }}
          </template>
        </el-table-column>
        <el-table-column label="到期时间" min-width="150">
          <template #default="{ row }">{{ date(row.expires) }}</template>
        </el-table-column>
        <el-table-column label="续期" min-width="140">
          <template #default="{ row }">{{ renewal(row) }}</template>
        </el-table-column>
        <el-table-column label="部署目标" min-width="160">
          <template #default="{ row }">
            <template v-if="library.deployments[row.id]?.length || row.renewalSource === 'caddy'">
              <div v-if="row.renewalSource === 'caddy'">
                {{
                  panel.kind('site').find((site) => site.id === row.caddySite)?.name || 'Caddy 站点'
                }}
              </div>
              <div v-for="site in library.deployments[row.id]" :key="site.id">
                {{ site.name }}
                <el-button
                  v-if="site.fingerprint !== row.fingerprint"
                  link
                  type="warning"
                  :disabled="busy"
                  @click="show('deploy', row, site.id)"
                >
                  重试部署
                </el-button>
              </div>
            </template>
            <span v-else-if="row.owner === 'panel'">OpsView 面板</span>
            <span v-else-if="row.owner">原 SaaS 站点</span>
            <span v-else>—</span>
          </template>
        </el-table-column>
        <el-table-column label="操作" min-width="185">
          <template #default="{ row }">
            <el-button
              link
              type="primary"
              :disabled="busy || !!row.owner"
              @click="show('deploy', row)"
            >
              部署
            </el-button>
            <el-button
              v-if="row.method && !row.owner"
              link
              type="primary"
              :disabled="busy"
              @click="show('renew', row)"
            >
              续期
            </el-button>
            <el-button
              v-if="!row.owner && row.renewalSource !== 'caddy'"
              link
              type="primary"
              :disabled="busy"
              @click="show('configure', row)"
            >
              续期方式
            </el-button>
            <el-button
              v-if="!row.owner && row.renewalSource !== 'caddy'"
              link
              type="danger"
              :disabled="busy"
              @click="remove(row)"
            >
              删除
            </el-button>
          </template>
        </el-table-column>
      </DataList>
    </LoadingContent>
  </section>
  <AppDialog v-if="dialog" v-model="open" :title="titles[dialog]" width="580px" :show-close="!busy" :close-on-click-modal="false" :close-on-press-escape="!busy">
    <el-alert v-if="error" type="error" :title="error" :closable="false" />
    <el-form label-position="top" :disabled="busy">
      <template v-if="dialog === 'issue' || dialog === 'renew' || dialog === 'configure'">
        <el-form-item label="证书申请邮箱">
          <span v-if="validEmail">{{ email }}</span>
          <router-link v-else to="/settings?tab=common">前往常用设置填写证书申请邮箱</router-link>
        </el-form-item>
        <p v-if="dialog !== 'issue'">{{ selected?.domains.join('、') }}</p>
        <template v-if="dialog !== 'renew'">
          <el-form-item v-if="dialog === 'issue'" label="域名">
            <el-input
              v-model="issue.domains"
              type="textarea"
              :rows="3"
              placeholder="多个域名用空格或换行分隔"
            />
          </el-form-item>
          <el-form-item label="验证方式">
            <el-select v-model="issue.method">
              <el-option v-if="dialog === 'configure'" label="解除面板续期" value="none" />
              <el-option label="文件验证（HTTP-01）" value="http" />
              <el-option label="DNS 手动解析" value="dns-manual" />
              <el-option label="DNS 自动解析" value="dns-auto" />
            </el-select>
          </el-form-item>
          <el-form-item v-if="issue.method === 'dns-auto'" label="密钥配置">
            <el-select v-model="issue.profileId" :loading="profilesLoading" :disabled="!!profilesError || !eligibleProfiles.length" placeholder="请选择已授权的 DNS 配置">
              <el-option
                v-for="item in eligibleProfiles"
                :key="item.id"
                :value="item.id"
                :label="item.name + ' · ' + item.zones.join('、')"
              />
            </el-select>
          </el-form-item>
          <div v-if="issue.method === 'dns-auto'" class="dns-profile-guide">
            <p v-if="profilesLoading">正在读取 DNS 配置…</p>
            <p v-else-if="profilesError" role="alert">
              读取 DNS 配置失败：{{ profilesError }}
              <el-button link type="primary" @click="loadProfiles">重试</el-button>
            </p>
            <p v-else-if="!profiles.length">尚未配置 DNS 密钥。</p>
            <p v-else-if="!eligibleProfiles.length">没有 DNS 配置覆盖全部申请域名。请检查域名或添加授权配置。</p>
            <el-button link type="primary" @click="openDNSFromIssue">配置 DNS 密钥</el-button>
          </div>
          <p v-if="issue.method === 'dns-manual'">
            提交后，在 SSL 管理中查看 TXT 记录。添加后点击继续验证。
          </p>
        </template>
        <p v-else-if="selected?.method === 'dns-manual'">
          提交续期后，在 SSL 管理中查看本次 TXT 记录。添加后点击继续验证。
        </p>
      </template>
      <template v-else-if="dialog === 'import'">
        <PemFields v-model="material" />
      </template>
      <template v-else-if="dialog === 'deploy'">
        <el-form-item label="证书">{{ selected?.domains.join('、') }}</el-form-item>
        <el-form-item label="目标站点">
          <el-select
            v-model="siteId"
            filterable
            placeholder="选择证书覆盖的站点"
            no-data-text="没有证书覆盖的可部署站点"
          >
            <el-option v-for="site in sites" :key="site.id" :value="site.id" :label="site.name" />
          </el-select>
        </el-form-item>
      </template>
      <template v-else>
        <p class="form-help">
          在阿里云云解析 DNS 或腾讯云 DNSPod 创建 API 密钥，授权管理目标域名的 TXT 记录。
          在下方填写密钥和授权域名，每行一个主域名，例如 example.com。
        </p>
        <p v-if="profilesError" role="alert">
          读取 DNS 配置失败：{{ profilesError }}
          <el-button link type="primary" @click="loadProfiles">重试</el-button>
        </p>
        <ul v-if="profiles.length">
          <li v-for="item in profiles" :key="item.id">
            {{ item.name }} · {{ item.zones.join('、') }}
          </li>
        </ul>
        <el-form-item label="配置名称"><el-input v-model="profile.name" /></el-form-item>
        <el-form-item label="服务商">
          <el-select v-model="profile.provider">
            <el-option value="alidns" label="阿里云云解析 DNS" />
            <el-option value="tencentcloud" label="腾讯云 DNSPod" />
          </el-select>
        </el-form-item>
        <el-form-item label="授权域名">
          <el-input v-model="profile.zones" type="textarea" :rows="2" />
        </el-form-item>
        <el-form-item label="访问密钥 ID">
          <el-input v-model="profile.accessKey" type="password" autocomplete="off" />
        </el-form-item>
        <el-form-item label="访问密钥">
          <el-input v-model="profile.secretKey" type="password" autocomplete="off" />
        </el-form-item>
      </template>
    </el-form>
    <CertificateTerms v-if="needsTerms" />
    <pre v-if="events.length" class="ssl-events" aria-live="polite">{{ events.join('\n') }}</pre>
    <router-link v-if="activeTask" to="/tasks">在任务中心查看</router-link>
    <template #footer>
      <el-button :disabled="busy" @click="leaveDialog">{{ fromIssue ? '返回申请' : '关闭' }}</el-button>
      <el-button
        type="primary"
        :loading="busy"
        :disabled="!canSubmit"
        @click="submit"
      >
        {{ dialog === 'dns' ? '保存配置' : dialog === 'issue' ? '申请证书' : dialog === 'renew' ? '续期证书' : '提交任务' }}
      </el-button>
    </template>
  </AppDialog>
</template>
<style scoped>
.ssl-events {
  overflow: auto;
  max-height: 14rem;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
.page-toolbar-left {
  flex-wrap: wrap;
}
</style>
