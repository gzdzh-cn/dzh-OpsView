<script setup lang="ts">
import RefreshButton from '../components/RefreshButton.vue'
import { confirmAction } from '../lib/confirm'
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { api, date, errorText, post, type Resource, type Task } from '../lib/api'
import {
  certificateCoversSite,
  certificateDNSNames,
  certificateLifetime,
  certificateSources as sources,
  siteCertificateDomains,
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

const props = defineProps<{ site?: Resource }>()
const emit = defineEmits<{ updated: [library: CertificateLibrary] }>()
const panel = usePanel()
const siteDomains = computed(() => props.site ? siteCertificateDomains(props.site.config) : [])
const selectedDomains = ref<string[]>([])
const issuedCertificate = ref<LibraryCertificate>()
const restrictedSite = computed(() => !!(
  props.site?.config.saasManagedRevision || props.site?.config.saasPrepareProof ||
  props.site?.config.saasPrepareDomainGroup || props.site?.config.saasPrepareOwner
))
function canDeploy(row: LibraryCertificate) {
  return props.site ? !restrictedSite.value && certificateCoversSite(row, props.site.config) : !row.owner
}
const lifetime = new AbortController()
const library = ref<CertificateLibrary>({ rows: [], deployments: {} })
const domainCertificates = computed(() => library.value.rows.filter((row) => certificateDNSNames(row).length > 0))
const profiles = ref<DNSProfile[]>([])
const profilesLoading = ref(false)
const profilesError = ref('')
const returnDialog = ref<'issue' | 'configure'>('issue')
const fromIssue = ref(false)
const loading = ref(true)
const busy = ref(false)
const error = ref('')
const email = ref('')
const dialog = ref<'issue' | 'import' | 'dns' | 'deploy' | 'renew' | 'configure' | 'edit' | 'delete-panel' | ''>('')
const selected = ref<LibraryCertificate>()
const certificateName = ref('')
const replacingPEM = ref(false)
const panelDeletion = ref({ revision: '', url: '', link: '', password: '', code: '', affected: [] as string[], sharedRecords: 0, pendingDNS: false })
const siteId = ref('')
const issue = ref({ domains: '', method: 'http', profileId: '' })
const material = ref({ certificate: '', privateKey: '' })
const profile = ref({ name: '', provider: 'alidns', zones: '', accessKey: '', secretKey: '' })
const managedRenewalSite = computed(() => {
  const row = selected.value
  if (!row?.owner || row.owner === 'panel' || row.saasAlias || row.source !== 'letsencrypt') return undefined
  return panel.kind('site').find((site) => site.id === row.owner && site.config.saasManagedRevision)
})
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
  edit: '编辑证书',
  'delete-panel': '删除面板证书并切换 HTTP',
}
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
    emit('updated', library.value)
  } catch (err) {
    if (!lifetime.signal.aborted) error.value = errorText(err)
  } finally {
    loading.value = false
  }
}
const requestedDomains = computed(() => dialog.value === 'configure'
  ? selected.value?.domains || []
  : props.site && dialog.value === 'issue' ? selectedDomains.value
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
  if (dialog.value === 'delete-panel') return !!panelDeletion.value.password && !panelDeletion.value.link && (!panel.auth.twoFactorEnabled || /^\d{6}$/.test(panelDeletion.value.code))
  if (dialog.value === 'deploy') return !!siteId.value
  if (needsTerms.value && !validEmail.value) return false
  if (dialog.value === 'issue' && (!requestedDomains.value.length || restrictedSite.value)) return false
  if (dialog.value === 'issue' && issue.value.method === 'http' &&
      requestedDomains.value.some((name) => name.startsWith('*.'))) return false
  if (['issue', 'configure'].includes(dialog.value) && issue.value.method === 'dns-auto')
    return !profilesLoading.value && !profilesError.value && eligibleProfiles.value.some((item) => item.id === issue.value.profileId)
  if (dialog.value === 'import' || dialog.value === 'edit' && replacingPEM.value)
    return !!material.value.certificate.trim() && !!material.value.privateKey.trim()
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
  stopPEMReplacement()
  clearProfile()
  panelDeletion.value = { revision: '', url: '', link: '', password: '', code: '', affected: [], sharedRecords: 0, pendingDNS: false }
  error.value = ''
}
function stopPEMReplacement() {
  replacingPEM.value = false
  material.value = { certificate: '', privateKey: '' }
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
  stopPEMReplacement()
  selected.value = row
  certificateName.value = row?.name || ''
  siteId.value = props.site?.id || target
  selectedDomains.value = siteDomains.value.filter((name) => !name.startsWith('*.'))
  issuedCertificate.value = undefined
  dialog.value = kind
  issue.value = { domains: '', method: kind === 'configure' ? row?.method || 'none' : 'http', profileId: kind === 'configure' ? row?.profileId || '' : '' }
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
  await panel.refresh(['resources', 'tasks'], true)
  await refresh()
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
    if (dialog.value === 'delete-panel' && selected.value) {
      const { revision, password, code } = panelDeletion.value
      panelDeletion.value.password = ''
      panelDeletion.value.code = ''
      const result = await post<{ url: string; confirmToken: string }>('/ssl/' + selected.value.id + '/panel-delete', { revision, password, code })
      panelDeletion.value.link = result.url + '#runtime-confirm=' + encodeURIComponent(result.confirmToken)
      return
    }
    let task: Task
    if (dialog.value === 'issue') {
      task = await post('/ssl/issue', {
        ...issue.value,
        domains: requestedDomains.value.join(' '),
        acceptTerms: true,
        ...(props.site ? { siteId: props.site.id, siteRevision: props.site.revision } : {}),
      })
    } else if (dialog.value === 'edit' && selected.value) {
      task = await api('/ssl/' + selected.value.id, {
        method: 'PATCH',
        body: JSON.stringify({
          name: certificateName.value.trim(),
          ...(replacingPEM.value ? { ...material.value, fingerprint: selected.value.fingerprint } : {}),
        }),
      })
    }
    else if (dialog.value === 'import') task = await post('/ssl/import', material.value)
    else if (dialog.value === 'configure' && selected.value)
      task = await post('/ssl/' + selected.value.id + '/renewal', { ...issue.value, acceptTerms: needsTerms.value })
    else if (dialog.value === 'renew' && selected.value)
      task = await post('/ssl/' + selected.value.id + '/renew', {
        acceptTerms: true,
        ...(managedRenewalSite.value ? {
          siteId: managedRenewalSite.value.id,
          siteRevision: managedRenewalSite.value.revision,
          fingerprint: selected.value.fingerprint,
        } : {}),
      })
    else {
      const site = sites.value.find((item) => item.id === siteId.value)
      if (!site || !selected.value) throw new Error('请选择可部署的站点')
      task = await post('/ssl/' + selected.value.id + '/deploy', {
        siteId: site.id,
        revision: site.revision,
      })
    }
    stopPEMReplacement()
    await watchTask(task)
    const order = library.value.manualOrders?.find((row) => row.id === task.resourceId && !row.closed)
    if (order) {
      ElMessage.success('已保存手动 DNS 订单')
      close()
    } else {
      ElMessage.success('证书任务已完成')
      if (props.site && dialog.value === 'issue') {
        issuedCertificate.value = library.value.rows.find((row) => row.id === task.resourceId)
        if (issuedCertificate.value && canDeploy(issuedCertificate.value)) return
      }
    }
    if (!events.value.length || dialog.value === 'edit') close()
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
let deletionPending = false
async function remove(row: LibraryCertificate) {
  if (busy.value || deletionPending) return
  deletionPending = true
  error.value = ''
  try {
    const path = '/ssl/' + row.id
    const impact = await api<{
      revision: string
      blocker?: string
      pendingDNS?: boolean
      sharedRecords?: number
      panel?: boolean
      url?: string
      targets: { name: string; domains: string[] }[]
    }>(path + '/delete-preview', { signal: lifetime.signal })
    const affected = impact.targets.map((target) => `${target.name}（${target.domains.join('、')}）`)
    if (impact.blocker) {
      throw new Error([impact.blocker, ...affected].join('。'))
    }
    if (impact.panel && impact.url) {
      show('delete-panel', row)
      panelDeletion.value = { revision: impact.revision, url: impact.url, link: '', password: '', code: '', affected, sharedRecords: impact.sharedRecords || 0, pendingDNS: !!impact.pendingDNS }
      return
    }
    const message = [
      `删除证书 ${row.name || row.domains.join('、')}？`,
      ...(impact.sharedRecords ? [`另外 ${impact.sharedRecords} 条记录使用同一证书，将一并删除。`] : []),
      ...(affected.length ? ['以下入口将停止使用 HTTPS：', ...affected] : []),
      ...(impact.pendingDNS ? ['现有手动 DNS 订单也会删除，请移除已添加的 TXT 记录。'] : []),
    ].join('\n')
    await confirmAction(message, '删除证书', {
      type: 'warning',
      confirmButtonText: '删除',
      cancelButtonText: '取消',
    })
    busy.value = true
    await watchTask(await api<Task>(path + '?revision=' + encodeURIComponent(impact.revision), { method: 'DELETE' }))
    ElMessage.success('证书已删除')
  } catch (err) {
    if (err !== 'cancel' && err !== 'close' && !lifetime.signal.aborted)
      error.value = errorText(err)
  } finally {
    deletionPending = false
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
  <section :class="{ surface: !site }">
    <div class="page-toolbar">
      <div class="page-toolbar-left">
        <el-button type="primary" :disabled="busy || restrictedSite" @click="show('issue')">{{ site ? '申请证书' : '申请免费证书' }}</el-button>
        <template v-if="!site">
          <el-button :disabled="busy" @click="show('import')">导入 PEM</el-button>
          <el-button :disabled="busy" @click="show('dns')">DNS 密钥配置</el-button>
          <el-button :loading="busy && !dialog" @click="scan">同步现有证书</el-button>
        </template>
      </div>
      <div class="page-toolbar-right"><RefreshButton :busy="loading" :run="refresh" /></div>
    </div>
    <p v-if="restrictedSite" class="form-help">此站的 HTTPS 由原 SaaS 部署管理，请从 SaaS 平台申请或换证。</p>
    <el-alert v-if="error && !dialog" type="error" :title="error" :closable="false" />
    <LoadingContent :busy="loading" :ready="domainCertificates.length > 0 || !loading">
      <DataList
        v-if="library.manualOrders?.some((row) => !site || row.siteId === site.id)"
        :rows="site ? library.manualOrders.filter((row) => row.siteId === site?.id) : library.manualOrders"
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
      <DataList :rows="domainCertificates" :state-key="site ? 'site-ssl-certificates' : 'ssl-certificates'" empty-text="暂无证书">
        <el-table-column label="证书域名" min-width="210">
          <template #default="{ row }">
            <div v-if="row.name">{{ row.name }}</div>
            {{ certificateDNSNames(row).join('、') }}
          </template>
        </el-table-column>
        <el-table-column label="来源" min-width="126">
          <template #default="{ row }">
            {{ sources[row.source as LibraryCertificate['source']] }}
          </template>
        </el-table-column>
        <el-table-column label="到期时间" min-width="150">
          <template #default="{ row }">
            <span :title="date(row.expires)">{{ certificateLifetime(row.expires) }}</span>
          </template>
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
              :disabled="busy || !canDeploy(row)"
              @click="show('deploy', row)"
            >
              {{ site ? '部署到本站' : '部署' }}
            </el-button>
            <el-button
              v-if="!site && row.method && !row.owner"
              link
              type="primary"
              :disabled="busy"
              @click="show('renew', row)"
            >
              续期
            </el-button>
            <el-button
              v-if="!site && !row.owner && row.renewalSource !== 'caddy'"
              link
              type="primary"
              :disabled="busy"
              @click="show('configure', row)"
            >
              续期方式
            </el-button>
            <el-button
              v-if="!site"
              link
              type="primary"
              :disabled="busy"
              @click="show('edit', row)"
            >编辑</el-button>
            <el-button
              v-if="!site"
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
    <el-form v-if="!issuedCertificate" label-position="top" :disabled="busy">
      <template v-if="dialog === 'delete-panel'">
        <p>删除后，面板登录改用明文 HTTP。请在 120 秒内从下方新地址确认，超时将恢复 HTTPS。</p>
        <p v-if="panelDeletion.sharedRecords">另有 {{ panelDeletion.sharedRecords }} 条记录使用同一证书，将一并删除。</p>
        <ul v-if="panelDeletion.affected.length">
          <li v-for="target in panelDeletion.affected" :key="target">{{ target }}</li>
        </ul>
        <p v-if="panelDeletion.pendingDNS">现有手动 DNS 订单也会删除，请移除已添加的 TXT 记录。</p>
        <a v-if="panelDeletion.link" :href="panelDeletion.link" target="_blank" rel="noopener noreferrer">打开 HTTP 入口并完成删除</a>
        <template v-else>
          <p>{{ panelDeletion.url }}</p>
          <el-form-item label="管理员密码"><el-input v-model="panelDeletion.password" type="password" autocomplete="current-password" /></el-form-item>
          <el-form-item v-if="panel.auth.twoFactorEnabled" label="双因素验证码"><el-input v-model="panelDeletion.code" inputmode="numeric" maxlength="6" /></el-form-item>
        </template>
      </template>
      <template v-else-if="dialog === 'edit'">
        <el-form-item label="显示名称"><el-input v-model="certificateName" maxlength="80" /></el-form-item>
        <el-form-item label="证书域名">{{ selected?.domains.join('、') }}</el-form-item>
        <el-form-item label="签发者">{{ selected?.issuer }}</el-form-item>
        <el-form-item label="续期来源">{{ selected && renewal(selected) }}</el-form-item>
        <div v-if="selected" class="toolbar-group">
          <router-link v-if="selected.owner === 'panel'" to="/settings?tab=common&section=certificate">申请、续期或更换面板证书</router-link>
          <router-link v-else-if="selected.caddySite && selected.renewalSource === 'caddy'" :to="{ path: '/sites', query: { sslSite: selected.caddySite } }">打开站点 SSL 设置</router-link>
          <el-button v-else-if="managedRenewalSite" :disabled="busy" @click="show('renew', selected)">续期证书</el-button>
          <template v-else-if="!selected.owner && selected.renewalSource !== 'caddy'">
            <el-button v-if="selected.method" :disabled="busy" @click="show('renew', selected)">续期证书</el-button>
            <el-button :disabled="busy" @click="show('configure', selected)">设置续期验证</el-button>
            <el-button v-if="selected.source === 'uploaded' && !replacingPEM" @click="replacingPEM = true">更换 PEM 证书</el-button>
          </template>
        </div>
        <template v-if="replacingPEM">
          <p class="form-help">保存后会逐站验证新证书和 HTTPS。部署失败的站点保留原证书，可在列表重试。</p>
          <PemFields v-model="material" />
          <el-button link @click="stopPEMReplacement">取消更换</el-button>
        </template>
      </template>
      <template v-else-if="dialog === 'issue' || dialog === 'renew' || dialog === 'configure'">
        <el-form-item label="证书申请邮箱">
          <span v-if="validEmail">{{ email }}</span>
          <router-link v-else to="/settings?tab=common">前往常用设置填写证书申请邮箱</router-link>
        </el-form-item>
        <p v-if="dialog !== 'issue'">{{ selected?.domains.join('、') }}</p>
        <template v-if="dialog !== 'renew'">
          <el-form-item v-if="dialog === 'issue'" label="域名">
            <el-checkbox-group v-if="site" v-model="selectedDomains">
              <el-checkbox v-for="domain in siteDomains" :key="domain" :value="domain" :disabled="issue.method === 'http' && domain.startsWith('*.') && !selectedDomains.includes(domain)">{{ domain }}</el-checkbox>
            </el-checkbox-group>
            <el-input v-else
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
    <p v-if="issuedCertificate" role="status">证书已签发。确认部署后将核验本站 HTTPS。</p>
    <CertificateTerms v-if="needsTerms && !issuedCertificate" />
    <pre v-if="events.length" class="ssl-events" aria-live="polite">{{ events.join('\n') }}</pre>
    <router-link v-if="activeTask" to="/tasks">在任务中心查看</router-link>
    <template #footer>
      <el-button :disabled="busy" @click="leaveDialog">{{ fromIssue ? '返回申请' : '关闭' }}</el-button>
      <el-button
        v-if="issuedCertificate"
        type="primary"
        @click="show('deploy', issuedCertificate)"
      >部署到本站</el-button>
      <el-button
        v-else-if="!panelDeletion.link"
        :type="dialog === 'delete-panel' ? 'danger' : 'primary'"
        :loading="busy"
        :disabled="!canSubmit"
        @click="submit"
      >
        {{ dialog === 'delete-panel' ? '删除并切换 HTTP' : dialog === 'edit' ? '保存' : dialog === 'dns' ? '保存配置' : dialog === 'issue' ? '申请证书' : dialog === 'renew' ? '续期证书' : '提交任务' }}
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
