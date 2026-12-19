<script setup lang="ts">
import { useWebEnvironment } from '../composables/webEnvironment'
import RefreshButton from '../components/RefreshButton.vue'
import { confirmAction } from '../lib/confirm'
import PageTabs from '../components/PageTabs.vue'
import { useDockerEngine } from '../composables/dockerEngine'
import { installationLabel, lifecycleInProgress } from '../stores/installations'
import ToolbarSearch from '../components/ToolbarSearch.vue'
import { isInstalled } from '../lib/installation'
import LoadingContent from '../components/LoadingContent.vue'
import UninstallDialog from '../components/UninstallDialog.vue'
import AppDialog from '../components/AppDialog.vue'
import { usePageState } from '../composables/pageState'
import PluginMarket from '../components/PluginMarket.vue'
import DataList from '../components/DataList.vue'
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import {
  marketCategories,
  pluginCategory,
  pluginEdition,
  matchesMarketCategory,
} from '../lib/market'
const route = useRoute(),
  router = useRouter()
import { ElMessage } from 'element-plus'
import { Grid, MoreFilled } from '@element-plus/icons-vue'
import { usePanel } from '../stores/panel'
import { post, action, errorText, type Config } from '../lib/api'
import ResourceForm from '../components/ResourceForm.vue'
import Resources from './Resources.vue'
import SoftwareSettings from '../components/SoftwareSettings.vue'
import type { Resource } from '../lib/api'
import CodeEditor from '../components/CodeEditor.vue'
const uninstallDialog = ref<InstanceType<typeof UninstallDialog>>()
const webEnvironment = useWebEnvironment()
const panel = usePanel(),
  tab = usePageState('market-tab', 'market'),
  category = usePageState('market-category', 'all'),
  marketQuery = usePageState(() => 'market-query:' + category.value + ':' + (route.query.software || ''), ''),
  repositoryQuery = usePageState('repository-query', ''),
  refreshing = ref(false),
  pluginMarket = ref<InstanceType<typeof PluginMarket>>(),
  install = ref(false),
  initial = ref<Config>({}),
  importOpen = ref(false),
  importText = ref(''),
  busy = ref(false)
const docker = useDockerEngine(() => tab.value === 'market' && !route.query.software && ['all', 'runtime', 'free', 'installed'].includes(category.value))
const installations = docker.installations
const dockerEngine = docker.data
const dockerLoading = docker.busy
const dockerError = docker.error
watch(
  () => route.query.software,
  (value) => {
    if (value) {
      tab.value = 'market'
      category.value = 'runtime'
    }
  },
  { immediate: true },
)
const groups = computed(() =>
  ['nginx', 'caddy', 'mysql', 'php', 'redis', 'postgresql', 'nodejs'].map((software) => ({
    software,
    versions: panel.catalog.filter((v) => v.software === software),
    title:
      software === 'php'
        ? 'PHP'
        : software === 'redis'
          ? 'Redis'
          : software === 'nginx'
            ? 'Nginx'
            : software === 'caddy'
              ? 'Caddy'
              : software === 'mysql'
                ? 'MySQL'
                : software === 'nodejs'
                  ? 'Node.js'
                  : 'PostgreSQL',
    symbol:
      software === 'php'
        ? 'PHP'
        : software === 'redis'
          ? 'R'
          : software === 'nginx'
            ? 'N'
            : software === 'caddy'
              ? 'C'
              : software === 'mysql'
                ? 'M'
                : software === 'nodejs'
                  ? 'JS'
                  : 'P',
    description:
      software === 'php'
        ? '多版本 PHP 与独立 FPM，为每个网站选择运行环境和扩展。'
        : software === 'redis'
          ? '高性能内存数据库与缓存，支持持久化、实例隔离和资源控制。'
          : software === 'nginx'
            ? '高性能 Web 服务与反向代理，连接域名、静态站点和你的应用。'
            : software === 'caddy'
              ? '支持静态站、PHP、反向代理与 HTTPS 的 Web 服务。'
              : software === 'mysql'
                ? '为业务应用提供可靠的关系型数据存储，独立版本与实例管理。'
                : software === 'nodejs'
                  ? '安装独立的 Node.js LTS 运行时，为应用选择准确版本的可执行文件。'
                  : '功能丰富的开源关系型数据库，为复杂查询与数据应用提供支持。',
  })),
)
const marketRows = computed(() => {
  const plugins = pluginMarket.value?.plugins || []
  const rows: any[] = []
  if (category.value === 'installed') {
    for (const r of panel.kind('instance').filter((r) => isInstalled(r) || r.status === 'uninstalled')) {
      const g = groups.value.find((g) => g.software === r.config.software)
      rows.push({
        key: r.id,
        kind: 'instance',
        title: g?.title || r.name,
        symbol: g?.symbol || 'A',
        description: g?.description || '已登记的软件实例',
        software: r.config.software,
        category: r.config.mode === 'docker' ? 'docker' : 'runtime',
        edition: 'free',
        installed: true,
        resource: r,
        version: r.config.version || '—',
      })
    }
    for (const r of panel.kind('plugin').filter(isInstalled)) {
      const p = plugins.find((p: any) => r.config.pluginId === p.id || r.name === p.id)
      rows.push(
        pluginRow(
          p || {
            id: r.config.pluginId || r.name,
            name: r.name,
            version: r.config.version,
            type: r.config.pluginType,
            description: '仓库中暂无此插件，仍可卸载已登记资源。',
            unavailable: true,
          },
          r,
        ),
      )
    }
  } else {
    for (const g of groups.value)
      rows.push({
        ...g,
        key: 'software-' + g.software,
        kind: 'software',
        category: 'runtime',
        edition: 'free',
        installed: panel.kind('instance').some((r) => r.config.software === g.software && isInstalled(r)),
      })
    for (const p of plugins) rows.push(pluginRow(p))
    for (const r of panel.kind('plugin')) {
      const id = r.config.pluginId || r.name
      if (!plugins.some((plugin: any) => plugin.id === id) && category.value !== 'runtime') {
        rows.push(pluginRow({
          id, name: r.name, version: r.config.version, type: r.config.pluginType,
          description: '已导入的签名插件。重新安装时提交签名清单。',
          localImport: true,
        }, r))
      }
    }
  }
  if (!route.query.software && (category.value !== 'installed' || (dockerEngine.value &&
    (dockerEngine.value.status !== 'not_installed') &&
    (dockerEngine.value.engineVersion || ['ready', 'stopped', 'incompatible'].includes(dockerEngine.value.status))))) {
    rows.push({
      key: 'docker-engine',
      kind: 'engine',
      software: 'docker',
      title: 'Docker 引擎',
      symbol: 'D',
      description: '在本机运行 Docker 容器和 Compose 应用。',
      category: 'runtime',
      edition: 'free',
      installed: true,
      version: dockerEngine.value?.engineVersion || '—',
    })
  }
  return rows.filter(
    (row) =>
      matchesMarketCategory(row, category.value) &&
      (!route.query.software || row.software === route.query.software) &&
      (!marketQuery.value || Object.values(row).some(
        (value) => typeof value === 'string' && value.toLowerCase().includes(marketQuery.value.toLowerCase()),
      )),
  )
})
function pluginRow(p: any, resource?: Resource) {
  const r =
    resource ||
    panel
      .kind('plugin')
      .find((r) => r.status !== 'uninstalled' && (r.config.pluginId === p.id || r.name === p.id))
  return {
    key: r?.id || 'plugin-' + p.id,
    kind: 'plugin',
    title: p.name,
    symbol: p.type === 'application' ? 'D' : 'P',
    description: p.description,
    category: pluginCategory(p),
    edition: pluginEdition(p),
    installed: isInstalled(r),
    resource: r,
    plugin: p,
    version: r?.config.version || p.version || '—',
  }
}
function showAll(navigate: () => unknown) {
  category.value = 'all'
  void navigate()
}
function selectCategory(value: string) {
  category.value = value
  if (route.query.software)
    void router.replace({ path: '/software', query: { ...route.query, software: undefined } })
}
function rowResource(row: any): Resource | undefined {
  return row.kind === 'software' ? selectedInstance(row.software) : row.resource
}
function rowKey(row: any): string {
  if (row.kind === 'engine') return 'docker'
  if (row.kind === 'plugin') return 'plugin:' + row.plugin.id
  if (row.kind === 'software') return 'software:' + row.software
  return 'resource:' + row.resource.id
}
function rowTask(row: any) {
  return installations.state(rowKey(row))
}
function rowStatus(row: any) {
  if (row.kind === 'engine') {
    if (docker.label.value) return docker.label.value
    if (!dockerEngine.value) return dockerError.value ? '检测失败' : '检测中'
    return {
      ready: '运行中', not_installed: '未安装', stopped: '已停止', error: '检测异常', incompatible: '版本不兼容',
    }[dockerEngine.value.status]
  }
  const progress = installationLabel(rowTask(row))
  if (progress) return progress
  const r = rowResource(row)
  if (row.kind === 'software' && !row.installed && !r && webEnvironment.systemInstalled(row.software)) return '外部管理'
  if (!r) return '未安装'
  if (!isInstalled(r) && r.status !== 'uninstalled') return '未安装'
  if (r.status === 'ready' && (row.kind === 'plugin' || row.software === 'nodejs')) return '已安装'
  const statuses: Record<string, string> = {
    ready: '运行中',
    running: '运行中',
    stopped: '已停止',
    pending: '等待中',
    installing: '安装中',
    error: '异常',
    uninstalled: '待清理',
  }
  return statuses[r.status] || r.status
}
function editRow(row: any) {
  if (row.kind === 'plugin') {
    if (row.plugin.localImport) pluginMarket.value?.openImport()
    else pluginMarket.value?.openPlugin(row.plugin)
  }
  else if (row.kind === 'instance') chooseInstance(row.resource)
  else openSettings(row.software)
}
function removeRow(row: any) {
  if (row.kind === 'plugin') pluginMarket.value?.removePlugin(row.plugin)
  else if (row.kind === 'instance') uninstallDialog.value?.open([row.resource])
  else uninstallDialog.value?.open(removableInstances(row.software), rowResource(row)?.id)
}
async function instanceAction(row: any, command: string) {
  const r = rowResource(row)
  if (!r) return
  try {
    await confirmAction(
      `对 ${r.name} 执行${{ start: '启动', stop: '停止', restart: '重启' }[command]}？关联业务可能受影响。`,
      '服务操作',
      { confirmButtonText: '执行', cancelButtonText: '取消' },
    )
    await action(r.id, command)
    await panel.refresh(['resources', 'tasks'])
    ElMessage.success('操作已提交任务中心')
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(errorText(e))
  }
}
const versions = ref<Record<string, string>>({})
const chosenVersions = new Set<string>()
function selectedInstance(software: string) {
  const entry = panel.catalog.find((v) => v.id === versions.value[software])
  return panel
    .kind('instance')
    .find((r) => r.config.software === software && r.config.version === entry?.version)
}
function managedInstances(software: string) {
  return panel.kind('instance').filter((r) => r.config.software === software && isInstalled(r))
}
function canManage(row: any) {
  return row.kind === 'software' ? managedInstances(row.software).length > 0 : isInstalled(row.resource)
}
function removableInstances(software: string) {
  return panel.kind('instance').filter((r) =>
    r.config.software === software && (isInstalled(r) || r.status === 'uninstalled'),
  )
}
function canRemove(row: any) {
  return row.kind === 'software' ? removableInstances(row.software).length > 0
    : isInstalled(row.resource) || row.resource?.status === 'uninstalled'
}
async function refreshMarket() {
  if (refreshing.value) return
  refreshing.value = true
  try {
    await Promise.all([webEnvironment.load(true), panel.refresh(['resources', 'tasks', 'catalog']), pluginMarket.value?.load(), installations.refresh(), docker.load(true)])
  } finally {
    refreshing.value = false
  }
}
const settingsOpen = ref(false),
  settingsResource = ref<Resource>(),
  chooseOpen = ref(false),
  chosenSoftware = ref(''),
  introduction = ref<any>()
const matchingInstances = computed(() =>
  managedInstances(chosenSoftware.value),
)
function openSettings(software: string) {
  chosenSoftware.value = software
  const items = matchingInstances.value.filter(isInstalled)
  if (items.length === 1) {
    settingsResource.value = items[0]
    settingsOpen.value = true
  } else chooseOpen.value = true
}
function chooseInstance(r: Resource) {
  chooseOpen.value = false
  settingsResource.value = r
  settingsOpen.value = true
}
function openImport() {
  importOpen.value = true
}
watch(
  [groups, () => panel.resources],
  ([items]) => {
    for (const g of items) {
      if (
        chosenVersions.has(g.software) &&
        g.versions.some((v) => v.id === versions.value[g.software])
      )
        continue
      const occupied = panel.kind('instance').filter((r) => r.config.software === g.software)
      const existing =
        g.versions.find((v) =>
          occupied.some((r) => r.config.version === v.version && r.status !== 'uninstalled'),
        ) || g.versions.find((v) => occupied.some((r) => r.config.version === v.version))
      versions.value[g.software] =
        (
          existing ||
          g.versions.find((v) => v.recommended && !v.disabledReason) ||
          g.versions.find((v) => !v.disabledReason) ||
          g.versions[0]
        )?.id || ''
    }
  },
  { immediate: true },
)
function webInstallBlocked(software: string) {
  return ['nginx', 'caddy'].includes(software) && (webEnvironment.busy.value || !!webEnvironment.error.value ||
    !!webEnvironment.external.value || panel.kind('instance').some(r => ['nginx', 'caddy'].includes(r.config.software) && isInstalled(r)))
}
function openInstall(software: string) {
  if (webInstallBlocked(software)) return
  if (installations.locked('software:' + software)) return
  const webEngines = ['nginx', 'caddy']
  const occupied = panel.kind('instance').find((r) => webEngines.includes(r.config.software))
  const selected = selectedInstance(software)
  if (webEngines.includes(software) && occupied && (occupied.id !== selected?.id || isInstalled(occupied) || occupied.status === 'uninstalled')) {
    ElMessage.warning(
      occupied.config.software === software
        ? '此 Web 服务已有受管实例，可在实例设置中更换版本'
        : '当前 Web 入口由 ' + occupied.name + ' 占用，请先处理关联站点并清理实例记录',
    )
    return
  }
  const entry =
    panel.catalog.find((v) => v.id === versions.value[software]) ||
    panel.catalog.find((v) => v.software === software && !v.disabledReason)
  initial.value = {
    catalogId: entry?.id,
    mode: 'native',
    installMethod:
      entry?.methods?.find((m: string) => !entry?.availability?.[m]) ||
      entry?.methods?.[0] ||
      (['mysql', 'nodejs'].includes(software) ? 'binary' : 'source'),
    softwareFilter: software,
    port:
      software === 'php'
        ? 9000
        : software === 'redis'
          ? 6379
          : software === 'mysql'
            ? 3306
            : software === 'postgresql'
              ? 5432
              : software === 'nodejs'
                ? 0
                : 80,
  }
  install.value = true
}
async function importPackage() {
  busy.value = true
  try {
    const envelope = JSON.parse(importText.value)
    await post('/catalog/import', envelope)
    await panel.refresh(['resources', 'tasks', 'catalog'])
    importOpen.value = false
    ElMessage.success('已导入，签名由本机执行器验证')
  } catch (e) {
    ElMessage.error(errorText(e))
  } finally {
    busy.value = false
  }
}
</script>
<template>
  <div class="market-navigation">
    <PageTabs
    v-model="tab"
    label="插件市场导航"
    :items="[
      { name: 'market', label: '插件市场' },
      { name: 'repositories', label: '仓库管理' },
    ]"
  />
    <div class="market-tools">
      <el-dropdown v-if="tab === 'market'" trigger="click">
        <el-button :icon="MoreFilled" aria-label="市场更多操作">更多</el-button>
        <template #dropdown>
          <el-dropdown-menu>
            <el-dropdown-item @click="openImport">导入安装配方</el-dropdown-item>
            <el-dropdown-item @click="pluginMarket?.openImport()">导入签名插件</el-dropdown-item>
          </el-dropdown-menu>
        </template>
      </el-dropdown>
      <ToolbarSearch v-if="tab === 'market'" v-model="marketQuery" label="搜索插件市场" :loading="refreshing" :refresh="refreshMarket" />
      <ToolbarSearch v-else v-model="repositoryQuery" label="搜索插件仓库" :loading="refreshing" :refresh="refreshMarket" />
    </div>
  </div>
  <div v-if="tab === 'market'" class="surface software-list">
    <div v-if="route.query.software" class="page-toolbar market-toolbar">
      <span class="filter-label">
        当前仅显示 {{ groups.find((g) => g.software === route.query.software)?.title || route.query.software }}
      </span>
      <router-link to="/software" custom v-slot="{ navigate, href }">
        <el-button type="primary" :icon="Grid" :data-href="href" @click="showAll(navigate)">显示全部软件</el-button>
      </router-link>
    </div>
    <div class="market-categories" role="group" aria-label="应用分类">
      <span class="category-label">应用分类</span>
      <el-button
        v-for="item in marketCategories"
        :key="item.id"
        :type="category === item.id ? 'primary' : 'default'"
        :text="category !== item.id"
        :aria-pressed="category === item.id"
        @click="selectCategory(item.id)"
      >
        {{ item.label }}
      </el-button>
    </div>
    <el-alert v-if="pluginMarket?.error" :title="pluginMarket.error" type="error" :closable="false">
      <el-button link @click="pluginMarket?.load()">重试插件列表</el-button>
    </el-alert>
    <el-alert v-if="installations.error" :title="installations.error" type="error" :closable="false">
      <el-button link @click="installations.refresh()">重试读取安装任务</el-button>
    </el-alert>
    <LoadingContent
      :ready="
        panel.hasData.catalog &&
        panel.hasData.resources &&
        (['all', 'runtime', 'installed'].includes(category) || !!pluginMarket?.hasData)
      "
      :busy="
        panel.pending.catalog ||
        panel.pending.resources ||
        (!['all', 'runtime', 'installed'].includes(category) && (pluginMarket?.loading ?? true))
      "
    >
      <DataList
        :key="category + ':' + (route.query.software || '')"
        :state-key="'market-' + category + ':' + (route.query.software || '')"
        :rows="marketRows"
        row-key="key"
        :filter-key="marketQuery"
        :empty-text="pluginMarket?.loading ? '正在加载插件…' : '此分类暂无应用'"
      >
        <el-table-column label="软件名称" min-width="170">
          <template #default="{ row }">
            <div class="software-row-title">
              <span class="software-logo green">{{ row.symbol }}</span>
              <strong>{{ row.title }}</strong>
            </div>
          </template>
        </el-table-column>
        <el-table-column label="来源" width="110">
          <template #default="{ row }">
            {{ row.kind === 'plugin' ? (row.plugin.builtin ? '项目维护' : '签名仓库') : '官方源' }}
            <small v-if="row.category === 'docker'" class="version-label">Docker 应用</small>
          </template>
        </el-table-column>
        <el-table-column label="简介" min-width="230">
          <template #default="{ row }">
            <button
              class="software-description"
              :title="row.description"
              @click="introduction = row"
            >
              <template v-if="row.kind === 'software' && !row.installed && webEnvironment.systemInstalled(row.software)">系统已安装，外部管理。{{ webEnvironment.external.value === row.software ? '迁移前请先核对现有网站入口。' : '系统服务已停用。' }}</template>
              <template v-else>{{ row.description }}</template>
            </button>
          </template>
        </el-table-column>
        <el-table-column label="版本 / 实例" min-width="210">
          <template #default="{ row }">
            <span v-if="row.kind === 'software' && !row.installed && webEnvironment.external.value === row.software">系统服务</span>
            <template v-else-if="row.kind === 'software'">
              <el-select
                v-model="versions[row.software]"
                :aria-label="row.title + '版本'"
                @change="chosenVersions.add(row.software)"
              >
                <el-option
                  v-for="v in row.versions"
                  :key="v.id"
                  :value="v.id"
                  :label="v.version + (v.disabledReason ? ' · 待验证' : '')"
                />
              </el-select>
            </template>
            <template v-else>
              {{ row.version }}
              <small v-if="row.kind === 'instance'" class="version-label">
                {{ row.resource.name }} ·
                {{ row.resource.config.mode === 'docker' ? 'Docker' : '原生' }}
                <template v-if="row.resource.config.port">:{{ row.resource.config.port }}</template>
              </small>
            </template>
          </template>
        </el-table-column>
        <el-table-column label="状态" width="100">
          <template #default="{ row }">
            <span v-if="lifecycleInProgress(rowTask(row))" class="market-task-status">{{ rowStatus(row) }}</span>
            <el-tag v-else size="small" :type="rowResource(row)?.status === 'ready' || (row.kind === 'engine' && dockerEngine?.status === 'ready') ? 'success' : 'info'" :title="rowTask(row).task?.error || rowTask(row).error || (row.kind === 'engine' ? dockerError || dockerEngine?.reason : '')">
              {{ rowStatus(row) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="230" fixed="right">
          <template #default="{ row }">
            <div class="market-actions">
              <router-link class="market-task-link" v-if="installationLabel(rowTask(row)) && rowTask(row).task" :to="{ path: '/tasks', query: { task: rowTask(row).task!.id } }">任务详情</router-link>
              <template v-if="!lifecycleInProgress(rowTask(row)) && row.kind === 'engine'">
                <el-button v-if="dockerEngine?.status === 'not_installed'" type="primary" size="small" :disabled="docker.locked.value" @click="docker.run('install')">安装</el-button>
                <el-button v-else-if="dockerEngine?.status === 'stopped'" type="primary" size="small" :disabled="docker.locked.value" @click="docker.run('start')">启动</el-button>
                <router-link v-else-if="dockerEngine?.status === 'ready' && !docker.locked.value" to="/docker">进入 Docker 管理</router-link>
                <RefreshButton v-else-if="!docker.label.value || !docker.locked.value" size="small" label="重新检测" :busy="dockerLoading" :run="() => docker.load(true)" />
              </template>
              <template v-else-if="!lifecycleInProgress(rowTask(row))">
                <el-button v-if="canManage(row) && !row.plugin?.unavailable" :disabled="installations.locked(rowKey(row))" link type="primary" @click="editRow(row)">设置</el-button>
                <el-button v-if="row.kind === 'software' && !isInstalled(rowResource(row)) && rowResource(row)?.status !== 'uninstalled'" :disabled="installations.locked(rowKey(row)) || webInstallBlocked(row.software)" type="primary" size="small" @click="openInstall(row.software)">安装</el-button>
                <el-button v-if="row.kind === 'plugin' && !row.installed && !row.plugin.unavailable" :disabled="installations.locked(rowKey(row))" type="primary" size="small" @click="editRow(row)">安装</el-button>
                <el-button v-if="row.kind === 'plugin' && row.installed && row.resource.config.version !== row.plugin.version && !row.plugin.unavailable" :disabled="installations.locked(rowKey(row))" link type="primary" @click="editRow(row)">升级</el-button>
                <el-button v-if="row.kind === 'plugin' && row.installed && row.plugin.type !== 'application' && !row.plugin.unavailable" :disabled="installations.locked(rowKey(row))" link @click="pluginMarket?.checkPlugin(row.plugin)">检查</el-button>
                <el-button v-if="canRemove(row)" :disabled="installations.locked(rowKey(row))" link type="danger" @click="removeRow(row)">
                  {{ rowResource(row)?.status === 'uninstalled' ? '清理记录' : '卸载' }}
                </el-button>
              </template>
              <el-dropdown
                v-if="row.kind === 'instance' && isInstalled(row.resource) && !installations.locked(rowKey(row))"
                trigger="click"
                @command="(command: string) => instanceAction(row, command)"
              >
                <el-button text :icon="MoreFilled" :aria-label="row.resource.name + '更多操作'" />
                <template #dropdown>
                  <el-dropdown-menu>
                    <el-dropdown-item command="start">启动</el-dropdown-item>
                    <el-dropdown-item command="stop">停止</el-dropdown-item>
                    <el-dropdown-item command="restart">重启</el-dropdown-item>
                  </el-dropdown-menu>
                </template>
              </el-dropdown>
            </div>
          </template>
        </el-table-column>
      </DataList>
    </LoadingContent>
  </div>
  <Resources v-if="tab === 'repositories'" kind="repository" external-search :search-query="repositoryQuery" />
  <PluginMarket ref="pluginMarket" category="all" headless />
  <UninstallDialog ref="uninstallDialog" />
  <SoftwareSettings v-model="settingsOpen" :resource="settingsResource" />
  <AppDialog size="small" v-model="chooseOpen" title="选择实例" width="600px">
    <DataList
      :key="'Market-2' + ':' + tab"
      :state-key="'Market-2' + ':' + tab"
      :rows="matchingInstances"
    >
      <el-table-column prop="name" label="实例" />
      <el-table-column label="版本">
        <template #default="{ row }">{{ row.config.version }}</template>
      </el-table-column>
      <el-table-column label="操作">
        <template #default="{ row }">
          <el-button link type="primary" @click="chooseInstance(row)">设置</el-button>
        </template>
      </el-table-column>
    </DataList>
  </AppDialog>
  <AppDialog
    size="small"
    :model-value="!!introduction"
    :title="introduction?.title"
    width="650px"
    @close="introduction = undefined"
  >
    <div class="software-intro">
      <span class="software-logo green">{{ introduction?.symbol }}</span>
      <p>{{ introduction?.description }}</p>
      <p v-if="introduction?.kind !== 'plugin'">
        独立版本、配置、日志与数据目录；由 systemd 托管，所有安装和配置变更均可追踪。
      </p>
      <p v-else-if="introduction?.category === 'docker'">
        Docker 应用通过 Compose 部署，端口默认仅绑定本机；安装前会检查引擎和依赖。
      </p>
      <p v-else>插件通过声明式表单配置，安装前会校验来源、权限与兼容范围。</p>
    </div>
  </AppDialog>
  <ResourceForm v-model="install" kind="instance" :initial="initial" />
  <AppDialog
    v-model="importOpen"
    title="导入签名安装配方"
    width="700px"
  >
    <div class="notice">
      格式包含 keyId、Base64 payload 和 Ed25519 signature。请先通过本机命令信任签名者公钥。
    </div>

    <CodeEditor v-model="importText" />
    <template #footer>
      <el-button @click="importOpen = false">取消</el-button>
      <el-button type="primary" :loading="busy" @click="importPackage">验证并导入</el-button>
    </template>
  </AppDialog>
</template>

<style scoped>
.market-toolbar {
  padding: 10px 12px;
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  border-bottom: 1px solid var(--el-border-color-lighter);
}
.market-navigation {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  margin-bottom: 12px;
}
.market-navigation .page-tabs {
  flex: 1 0 max-content;
  margin: 0;
}
.market-tools {
  margin-left: auto;
  padding-inline-end: 2px;
  max-width: 100%;
  display: flex;
  gap: 8px;
  align-items: center;
}
.market-categories {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px;
  padding: 8px 12px;
  border-bottom: 1px solid var(--el-border-color-lighter);
}
.category-label {
  color: var(--el-text-color-secondary);
  font-size: 12px;
  margin-right: 8px;
}
.market-categories .el-button {
  margin: 0;
  padding: 7px 12px;
}
.software-row-title {
  display: flex;
  align-items: center;
  gap: 10px;
}
.software-row-title .software-logo {
  width: 30px;
  height: 30px;
  font-size: 12px;
  flex-shrink: 0;
}
.software-description {
  display: block;
  max-width: 420px;
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
  cursor: pointer;
  color: var(--el-text-color-regular);
  margin: 0;
  font-size: 13px;
  text-align: left;
  border: 0;
  padding: 0;
  background: transparent;
}
.version-label,
.filter-label {
  color: var(--el-text-color-secondary);
  font-size: 12px;
}
.version-label {
  display: block;
}
.market-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}
.market-actions .el-button {
  margin: 0;
}
.software-list {
  padding: 0;
}
.software-intro {
  padding: 12px;
  line-height: 1.8;
}
@media (max-width: 640px) {
  .market-categories .el-button {
    min-height: 44px;
  }
  .market-tools {
    margin-left: 0;
    flex-wrap: wrap;
  }
}
</style>
