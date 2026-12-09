<script setup lang="ts">
import { isInstalled } from '../lib/installation'
import LoadingContent from '../components/LoadingContent.vue'
import DataList from '../components/DataList.vue'
import { computed, onMounted, onUnmounted, ref, watch, nextTick } from 'vue'
import { usePanel } from '../stores/panel'
import {
  Connection,
  Coin,
  Box,
  ArrowRight,
  Plus,
  CircleCheck,
  Warning,
  Upload,
  Download,
  Clock,
} from '@element-plus/icons-vue'
import { size, date } from '../lib/api'
import StatusBadge from '../components/StatusBadge.vue'
import { resolvedTheme } from '../lib/appearance'
import { measureIO } from '../lib/overviewTrend'
import type * as ECharts from 'echarts/core'
let echarts: Pick<typeof ECharts, 'init' | 'graphic'>
let alive = true
const panel = usePanel(),
  graph = ref<HTMLElement>(),
  trend = ref<'usage' | 'network' | 'disk'>('usage'),
  devices = ref({ network: '', disk: '' }),
  samples = computed(() => panel.overviewSamples)
let chart: ECharts.ECharts
const overview = computed(() => panel.overview)
const healthy = computed(() => panel.resources.filter((r) => r.status === 'ready').length)
const cards = computed(() => [
  {
    title: 'CPU 使用率',
    value: (overview.value?.cpu || 0).toFixed(1),
    unit: '%',
    meta: `${overview.value?.cpuCores || '—'} 核心处理器`,
    color: 'var(--el-color-primary)',
    usage: overview.value?.cpu || 0,
  },
  {
    title: '内存使用率',
    value: (overview.value?.memory?.usedPercent || 0).toFixed(1),
    unit: '%',
    meta: `${size(overview.value?.memory?.used)} / ${size(overview.value?.memory?.total)}`,
    color: 'var(--ops-chart-secondary)',
    usage: overview.value?.memory?.usedPercent || 0,
  },
  {
    title: '磁盘使用率',
    value: (overview.value?.disk?.usedPercent || 0).toFixed(1),
    unit: '%',
    meta: `${size(overview.value?.disk?.used)} / ${size(overview.value?.disk?.total)}`,
    color: 'var(--el-color-warning)',
    usage: overview.value?.disk?.usedPercent || 0,
  },
])
const shortcuts = computed(() => [
  {
    label: '网站',
    count: panel.kind('site').length,
    icon: Connection,
    route: '/sites',
    color: 'green',
  },
  {
    label: '数据库',
    count: panel.kind('database').length,
    icon: Coin,
    route: '/databases',
    color: 'blue',
  },
  {
    label: '软件实例',
    count: panel.kind('instance').filter(isInstalled).length,
    icon: Box,
    route: '/software',
    color: 'amber',
  },
  {
    label: 'Compose 项目',
    count: panel.kind('compose').length,
    icon: Box,
    route: '/docker',
    color: 'purple',
  },
])
const net = computed(() => overview.value?.network?.[0])
const ioKind = computed(() => (trend.value === 'usage' ? undefined : trend.value))
const availableDevices = computed(() => {
  const kind = ioKind.value
  return kind ? Object.keys(samples.value.at(-1)?.[kind] || {}).sort() : []
})
const selectedDevice = computed({
  get: () => (ioKind.value ? devices.value[ioKind.value] : ''),
  set: (value: string) => {
    if (ioKind.value) devices.value[ioKind.value] = value
  },
})
const chartSamples = computed(() =>
  samples.value.map((sample, index) => {
    const kind = ioKind.value
    return kind
      ? measureIO(samples.value[index - 1], sample, kind, selectedDevice.value)
      : undefined
  }),
)
const chartNames = computed(() =>
  trend.value === 'network'
    ? ['上行', '下行']
    : trend.value === 'disk'
      ? ['读取', '写入']
      : ['CPU 使用率', '内存使用率'],
)
const seriesColors = computed(() => {
  const colors = resolvedTheme.value.colors
  if (trend.value === 'network')
    return [colors['--el-color-success']!, colors['--el-color-warning']!]
  if (trend.value === 'disk')
    return [colors['--el-color-danger']!, colors['--ops-chart-secondary']!]
  return [colors['--el-color-primary']!, colors['--ops-chart-secondary']!]
})
function rate(value: number | undefined) {
  if (value == null || !Number.isFinite(value)) return '—'
  if (value > 0 && value < 1) return Number(value.toFixed(2)) + ' B/s'
  return size(value) + '/s'
}
const ioSummary = computed(() => {
  const latest = chartSamples.value.at(-1)
  const totals = latest?.totals
  const number = (value: number | undefined, unit: string) =>
    value == null ? '—' : Number(value.toFixed(1)).toLocaleString() + ' ' + unit
  return [
    { label: chartNames.value[0], value: rate(latest?.first), color: seriesColors.value[0] },
    { label: chartNames.value[1], value: rate(latest?.second), color: seriesColors.value[1] },
    ...(trend.value === 'network'
      ? [
          { label: '总发送', value: totals ? size(totals[0]) : '—' },
          { label: '总接收', value: totals ? size(totals[1]) : '—' },
        ]
      : [
          { label: '每秒读写', value: number(latest?.operations, '次') },
          { label: '平均 I/O 延迟', value: number(latest?.latency, 'ms') },
        ]),
  ]
})
const samplingError = computed(() => Boolean(panel.errors.overview) ||
  (ioKind.value === 'network' ? overview.value?.networkSampleFailed : overview.value?.diskSampleFailed))
const trendMessage = computed(() => {
  if (samplingError.value) return '采集失败'
  if (panel.status.overview === 'loading' && !availableDevices.value.length) return '正在采集速率…'
  if (!availableDevices.value.length) return ioKind.value === 'network' ? '暂无可采集的网卡' : '暂无可采集的磁盘'
  if (selectedDevice.value && !availableDevices.value.includes(selectedDevice.value)) return '所选设备当前不可用'
  if (chartSamples.value.at(-1)?.first == null) return '正在采集速率…'
  return ''
})
function draw() {
  if (!chart) return
  const color = (name: string) => resolvedTheme.value.colors[name]!
  const usage = trend.value === 'usage'
  const format = (v: number | null) =>
    usage ? (v == null ? '—' : v.toFixed(1) + '%') : rate(v ?? undefined)
  const timestamps = samples.value.map((sample) =>
    new Date(sample.at).toLocaleTimeString('zh-CN', { hour12: false }),
  )
  const data = usage
    ? [samples.value.map((v) => v.cpu), samples.value.map((v) => v.memory)]
    : [
        chartSamples.value.map((v) => v?.first ?? null),
        chartSamples.value.map((v) => v?.second ?? null),
      ]
  chart.setOption(
    {
      animationDuration: 250,
      color: seriesColors.value,
      grid: { left: 8, right: 18, top: 18, bottom: 6, containLabel: true },
      tooltip: {
        trigger: 'axis',
        backgroundColor: color('--ops-raised'),
        textStyle: { color: color('--ops-text'), fontSize: 12 },
        borderWidth: 1,
        borderColor: color('--ops-border'),
        valueFormatter: (v: unknown) => format(typeof v === 'number' ? v : null),
      },
      xAxis: {
        type: 'category',
        boundaryGap: false,
        data: timestamps,
        axisLine: { show: false },
        axisTick: { show: false },
        axisLabel: { color: color('--ops-text-muted'), fontSize: 10 },
      },
      yAxis: {
        type: 'value',
        min: 0,
        max: usage ? 100 : undefined,
        splitNumber: 4,
        axisLabel: { color: color('--ops-text-muted'), formatter: format, fontSize: 10 },
        splitLine: { lineStyle: { color: color('--ops-border-soft'), type: 'dashed' } },
      },
      series: chartNames.value.map((name, index) => ({
        name,
        type: 'line',
        smooth: 0.25,
        connectNulls: false,
        showSymbol: samples.value.length < 3,
        lineStyle: { width: 2 },
        areaStyle: {
          color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
            { offset: 0, color: seriesColors.value[index] + '36' },
            { offset: 1, color: seriesColors.value[index] + '00' },
          ]),
        },
        data: data[index],
      })),
    },
    { notMerge: true },
  )
}
let warmup: ReturnType<typeof setTimeout> | undefined
watch(
  () => samples.value.at(-1)?.at,
  () => {
    draw()
    if (warmup === undefined && samples.value.length === 1) {
      warmup = setTimeout(() => {
        if (alive && !document.hidden && samples.value.length === 1 && panel.status.overview !== 'loading')
          void panel.refresh(['overview'])
      }, 1000)
    }
  },
  { immediate: true },
)
watch([trend, selectedDevice], draw, { flush: 'post' })
function resize() {
  chart?.resize()
}
async function mountChart() {
  if (!echarts || !alive || !graph.value || chart) return
  chart = echarts.init(graph.value)
  draw()
}
watch(graph, () => {
  void nextTick(mountChart)
})
watch(resolvedTheme, draw, { flush: 'post' })
onMounted(async () => {
  echarts = await import('../lib/chart')
  await mountChart()
  if (alive) window.addEventListener('resize', resize)
})
onUnmounted(() => {
  alive = false
  clearTimeout(warmup)
  chart?.dispose()
  window.removeEventListener('resize', resize)
})
</script>
<template>
  <LoadingContent :busy="panel.pending.overview" :ready="panel.hasData.overview">
    <div class="metrics-grid">
      <article v-for="card in cards" :key="card.title" class="metric-card">
        <div class="metric-title">
          {{ card.title }}
          <span class="metric-chip">实时</span>
        </div>
        <div class="metric-value">
          {{ card.value }}
          <span>{{ card.unit }}</span>
        </div>
        <div class="meter">
          <i :style="{ width: Math.min(card.usage, 100) + '%', background: card.color }"></i>
        </div>
        <div class="metric-meta">
          {{ card.meta }}
          <span :style="{ color: card.color }">{{ card.usage > 85 ? '负载较高' : '正常' }}</span>
        </div>
      </article>
      <article class="metric-card network-card">
        <div class="metric-title">
          网络累计流量
          <el-icon><Connection /></el-icon>
        </div>
        <div class="network-row">
          <span>
            <el-icon><Upload /></el-icon>
            发送
          </span>
          <strong>{{ size(net?.bytesSent) }}</strong>
        </div>
        <div class="network-row">
          <span>
            <el-icon><Download /></el-icon>
            接收
          </span>
          <strong>{{ size(net?.bytesRecv) }}</strong>
        </div>
        <div class="metric-meta">
          自系统启动以来
          <span>全接口汇总</span>
        </div>
      </article>
    </div>
    <div class="dashboard-middle">
      <section class="surface chart-panel">
        <div class="section-heading">
          <h3>资源趋势</h3>
        </div>
        <div class="trend-toolbar">
          <el-tabs v-model="trend" aria-label="资源趋势">
            <el-tab-pane label="用量" name="usage" />
            <el-tab-pane label="流量" name="network" />
            <el-tab-pane label="磁盘 I/O" name="disk" />
          </el-tabs>
          <el-select
            v-if="ioKind"
            v-model="selectedDevice"
            :aria-label="ioKind === 'network' ? '网卡' : '磁盘'"
            class="trend-device"
          >
            <el-option label="所有设备" value="" />
            <el-option
              v-for="device in [
                ...new Set([...availableDevices, ...(selectedDevice ? [selectedDevice] : [])]),
              ]"
              :key="device"
              :value="device"
              :label="device"
              :disabled="!availableDevices.includes(device)"
            />
          </el-select>
        </div>
        <div v-if="ioKind" class="trend-summary">
          <div v-for="item in ioSummary" :key="item.label">
            <span>
              <i v-if="item.color" :style="{ backgroundColor: item.color }"></i>
              {{ item.label }}
            </span>
            <strong>{{ item.value }}</strong>
          </div>
        </div>
        <div v-else class="chart-legend">
          <span v-for="name in chartNames" :key="name">
            <i></i>
            {{ name }}
          </span>
          <small>当前会话</small>
        </div>
        <p v-if="ioKind && trendMessage" class="trend-status" role="status">
          {{ trendMessage }}
          <el-button v-if="samplingError" link type="primary" @click="panel.refresh(['overview'])">
            重试
          </el-button>
        </p>
        <div ref="graph" class="resource-chart"></div>
      </section>
      <section class="surface quick-panel">
        <div class="section-heading">
          <h3>快捷操作</h3>
          <span class="section-caption">常用入口</span>
        </div>
        <router-link to="/sites" class="quick-action">
          <span class="quick-icon green"><Plus /></span>
          <div>
            <strong>创建网站</strong>
            <small>静态站点或反向代理</small>
          </div>
          <el-icon><ArrowRight /></el-icon>
        </router-link>
        <router-link to="/software" class="quick-action">
          <span class="quick-icon blue"><Box /></span>
          <div>
            <strong>安装运行环境</strong>
            <small>Nginx / Caddy / MySQL / PostgreSQL</small>
          </div>
          <el-icon><ArrowRight /></el-icon>
        </router-link>
        <router-link to="/backups" class="quick-action">
          <span class="quick-icon amber"><Clock /></span>
          <div>
            <strong>配置自动备份</strong>
            <small>为重要数据多一份保障</small>
          </div>
          <el-icon><ArrowRight /></el-icon>
        </router-link>
      </section>
    </div>
    <div class="resource-shortcuts">
      <router-link
        v-for="item in shortcuts"
        :key="item.label"
        :to="item.route"
        class="surface resource-shortcut"
      >
        <span class="quick-icon" :class="item.color"><component :is="item.icon" /></span>
        <div>
          <span>{{ item.label }}</span>
          <strong>
            {{ item.count }}
            <small>个</small>
          </strong>
        </div>
        <el-icon><ArrowRight /></el-icon>
      </router-link>
    </div>
    <div class="dashboard-bottom">
      <section class="surface recent-tasks">
        <div class="section-heading">
          <h3>最近任务</h3>
          <router-link to="/tasks" class="text-link">
            查看全部
            <el-icon><ArrowRight /></el-icon>
          </router-link>
        </div>
        <DataList
          state-key="Overview-1"
          v-if="panel.tasks.length"
          :rows="panel.tasks.slice(0, 5)"
          style="width: 100%"
        >
          <el-table-column label="操作">
            <template #default="{ row }">
              <span class="task-operation">{{ row.operation }}</span>
              <small class="cell-subtext">{{ row.id.slice(0, 12) }}</small>
            </template>
          </el-table-column>
          <el-table-column label="状态" width="100">
            <template #default="{ row }"><StatusBadge :value="row.state" /></template>
          </el-table-column>
          <el-table-column label="时间" width="170">
            <template #default="{ row }">
              <span class="cell-date">{{ date(row.createdAt) }}</span>
            </template>
          </el-table-column>
        </DataList>
        <div v-else class="compact-empty">
          <span class="empty-symbol"><Clock /></span>
          <strong>还没有执行任务</strong>
          <p>创建站点、安装软件或运行备份后，操作记录会显示在这里。</p>
          <router-link to="/software" class="text-link">
            安装第一个软件
            <span>→</span>
          </router-link>
        </div>
      </section>
      <section class="surface health-panel">
        <div class="section-heading">
          <h3>运行提醒</h3>
          <span class="count-badge">{{ overview?.failedTasks || 0 }}</span>
        </div>
        <div class="health-summary">
          <span :class="['health-symbol', { warning: overview?.failedTasks }]">
            <el-icon>
              <Warning v-if="overview?.failedTasks" />
              <CircleCheck v-else />
            </el-icon>
          </span>
          <strong>{{ overview?.failedTasks ? '有任务需要关注' : '当前没有失败任务' }}</strong>
          <p>
            {{ overview?.failedTasks ? '查看任务日志，定位并处理执行异常。' : '' }}
          </p>
        </div>
        <div class="health-line">
          <span>已应用的资源</span>
          <strong>{{ healthy }} / {{ panel.resources.length }}</strong>
        </div>
        <div class="health-line">
          <span>等待或运行中的任务</span>
          <strong>{{ overview?.runningTasks || 0 }}</strong>
        </div>
        <router-link to="/tasks" class="text-link health-link">
          前往任务中心
          <el-icon><ArrowRight /></el-icon>
        </router-link>
      </section>
    </div>
  </LoadingContent>
</template>

<style scoped>
.trend-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
  margin-bottom: 12px;
}
.trend-toolbar :deep(.el-tabs__header) {
  margin-bottom: 0;
}
.trend-toolbar :deep(.el-tabs__content) {
  display: none;
}
.trend-device {
  width: min(156px, 100%);
}
.trend-summary {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(145px, 100%), 1fr));
  gap: 8px;
  margin: 0 0 4px;
}
.trend-summary > div {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  padding: 8px 10px;
  border: 1px solid var(--ops-border-soft);
  border-radius: var(--el-border-radius-base);
  font-size: 12px;
}
.trend-summary strong {
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}
.trend-summary i {
  display: inline-block;
  width: 7px;
  height: 7px;
  margin-right: 3px;
  border-radius: 50%;
}
.trend-status {
  display: flex;
  align-items: center;
  gap: 8px;
  color: var(--el-text-color-secondary);
  padding: 0 12px;
  margin: 8px 0 0;
}
</style>
