<script setup lang="ts">
import PageTabs from '../components/PageTabs.vue'
import { useRoute } from 'vue-router'
import { usePageState } from '../composables/pageState'
import ScheduleManagement from '../components/ScheduleManagement.vue'
import BackupRecords from '../components/BackupRecords.vue'
import ScriptLibrary from '../components/ScriptLibrary.vue'
const route = useRoute(),
  tab = usePageState('tab', route.query.tab === 'records' ? 'records' : 'schedule')
</script>
<template>
  <PageTabs
    v-model="tab"
    label="备份与计划导航"
    :items="[
      { name: 'schedule', label: '计划任务' },
      { name: 'records', label: '备份记录' },
      { name: 'scripts', label: '脚本库' },
    ]"
  />
  <ScheduleManagement v-if="tab === 'schedule'" />
  <BackupRecords v-else-if="tab === 'records'" />
  <ScriptLibrary v-else />
</template>
