<script setup>
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import PageHeader from '../../shared/PageHeader.vue'
import StateView from '../../shared/StateView.vue'
import StatusBadge from '../../shared/StatusBadge.vue'
import { useClient, useResource } from '../../shared/api.js'
import { useLoad } from '../../shared/polling.js'

// My applications (apps: tenant.apps): the account's own Application Manager applications and whether OpenLiteSpeed serves
// each one, or why the site stays on Apache. Read-only: changes and restarts are made in Application Manager (the link
// leads to the cPanel home page, where it is listed under Software).
const HOME = '../index.html'
const { t } = useI18n()
const client = useClient()
const apps = useResource(client, 'apps', { staleAfter: 5 * 60 * 1000 })
useLoad(() => apps.load())

const rows = computed(() => (Array.isArray(apps.data.value?.apps) ? apps.data.value.apps : []))
const TYPES = ['nodejs', 'python', 'ruby']
const typeLabel = type => (TYPES.includes(type) ? t(`apps.types.${type}`) : '-')
const dash = value => (typeof value === 'string' && value !== '' ? value : '-')
</script>

<template>
  <div>
    <PageHeader :title="t('cpanel.apps.title')" :description="t('cpanel.apps.description')" />
    <el-alert type="info" show-icon :closable="false" class="olsc-gap-below" :title="t('cpanel.apps.note')">
      <a :href="HOME">{{ t('cpanel.apps.open') }}</a>
    </el-alert>
    <StateView :resource="apps" :empty="apps.data.value !== null && !rows.length" :empty-text="t('cpanel.apps.none')">
      <div role="region" :aria-label="t('cpanel.apps.title')" class="olsc-table-wrap">
        <el-table :data="rows" stripe size="small" :aria-label="t('cpanel.apps.title')">
          <el-table-column :label="t('cpanel.apps.domain')" min-width="200">
            <template #default="{ row }"><span class="olsc-mono">{{ row.domain }}</span></template>
          </el-table-column>
          <el-table-column :label="t('cpanel.apps.baseUri')" width="130">
            <template #default="{ row }"><span class="olsc-mono">{{ dash(row.uri) }}</span></template>
          </el-table-column>
          <el-table-column :label="t('apps.type')" width="110">
            <template #default="{ row }">{{ typeLabel(row.type) }}</template>
          </el-table-column>
          <el-table-column :label="t('cpanel.apps.root')" min-width="220">
            <template #default="{ row }"><span class="olsc-mono">{{ dash(row.root) }}</span></template>
          </el-table-column>
          <el-table-column :label="t('apps.status')" min-width="260">
            <template #default="{ row }">
              <StatusBadge :tone="row.served === true ? 'ok' : 'neutral'" :label="row.served === true ? t('apps.served') : t('apps.apache')" />
              <div v-if="row.served !== true && row.reason" class="olsc-muted olsc-small">{{ row.reason }}</div>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </StateView>
  </div>
</template>
