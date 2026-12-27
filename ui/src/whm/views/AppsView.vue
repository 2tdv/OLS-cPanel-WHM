<script setup>
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import PageHeader from '../../shared/PageHeader.vue'
import StateView from '../../shared/StateView.vue'
import StatusBadge from '../../shared/StatusBadge.vue'
import { useClient, useResource } from '../../shared/api.js'
import { useLoad } from '../../shared/polling.js'

// Applications (apps: admin.apps, `ols-cpanel apps status`): the cPanel Application Manager applications (Passenger) of every account and
// whether OpenLiteSpeed serves each one, or why its site stays on Apache. Read-only: applications are changed and restarted
// in cPanel's Application Manager. The list comes from the active generation's compile summary; a site kept on Apache shows
// as one row, without the application's base URI, because the compile stops at the first reason.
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
    <PageHeader :title="t('whm.apps.title')" :description="t('whm.apps.description')" />
    <StateView :resource="apps" :empty="apps.data.value !== null && !rows.length" :empty-text="t('whm.apps.none')">
      <el-alert type="info" show-icon :closable="false" class="olsc-gap-below" :title="t('whm.apps.note')" />
      <div role="region" :aria-label="t('whm.apps.title')" class="olsc-table-wrap">
        <el-table :data="rows" stripe size="small" :aria-label="t('whm.apps.title')">
          <el-table-column :label="t('whm.apps.account')" width="140">
            <template #default="{ row }"><span class="olsc-mono">{{ row.user }}</span></template>
          </el-table-column>
          <el-table-column :label="t('whm.apps.domain')" min-width="200">
            <template #default="{ row }"><span class="olsc-mono">{{ row.domain }}</span></template>
          </el-table-column>
          <el-table-column :label="t('whm.apps.baseUri')" width="130">
            <template #default="{ row }"><span class="olsc-mono">{{ dash(row.uri) }}</span></template>
          </el-table-column>
          <el-table-column :label="t('apps.type')" width="110">
            <template #default="{ row }">{{ typeLabel(row.type) }}</template>
          </el-table-column>
          <el-table-column :label="t('whm.apps.root')" min-width="220">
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
