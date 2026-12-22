<script setup lang="ts">
import type { TableColumn } from '@nuxt/ui'

const { api } = useVault()
const notice = useNotice()
const entries = ref<AuditEntry[]>([])
const loading = ref(false)
const columns: TableColumn<AuditEntry>[] = [
  { id: 'at', header: 'Time' },
  { accessorKey: 'actor', header: 'Who' },
  { accessorKey: 'action', header: 'What' },
  { accessorKey: 'target', header: 'Credential' },
  { accessorKey: 'detail', header: 'Detail' }
]

async function refresh() {
  loading.value = true
  try {
    entries.value = await api<AuditEntry[]>('/audit?limit=300')
  } catch (error) {
    notice.failed(error)
  } finally {
    loading.value = false
  }
}
onMounted(refresh)
</script>

<template>
  <PagePanel title="History">
    <template #actions>
      <UButton label="Refresh" icon="i-lucide-refresh-cw" color="neutral" variant="outline" :loading="loading" @click="refresh" />
    </template>
    <UTable :data="entries" :columns="columns" :loading="loading">
      <template #at-cell="{ row }">
        <time class="tabular-nums whitespace-nowrap">{{ new Date(row.original.at * 1000).toLocaleString() }}</time>
      </template>
      <template #action-cell="{ row }">
        <span :class="row.original.ok ? '' : 'text-error'">{{ row.original.action }}</span>
      </template>
      <template #detail-cell="{ row }">
        <span class="font-mono text-xs break-all whitespace-normal">{{ row.original.detail }}</span>
      </template>
    </UTable>
  </PagePanel>
</template>
