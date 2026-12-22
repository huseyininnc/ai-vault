<script setup lang="ts">
import type { TableColumn } from '@nuxt/ui'

const { items, agents, load } = useRecords()
const notice = useNotice()
const search = ref('')
const open = ref(false)
const editing = ref<Item | null>(null)
const loading = ref(true)

onMounted(() => load().catch(notice.failed).finally(() => loading.value = false))

const columns: TableColumn<Item>[] = [
  { accessorKey: 'name', header: 'Name' },
  { id: 'hosts', header: 'Allowed hosts' },
  { id: 'agents', header: 'Agents' }
]
const shown = computed(() => {
  const words = search.value.trim().toLowerCase()
  return items.value.filter(i => `${i.name} ${i.hint} ${i.origins.join(' ')}`.toLowerCase().includes(words))
})
const users = (item: Item) => agents.value.filter(a => item.id in a.grants).map(a => a.name).join(', ')
const hosts = (item: Item) => item.origins.map(o => o.replace('https://', '')).join(', ')

function edit(item: Item | null) {
  editing.value = item
  open.value = true
}
</script>

<template>
  <PagePanel title="Credentials">
    <template #actions>
      <UButton label="Add credential" icon="i-lucide-plus" @click="edit(null)" />
    </template>

    <template v-if="items.length">
      <UInput v-model="search" icon="i-lucide-search" placeholder="Search name, user or host" class="max-w-sm" />
      <UTable :data="shown" :columns="columns" :ui="{ tr: 'cursor-pointer hover:bg-elevated/50' }" @select="(_, row) => edit(row.original)">
        <template #name-cell="{ row }">
          <div class="flex items-center gap-3">
            <UIcon :name="itemTypes[row.original.type].icon" class="size-5 text-muted shrink-0" />
            <div>
              <button type="button" class="font-medium text-highlighted" @click.stop="edit(row.original)">
                {{ row.original.name }}
              </button>
              <p class="text-muted">
                {{ row.original.hint || itemTypes[row.original.type].label }}
              </p>
            </div>
          </div>
        </template>
        <template #hosts-cell="{ row }">
          {{ hosts(row.original) || 'None' }}
        </template>
        <template #agents-cell="{ row }">
          {{ users(row.original) || 'None' }}
        </template>
        <template #empty>
          Nothing matches "{{ search }}".
        </template>
      </UTable>
    </template>
    <div v-else-if="!loading" class="max-w-md space-y-3">
      <h2 class="font-medium text-highlighted">
        Nothing stored yet
      </h2>
      <p class="text-muted">
        Add a token, password or card and say which hosts it may be sent to. Then create an agent and give it permission.
      </p>
    </div>
    <ItemForm v-model:open="open" :item="editing" />
  </PagePanel>
</template>
