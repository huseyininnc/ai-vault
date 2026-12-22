<script setup lang="ts">
const { api } = useVault()
const { agents, items, commands, load } = useRecords()
const notice = useNotice()
const open = ref(false)
const editing = ref<Agent | null>(null)
const connecting = ref(false)
const connection = ref({ name: '', token: '', program: '' })
const loading = ref(true)

onMounted(() => load().catch(notice.failed).finally(() => loading.value = false))

const nameOf = (id: string) => [...items.value, ...commands.value].find(r => r.id === id)?.name ?? id

function state(agent: Agent) {
  if (!agent.enabled) return 'Paused'
  if (agent.expires_at && agent.expires_at * 1000 < Date.now()) return 'Expired'
  return agent.expires_at ? `Until ${new Date(agent.expires_at * 1000).toLocaleDateString()}` : 'Active'
}

function edit(agent: Agent | null) {
  editing.value = agent
  open.value = true
}

async function connect(name: string, token: string) {
  try {
    const { program } = await api<{ program: string }>('/info')
    connection.value = { name, token, program }
    connecting.value = true
  } catch (error) {
    notice.failed(error)
  }
}

watch(connecting, (isOpen) => {
  if (!isOpen) connection.value = { name: '', token: '', program: '' }
})
</script>

<template>
  <PagePanel title="Agents">
    <template #actions>
      <UButton label="Add agent" icon="i-lucide-plus" @click="edit(null)" />
    </template>
    <ul v-if="agents.length" class="divide-y divide-default border-y border-default">
      <li v-for="agent in agents" :key="agent.id">
        <button type="button" class="w-full text-left py-3 px-2 hover:bg-elevated/50 grid sm:grid-cols-[12rem_1fr_auto] gap-x-6 gap-y-1" @click="edit(agent)">
          <span class="font-medium text-highlighted">{{ agent.name }}</span>
          <span class="text-muted">
            <template v-if="Object.keys(agent.grants).length">
              <span v-for="(rule, id) in agent.grants" :key="id" class="block">{{ nameOf(String(id)) }}: {{ ruleLabels[rule].toLowerCase() }}</span>
            </template>
            <template v-else>No permissions</template>
          </span>
          <span class="text-sm" :class="agent.enabled ? 'text-muted' : 'text-warning'">{{ state(agent) }}</span>
        </button>
      </li>
    </ul>
    <p v-else-if="!loading" class="text-muted max-w-prose">
      No agents yet. Give each AI tool its own agent, so you can limit it and see what it did.
    </p>
    <AgentForm v-model:open="open" :agent="editing" @token="connect" />
    <ConnectModal v-model:open="connecting" v-bind="connection" />
  </PagePanel>
</template>
