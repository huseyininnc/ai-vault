<script setup lang="ts">
const props = defineProps<{ agent: Agent | null }>()
const open = defineModel<boolean>('open', { required: true })
const emit = defineEmits<{ token: [name: string, token: string] }>()
const { api } = useVault()
const { items, commands, load } = useRecords()
const notice = useNotice()
const confirm = useConfirm()

type Choice = ApprovalRule | 'none'
const name = ref('')
const enabled = ref(true)
const lifetime = ref('keep')
const choices = ref<Record<string, Choice>>({})
const problem = ref('')
const busy = ref(false)

const ruleOptions: { label: string, value: Choice }[] = [
  { label: 'No access', value: 'none' },
  { label: ruleLabels.writes, value: 'writes' },
  { label: ruleLabels.always, value: 'always' },
  { label: ruleLabels.never, value: 'never' }
]
const commandOptions = ruleOptions.filter(o => o.value !== 'writes')
const lifetimeOptions = computed(() => [
  ...(props.agent?.expires_at ? [{ label: `Until ${new Date(props.agent.expires_at * 1000).toLocaleString()}`, value: 'keep' }] : []),
  { label: 'Until I remove it', value: props.agent?.expires_at ? 'none' : 'keep' },
  { label: '1 day', value: '1' }, { label: '7 days', value: '7' }, { label: '30 days', value: '30' }
])
const rows = computed(() => [
  ...items.value.map(i => ({ id: i.id, name: i.name, icon: itemTypes[i.type].icon, options: ruleOptions })),
  ...commands.value.map(c => ({ id: c.id, name: c.name, icon: 'i-lucide-square-terminal', options: commandOptions }))
])

watch(open, (isOpen) => {
  if (!isOpen) return
  problem.value = ''
  name.value = props.agent?.name ?? ''
  enabled.value = props.agent?.enabled ?? true
  lifetime.value = 'keep'
  choices.value = Object.fromEntries(rows.value.map(r => [r.id, props.agent?.grants[r.id] ?? 'none']))
}, { immediate: true })

function expiry() {
  if (lifetime.value === 'keep') return props.agent?.expires_at ?? null
  return lifetime.value === 'none' ? null : Date.now() / 1000 + Number(lifetime.value) * 86400
}

async function save() {
  busy.value = true
  problem.value = ''
  const grants = Object.fromEntries(Object.entries(choices.value).filter(([, rule]) => rule !== 'none'))
  const body = { name: name.value, enabled: enabled.value, expires_at: expiry(), grants }
  try {
    const saved = await api<Agent & { token?: string }>(props.agent ? `/agents/${props.agent.id}` : '/agents', { method: props.agent ? 'PUT' : 'POST', body })
    await load()
    open.value = false
    if (saved.token) emit('token', saved.name, saved.token)
    else notice.done(`${saved.name} saved`)
  } catch (error) {
    problem.value = errorText(error)
  } finally {
    busy.value = false
  }
}

async function replaceToken() {
  const agent = props.agent!
  if (!await confirm(`Replace the token of ${agent.name}?`, 'The old token stops working right away.', 'Replace token')) return
  try {
    const { token } = await api<{ token: string }>(`/agents/${agent.id}/token`, { method: 'POST' })
    open.value = false
    emit('token', agent.name, token)
  } catch (error) {
    notice.failed(error)
  }
}

async function remove() {
  const agent = props.agent!
  if (!await confirm(`Delete ${agent.name}?`, 'Its token stops working right away.')) return
  try {
    await api(`/agents/${agent.id}`, { method: 'DELETE' })
    await load()
    open.value = false
  } catch (error) {
    notice.failed(error)
  }
}
</script>

<template>
  <USlideover v-model:open="open" :title="agent ? agent.name : 'New agent'" description="An agent can use what you allow here. It never receives the values."
              :ui="{ content: 'max-w-lg', footer: 'justify-between' }">
    <template #body>
      <form id="agent-form" class="space-y-6" @submit.prevent="save">
        <div class="grid grid-cols-2 gap-4">
          <UFormField label="Name">
            <UInput v-model="name" required maxlength="80" placeholder="claude-code" class="w-full" />
          </UFormField>
          <UFormField label="Token works">
            <USelect v-model="lifetime" :items="lifetimeOptions" class="w-full" />
          </UFormField>
        </div>
        <USwitch v-if="agent" v-model="enabled" label="Active" />

        <div>
          <h3 class="font-medium text-highlighted">
            Permissions
          </h3>
          <p v-if="!rows.length" class="text-sm text-muted mt-1">
            Add a credential first, then come back to allow it.
          </p>
          <ul class="divide-y divide-default mt-2">
            <li v-for="row in rows" :key="row.id" class="flex items-center gap-3 py-2">
              <UIcon :name="row.icon" class="size-5 text-muted shrink-0" />
              <span class="grow truncate">{{ row.name }}</span>
              <USelect v-model="choices[row.id]" :items="row.options" class="w-48" :aria-label="`Access to ${row.name}`" />
            </li>
          </ul>
          <p v-if="rows.length" class="text-sm text-muted mt-3">
            "Ask before changes" lets GET requests through and asks you about everything else.
          </p>
        </div>
        <UAlert v-if="problem" color="error" variant="subtle" :title="problem" />
      </form>
    </template>
    <template #footer>
      <div v-if="agent" class="flex gap-1">
        <UButton label="Delete" color="error" variant="ghost" @click="remove" />
        <UButton label="Replace token" color="neutral" variant="ghost" @click="replaceToken" />
      </div>
      <span v-else />
      <UButton type="submit" form="agent-form" label="Save" :loading="busy" />
    </template>
  </USlideover>
</template>
