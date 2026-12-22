<script setup lang="ts">
const props = defineProps<{ command: Command | null }>()
const open = defineModel<boolean>('open', { required: true })
const { api } = useVault()
const { items, load } = useRecords()
const notice = useNotice()
const confirm = useConfirm()

const name = ref('')
const description = ref('')
const argv = ref('')
const cwd = ref('')
const timeout = ref(60)
const env = ref<{ name: string, source: string }[]>([])
const problem = ref('')
const busy = ref(false)

const sources = computed(() => items.value.flatMap(i => i.fields.map(f => ({ label: `${i.name}: ${f}`, value: `${i.id}/${f}` }))))

const servers = computed(() => items.value.filter(i => itemTypes[i.type].server))

function addServer(item: Item) {
  // Same names an agent sees in search results.
  const added = item.fields.map(f => ({ name: f === 'password' ? 'PASS' : f.toUpperCase(), source: `${item.id}/${f}` }))
  env.value = [...env.value.filter(e => !added.some(a => a.name === e.name)), ...added]
}

watch(open, (isOpen) => {
  if (!isOpen) return
  problem.value = ''
  name.value = props.command?.name ?? ''
  description.value = props.command?.description ?? ''
  argv.value = props.command?.argv.join('\n') ?? ''
  cwd.value = props.command?.cwd ?? ''
  timeout.value = props.command?.timeout ?? 60
  env.value = Object.entries(props.command?.env ?? {}).map(([n, e]) => ({ name: n, source: `${e.item}/${e.field}` }))
}, { immediate: true })

async function save() {
  busy.value = true
  problem.value = ''
  const body = {
    name: name.value,
    description: description.value,
    argv: argv.value.split('\n').filter(line => line !== ''),
    cwd: cwd.value.trim(),
    timeout: timeout.value,
    env: Object.fromEntries(env.value.filter(e => e.name && e.source).map((e) => {
      const [item, field] = e.source.split('/')
      return [e.name.trim(), { item, field }]
    }))
  }
  try {
    await api(props.command ? `/commands/${props.command.id}` : '/commands', { method: props.command ? 'PUT' : 'POST', body })
    await load()
    open.value = false
    notice.done(`${name.value} saved`)
  } catch (error) {
    problem.value = errorText(error)
  } finally {
    busy.value = false
  }
}

async function remove() {
  const command = props.command!
  if (!await confirm(`Delete ${command.name}?`, 'Agents can no longer run it.')) return
  try {
    await api(`/commands/${command.id}`, { method: 'DELETE' })
    await load()
    open.value = false
  } catch (error) {
    notice.failed(error)
  }
}
</script>

<template>
  <USlideover v-model:open="open" :title="command ? command.name : 'New command'" description="Agents can start it by name. They cannot change it or add arguments."
              :ui="{ content: 'max-w-lg', footer: 'justify-between' }">
    <template #body>
      <form id="command-form" class="space-y-4" @submit.prevent="save">
        <UFormField label="Name">
          <UInput v-model="name" required maxlength="80" placeholder="Run migrations" class="w-full" />
        </UFormField>
        <UFormField label="What it does" help="Agents read this to decide when to use it.">
          <UInput v-model="description" maxlength="500" class="w-full" />
        </UFormField>
        <UFormField label="Program and arguments" help="One per line, starting with the full path. No shell is involved, so $VAR and pipes do not work here.">
          <UTextarea v-model="argv" required :rows="4" autoresize spellcheck="false" placeholder="/usr/bin/psql&#10;-f&#10;/home/me/app/migrate.sql"
                     class="w-full" :ui="{ base: 'font-mono' }" />
        </UFormField>
        <div class="grid grid-cols-[1fr_8rem] gap-4">
          <UFormField label="Working directory" hint="Optional">
            <UInput v-model="cwd" class="w-full" />
          </UFormField>
          <UFormField label="Stop after (s)">
            <UInputNumber v-model="timeout" :min="1" :max="600" class="w-full" />
          </UFormField>
        </div>
        <UFormField label="Secrets as environment variables">
          <div class="space-y-2">
            <div v-for="(row, index) in env" :key="index" class="flex gap-2">
              <UInput v-model="row.name" placeholder="PGPASSWORD" aria-label="Variable name" class="w-2/5" :ui="{ base: 'font-mono' }" />
              <USelect v-model="row.source" :items="sources" placeholder="Choose a field" aria-label="Secret" class="grow" />
              <UButton icon="i-lucide-x" color="neutral" variant="ghost" aria-label="Remove variable" @click="env.splice(index, 1)" />
            </div>
            <UButton label="Add variable" icon="i-lucide-plus" size="xs" color="neutral" variant="ghost" @click="env.push({ name: '', source: '' })" />
            <UButton v-for="item in servers" :key="item.id" :label="`Add all of ${item.name}`" :icon="itemTypes[item.type].icon" size="xs"
                     color="neutral" variant="ghost" @click="addServer(item)" />
          </div>
        </UFormField>
        <UAlert color="warning" variant="subtle" title="Point to files your agents cannot edit"
                description="An agent that can change the script can also make it leak the secret." />
        <UAlert v-if="problem" color="error" variant="subtle" :title="problem" />
      </form>
    </template>
    <template #footer>
      <UButton v-if="command" label="Delete" color="error" variant="ghost" @click="remove" />
      <span v-else />
      <UButton type="submit" form="command-form" label="Save" :loading="busy" />
    </template>
  </USlideover>
</template>
