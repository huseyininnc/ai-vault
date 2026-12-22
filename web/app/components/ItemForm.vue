<script setup lang="ts">
const props = defineProps<{ item: Item | null }>()
const open = defineModel<boolean>('open', { required: true })
const { api } = useVault()
const { load } = useRecords()
const notice = useNotice()
const confirm = useConfirm()

const type = ref<ItemType>('api_token')
const name = ref('')
const values = ref<Record<string, string>>({})
const origins = ref<string[]>([])
const bodyPaths = ref<string[]>([])
const headers = ref<{ name: string, value: string }[]>([])
const revealed = ref<Record<string, string> | null>(null)
const problem = ref('')
const busy = ref(false)

const spec = computed(() => itemTypes[type.value])
const headerRows = (source: Record<string, string>) => Object.entries(source).map(([n, value]) => ({ name: n, value }))

watch(open, (isOpen) => {
  revealed.value = null
  values.value = {}
  problem.value = ''
  if (!isOpen) return
  type.value = props.item?.type ?? 'api_token'
  name.value = props.item?.name ?? ''
  origins.value = [...(props.item?.origins ?? [])]
  bodyPaths.value = [...(props.item?.body_paths ?? [])]
  headers.value = headerRows(props.item?.headers ?? itemTypes.api_token.headers ?? {})
}, { immediate: true })

function changeType(next: ItemType) {
  type.value = next
  values.value = Object.fromEntries(itemTypes[next].fields.filter(f => f.initial).map(f => [f.name, f.initial!]))
  origins.value = []
  bodyPaths.value = []
  headers.value = headerRows(itemTypes[next].headers ?? {})
}

function usePreset(preset: typeof presets[number]) {
  name.value ||= preset.label
  origins.value = [preset.origin]
  headers.value = headerRows(preset.headers)
}

function cleaned(field: FieldSpec) {
  const value = values.value[field.name] ?? ''
  if (field.name === 'number') return value.replace(/[\s-]/g, '')
  // Keys need their final line break; pasted tokens often carry one by accident.
  if (field.long) return value
  return field.name === 'password' || field.name === 'passphrase' ? value : value.trim()
}

async function save() {
  busy.value = true
  problem.value = ''
  const fields = Object.fromEntries(spec.value.fields.map(f => [f.name, cleaned(f)] as const).filter(([, v]) => v))
  const body = {
    name: name.value,
    type: type.value,
    fields,
    origins: spec.value.http ? origins.value : [],
    headers: Object.fromEntries(headers.value.filter(h => h.name.trim()).map(h => [h.name.trim(), h.value])),
    body_paths: spec.value.body ? bodyPaths.value : []
  }
  try {
    await api(props.item ? `/items/${props.item.id}` : '/items', { method: props.item ? 'PUT' : 'POST', body })
    await load()
    open.value = false
    notice.done(`${name.value} saved`)
  } catch (error) {
    problem.value = errorText(error)
  } finally {
    busy.value = false
  }
}

async function reveal() {
  try {
    revealed.value = await api<Record<string, string>>(`/items/${props.item!.id}/secret`)
  } catch (error) {
    notice.failed(error)
  }
}

async function copy(value: string) {
  try {
    await copySecret(value)
    notice.done('Copied. The clipboard is cleared in 30 seconds.')
  } catch (error) {
    notice.failed(error)
  }
}

async function remove() {
  const item = props.item!
  if (!await confirm(`Delete ${item.name}?`, 'The secret is erased and agents lose access. This cannot be undone.')) return
  try {
    await api(`/items/${item.id}`, { method: 'DELETE' })
    await load()
    open.value = false
  } catch (error) {
    notice.failed(error)
  }
}
</script>

<template>
  <USlideover v-model:open="open" :title="item ? item.name : 'New credential'"
              :description="item ? itemTypes[item.type].label : 'Values are encrypted before they are saved.'"
              :ui="{ content: 'max-w-lg', footer: 'justify-between' }">
    <template #body>
      <form id="item-form" class="space-y-8" @submit.prevent="save">
        <div class="space-y-4">
          <UFormField v-if="!item" label="Type">
            <USelectMenu :model-value="type" :items="typeMenu" value-key="value" :icon="spec.icon" class="w-full" @update:model-value="next => next && changeType(next)" />
          </UFormField>
          <div v-if="!item && type === 'api_token'" class="flex flex-wrap items-center gap-2">
            <span class="text-sm text-muted">Fill in for</span>
            <UButton v-for="preset in presets" :key="preset.label" :label="preset.label" size="xs" color="neutral" variant="outline"
                     @click="usePreset(preset)" />
          </div>
          <UFormField label="Name" help="Agents see this name.">
            <UInput v-model="name" required maxlength="80" class="w-full" />
          </UFormField>
          <UFormField v-for="field in spec.fields" :key="field.name" :label="field.label"
                      :hint="item?.fields.includes(field.name) ? 'Saved. Leave empty to keep it.' : undefined">
            <UTextarea v-if="field.long" v-model="values[field.name]" :rows="5" class="w-full" :ui="{ base: 'font-mono' }"
                       autocomplete="off" spellcheck="false" />
            <UInput v-else v-model="values[field.name]" :type="field.open ? 'text' : 'password'" :placeholder="field.placeholder"
                    class="w-full" autocomplete="new-password" spellcheck="false" />
          </UFormField>
        </div>

        <div v-if="item" class="border-t border-default pt-5">
          <UButton v-if="!revealed" label="Show saved values" icon="i-lucide-eye" color="neutral" variant="outline" @click="reveal" />
          <dl v-else class="space-y-3">
            <div v-for="(value, key) in revealed" :key="key">
              <dt class="text-sm text-muted">
                {{ spec.fields.find(f => f.name === key)?.label ?? key }}
              </dt>
              <dd class="flex items-start gap-2">
                <code class="font-mono text-sm break-all whitespace-pre-wrap grow">{{ value }}</code>
                <UButton icon="i-lucide-copy" size="xs" color="neutral" variant="ghost" :aria-label="`Copy ${key}`" @click="copy(value)" />
              </dd>
            </div>
          </dl>
        </div>

        <fieldset v-if="spec.http" class="border-t border-default pt-5 space-y-4">
          <h3 class="font-medium text-highlighted">
            Where agents may use it
          </h3>
          <UFormField label="Allowed hosts" help="The vault sends this secret nowhere else. Press Enter after each one. *.example.com covers subdomains.">
            <UInputTags v-model="origins" add-on-blur add-on-paste placeholder="api.example.com" class="w-full" />
          </UFormField>
          <UFormField v-if="spec.body" label="Paths where it may go in the request body"
                      help="Only list login or payment paths. A path that saves public content could expose the value.">
            <UInputTags v-model="bodyPaths" add-on-blur placeholder="/login" class="w-full" />
          </UFormField>
          <UFormField label="Headers the vault adds" help="Field names go in braces, such as {token} or {password}.">
            <div class="space-y-2">
              <div v-for="(header, index) in headers" :key="index" class="flex gap-2">
                <UInput v-model="header.name" placeholder="Authorization" aria-label="Header name" class="w-2/5" />
                <UInput v-model="header.value" placeholder="Bearer {token}" aria-label="Header value" class="grow" :ui="{ base: 'font-mono' }" />
                <UButton icon="i-lucide-x" color="neutral" variant="ghost" aria-label="Remove header" @click="headers.splice(index, 1)" />
              </div>
              <UButton label="Add header" icon="i-lucide-plus" size="xs" color="neutral" variant="ghost" @click="headers.push({ name: '', value: '' })" />
            </div>
          </UFormField>
        </fieldset>
        <p v-else-if="spec.server" class="border-t border-default pt-5 text-sm text-muted">
          Agents you allow can find this by name or address. They see the address and user;
          passwords and keys stay hidden. To let them use it, pass it to a command you write on the Commands page.
        </p>
        <p v-else class="border-t border-default pt-5 text-sm text-muted">
          Agents cannot send this over HTTP. To let them use it, pass it to a command you write on the Commands page.
        </p>
        <UAlert v-if="problem" color="error" variant="subtle" :title="problem" />
      </form>
    </template>
    <template #footer>
      <UButton v-if="item" label="Delete" color="error" variant="ghost" @click="remove" />
      <span v-else />
      <UButton type="submit" form="item-form" label="Save" :loading="busy" />
    </template>
  </USlideover>
</template>
