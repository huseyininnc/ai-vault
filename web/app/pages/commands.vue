<script setup lang="ts">
const { commands, load } = useRecords()
const notice = useNotice()
const open = ref(false)
const editing = ref<Command | null>(null)
const loading = ref(true)

onMounted(() => load().catch(notice.failed).finally(() => loading.value = false))

function edit(command: Command | null) {
  editing.value = command
  open.value = true
}
</script>

<template>
  <PagePanel title="Commands">
    <template #actions>
      <UButton label="Add command" icon="i-lucide-plus" @click="edit(null)" />
    </template>
    <p class="text-muted max-w-prose">
      For secrets that do not travel over HTTP, such as database passwords. You write the command, agents run it by name,
      and secrets are removed from the output.
    </p>
    <ul v-if="commands.length" class="divide-y divide-default border-y border-default">
      <li v-for="command in commands" :key="command.id">
        <button type="button" class="w-full text-left py-3 px-2 hover:bg-elevated/50" @click="edit(command)">
          <span class="font-medium text-highlighted">{{ command.name }}</span>
          <span v-if="command.description" class="text-muted"> {{ command.description }}</span>
          <code class="block font-mono text-sm text-muted truncate">{{ command.argv.join(' ') }}</code>
        </button>
      </li>
    </ul>
    <p v-else-if="!loading">
      No commands yet.
    </p>
    <CommandForm v-model:open="open" :command="editing" />
  </PagePanel>
</template>
