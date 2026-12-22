<script setup lang="ts">
const props = defineProps<{ name: string, token: string, program: string }>()
const open = defineModel<boolean>('open', { required: true })
const notice = useNotice()

const snippets = computed(() => [
  { label: 'Claude Code', text: `claude mcp add aivault -e AIVAULT_TOKEN=${props.token} -- ${props.program} mcp` },
  {
    label: 'Other MCP clients',
    text: JSON.stringify({ mcpServers: { aivault: { command: props.program, args: ['mcp'], env: { AIVAULT_TOKEN: props.token } } } }, null, 2)
  }
])

async function copy(text: string) {
  try {
    await copySecret(text)
    notice.done('Copied. The clipboard is cleared in 30 seconds.')
  } catch (error) {
    notice.failed(error)
  }
}
</script>

<template>
  <UModal v-model:open="open" :title="`Connect ${name}`" description="The token is shown only once. You can replace it later." :dismissible="false"
          :ui="{ content: 'max-w-2xl', footer: 'justify-end' }">
    <template #body>
      <div class="space-y-5">
        <div v-for="snippet in snippets" :key="snippet.label">
          <div class="flex items-center justify-between mb-1">
            <h3 class="font-medium text-highlighted">
              {{ snippet.label }}
            </h3>
            <UButton label="Copy" icon="i-lucide-copy" size="xs" color="neutral" variant="outline" @click="copy(snippet.text)" />
          </div>
          <pre class="bg-muted border border-default rounded-md p-3 text-sm font-mono whitespace-pre-wrap break-all">{{ snippet.text }}</pre>
        </div>
      </div>
    </template>
    <template #footer="{ close }">
      <UButton label="I saved it" @click="close" />
    </template>
  </UModal>
</template>
