<script setup lang="ts">
const { api } = useVault()
const approvals = useApprovals()
const notice = useNotice()

async function decide(approval: Approval, approve: boolean) {
  try {
    await api(`/approvals/${approval.id}`, { method: 'POST', body: { approve } })
    approvals.value = approvals.value.filter(a => a.id !== approval.id)
  } catch (error) {
    notice.failed(error)
  }
}
</script>

<template>
  <PagePanel title="Approvals">
    <p v-if="!approvals.length" class="text-muted">
      No agent is waiting. Requests show up here by themselves and expire after two minutes.
    </p>
    <article v-for="approval in approvals" :key="approval.id" class="border border-default rounded-md p-4 space-y-3 max-w-3xl">
      <h2 class="text-highlighted">
        <strong class="font-semibold">{{ approval.agent }}</strong> wants to use
        <strong class="font-semibold">{{ approval.target }}</strong>
        <span class="text-muted"> at {{ new Date(approval.created * 1000).toLocaleTimeString() }}</span>
      </h2>
      <pre class="bg-muted rounded-md p-3 text-sm font-mono whitespace-pre-wrap break-all max-h-80 overflow-auto">{{ approval.detail }}</pre>
      <div class="flex gap-2">
        <UButton label="Allow once" @click="decide(approval, true)" />
        <UButton label="Deny" color="neutral" variant="outline" @click="decide(approval, false)" />
      </div>
    </article>
  </PagePanel>
</template>
