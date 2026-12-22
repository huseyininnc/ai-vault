<script setup lang="ts">
const { api } = useVault()
const notice = useNotice()
const old = ref('')
const next = ref('')
const repeat = ref('')
const problem = ref('')
const busy = ref(false)

async function change() {
  problem.value = ''
  if (next.value.length < 12) problem.value = 'Use at least 12 characters.'
  else if (next.value !== repeat.value) problem.value = 'The two new passwords are different.'
  if (problem.value) return
  busy.value = true
  try {
    await api('/password', { method: 'POST', body: { old: old.value, new: next.value } })
    old.value = next.value = repeat.value = ''
    notice.done('Master password changed')
  } catch (error) {
    problem.value = errorText(error)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <PagePanel title="Settings">
    <div class="max-w-md space-y-10">
      <form class="space-y-4" @submit.prevent="change">
        <h2 class="font-medium text-highlighted">
          Master password
        </h2>
        <UFormField label="Current password">
          <UInput v-model="old" type="password" required autocomplete="current-password" class="w-full" />
        </UFormField>
        <UFormField label="New password">
          <UInput v-model="next" type="password" required autocomplete="new-password" class="w-full" />
        </UFormField>
        <UFormField label="Repeat the new password">
          <UInput v-model="repeat" type="password" required autocomplete="new-password" class="w-full" />
        </UFormField>
        <UAlert v-if="problem" color="error" variant="subtle" :title="problem" />
        <UButton type="submit" label="Change password" :loading="busy" />
      </form>
      <section class="space-y-2">
        <h2 class="font-medium text-highlighted">
          Backup
        </h2>
        <p class="text-muted">
          This writes an encrypted copy. It opens with the master password you have at that moment.
        </p>
        <code class="font-mono text-sm">aivault backup ~/vault-backup.db</code>
      </section>
      <section class="space-y-2">
        <h2 class="font-medium text-highlighted">
          Appearance
        </h2>
        <UColorModeSelect />
      </section>
    </div>
  </PagePanel>
</template>
