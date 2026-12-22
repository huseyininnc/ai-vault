<script setup lang="ts">
const { status, enter } = useVault()
const creating = computed(() => status.value?.initialized === false)
const password = ref('')
const repeat = ref('')
const problem = ref('')
const busy = ref(false)

async function submit() {
  problem.value = ''
  if (creating.value && password.value.length < 12) {
    problem.value = 'Use at least 12 characters.'
    return
  }
  if (creating.value && password.value !== repeat.value) {
    problem.value = 'The two passwords are different.'
    return
  }
  busy.value = true
  try {
    await enter(creating.value ? '/setup' : '/unlock', password.value)
  } catch (error) {
    problem.value = errorText(error)
  } finally {
    password.value = repeat.value = ''
    busy.value = false
  }
}
</script>

<template>
  <main class="min-h-dvh grid md:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
    <section class="bg-safe-800 text-safe-50 px-8 py-10 md:p-14 flex flex-col justify-between gap-10">
      <p class="font-semibold">
        AI Vault
      </p>
      <p class="text-2xl md:text-3xl font-medium leading-snug max-w-sm">
        Agents ask. The vault signs in, pays and calls the API. They never see the secret.
      </p>
      <p class="text-sm text-safe-200 max-w-sm">
        Everything is encrypted on this computer.
      </p>
    </section>

    <form class="px-8 py-10 md:p-14 flex flex-col justify-center gap-5 w-full max-w-md" @submit.prevent="submit">
      <h1 class="text-xl font-semibold text-highlighted">
        {{ creating ? 'Create your master password' : 'Unlock' }}
      </h1>
      <p v-if="creating" class="text-muted text-sm">
        It encrypts the vault and is stored nowhere. If you forget it, the contents are lost.
      </p>
      <p v-else-if="status?.unlocked" class="text-muted text-sm">
        You are signed out. The vault is still open, so agents can keep working.
      </p>
      <p v-else class="text-muted text-sm">
        Agents cannot use anything until you unlock.
      </p>

      <UFormField label="Master password" :error="problem || undefined">
        <UInput v-model="password" type="password" size="lg" class="w-full" autofocus required
                :autocomplete="creating ? 'new-password' : 'current-password'" />
      </UFormField>
      <UFormField v-if="creating" label="Repeat it">
        <UInput v-model="repeat" type="password" size="lg" class="w-full" required autocomplete="new-password" />
      </UFormField>
      <UButton type="submit" size="lg" class="self-start" :loading="busy" :label="creating ? 'Create vault' : 'Unlock'" />
    </form>
  </main>
</template>
