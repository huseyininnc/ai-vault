<script setup lang="ts">
const { token, status, refreshStatus } = useVault()
await refreshStatus()
</script>

<template>
  <UApp :toaster="{ position: 'top-center' }">
    <NuxtLayout v-if="token && status?.unlocked">
      <NuxtPage />
    </NuxtLayout>
    <UnlockScreen v-else />
  </UApp>
</template>
