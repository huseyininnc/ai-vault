<script setup lang="ts">
import type { NavigationMenuItem } from '@nuxt/ui'

const { api, leave } = useVault()
const approvals = useApprovals()
const notice = useNotice()

const links = computed<NavigationMenuItem[]>(() => [
  { label: 'Credentials', icon: 'i-lucide-key-round', to: '/' },
  { label: 'Commands', icon: 'i-lucide-terminal', to: '/commands' },
  { label: 'Agents', icon: 'i-lucide-bot', to: '/agents' },
  {
    label: 'Approvals',
    icon: 'i-lucide-hand',
    to: '/approvals',
    badge: approvals.value.length ? { label: String(approvals.value.length), color: 'warning', variant: 'solid' } : undefined
  },
  { label: 'History', icon: 'i-lucide-scroll-text', to: '/history' },
  { label: 'Settings', icon: 'i-lucide-settings', to: '/settings' }
])

useHead({ title: () => approvals.value.length ? `(${approvals.value.length}) AI Vault` : 'AI Vault' })

let timer: ReturnType<typeof setTimeout> | undefined
let active = true
async function poll() {
  try {
    approvals.value = await api<Approval[]>('/approvals', { background: true })
  } catch (error) {
    // A 401 already returned the user to the unlock screen; keep trying through a server restart.
    console.warn('Could not check approvals:', errorText(error))
  }
  if (active) timer = setTimeout(poll, 2000)
}
onMounted(poll)
onUnmounted(() => {
  active = false
  clearTimeout(timer)
})

const lock = () => leave('/lock').catch(notice.failed)
const signOut = () => leave('/signout').catch(notice.failed)
</script>

<template>
  <UDashboardGroup storage="local">
    <UDashboardSidebar collapsible :default-size="18">
      <template #header="{ collapsed }">
        <span class="font-semibold text-highlighted">{{ collapsed ? 'AV' : 'AI Vault' }}</span>
      </template>
      <template #default="{ collapsed }">
        <UNavigationMenu :items="links" :collapsed="collapsed" orientation="vertical" />
      </template>
      <template #footer="{ collapsed }">
        <div class="flex flex-col gap-1 w-full">
          <UButton icon="i-lucide-log-out" :label="collapsed ? undefined : 'Sign out'" color="neutral" variant="ghost" block
                   class="justify-start" aria-label="Sign out" @click="signOut" />
          <UButton icon="i-lucide-lock" :label="collapsed ? undefined : 'Lock vault'" color="neutral" variant="outline" block
                   class="justify-start" aria-label="Lock vault" @click="lock" />
        </div>
      </template>
    </UDashboardSidebar>
    <slot />
  </UDashboardGroup>
</template>
