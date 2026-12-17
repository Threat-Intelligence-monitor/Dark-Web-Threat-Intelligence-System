<template>
  <div class="sm-page">
    <header class="sm-heading">
      <h1>Telegram 监测</h1>
      <RouterLink v-if="isAdmin" :to="{ name: 'TelegramAccess' }">管理频道</RouterLink>
    </header>
    <TelegramPanel />
  </div>
</template>

<script setup>
import { computed, defineAsyncComponent } from 'vue'
import { isCurrentUserAdmin } from '@/composables/useAuth'

const TelegramPanel = defineAsyncComponent(() => import('@/components/social/TelegramPanel.vue'))
const isAdmin = computed(isCurrentUserAdmin)
</script>

<style scoped>
.sm-page { display: grid; gap: 12px; min-width: 0; color: var(--fg); }
.sm-heading { display: flex; align-items: center; justify-content: space-between; gap: 16px; }
.sm-heading h1 { margin: 2px 0 3px; font-size: 23px; line-height: 1.25; }
.sm-heading a { color: var(--accent); font-size: 14px; text-decoration: none; }
.sm-heading a:hover { text-decoration: underline; }
</style>
