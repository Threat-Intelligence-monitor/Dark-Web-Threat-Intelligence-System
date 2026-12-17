<template>
  <el-drawer v-if="floating" :model-value="open" :title="label" :with-header="false" :direction="left ? 'ltr' : 'rtl'"
    :size="left ? 'min(84vw, 285px)' : 'min(94vw, 420px)'" class="qa-sheet" append-to-body destroy-on-close
    @update:model-value="value => { if (!value) $emit('close') }" @opened="$emit('opened')">
    <slot v-if="open" />
  </el-drawer>
  <div v-else-if="open" :class="left ? 'qa-history-pane' : 'qa-evidence-pane'">
    <slot />
  </div>
</template>

<script setup>
defineProps({ open: Boolean, floating: Boolean, left: Boolean, label: { type: String, required: true } })
defineEmits(['close', 'opened'])
</script>
