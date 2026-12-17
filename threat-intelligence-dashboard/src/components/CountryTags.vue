<template>
  <span v-if="countries.length" class="country-tags" :aria-label="basis === 'source' ? '来源结构化地区' : '原文提及的国家或地区'">
    <span class="country-basis">{{ basis === 'source' ? '来源标注' : '提及' }}</span>
    <span v-for="country in countries" :key="country.code" class="country-tag" :title="provenance(country)">
      <span>{{ country.name }}</span>
    </span>
  </span>
  <span v-else-if="showUnknown" class="country-unknown" title="原文与已完成 OCR 中没有明确国家/地区提及，未据语言推断所在地。">地区未标注</span>
</template>

<script setup>
const props = defineProps({ countries: { type: Array, default: () => [] }, showUnknown: { type: Boolean, default: false }, basis: { type: String, default: 'mention' } })
function provenance(country) {
  if (props.basis === 'source') return '来源中的结构化地区标注；需结合原始证据核对，不代表分析员已经确认受害地区。'
  const mentions = (country.mentions || []).map(item => `${item.field === 'telegram_ocr_text' ? '图片文字' : '正文'}提及 ${item.value}`).join('；')
  return `${mentions}。仅表示文字提及，不代表频道所在地或已确认受害地区。`
}
</script>

<style scoped>
.country-tags { display:inline-flex; align-items:center; flex-wrap:wrap; gap:10px; }.country-basis { color:#94a0ad; font-size:14px; }.country-tag { display:inline-flex; align-items:center; color:#64788e; font-size:14px; line-height:22px; white-space:nowrap; }.country-unknown { color:#8b98a6; font-size:14px; white-space:nowrap; }
</style>
