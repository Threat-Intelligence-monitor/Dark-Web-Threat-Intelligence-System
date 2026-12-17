<template>
  <aside class="ai-history" aria-label="会话历史">
    <header class="ai-history-head">
      <div class="ai-history-brand">
        <img src="/assets/xuanjian-mark.svg?v=8" alt="">
        <strong>玄鉴助手</strong>
      </div>
      <button type="button" class="ai-history-fold" aria-label="收起会话侧栏" title="收起会话侧栏" @click="$emit('close')">
        <Fold aria-hidden="true" />
      </button>
    </header>
    <button type="button" class="ai-history-new" :disabled="sending" @click="$emit('new')">
      <EditPen aria-hidden="true" />新建会话
    </button>
    <nav class="ai-history-scroll" aria-label="历史会话" :aria-busy="loading">
      <p v-if="!items.length && loading" role="status">正在读取会话…</p>
      <p v-else-if="!items.length && !error">暂无历史会话</p>
      <section v-for="[label, entries] in groups" :key="label" class="ai-history-group" :aria-label="label">
        <h2>{{ label }}</h2>
        <button v-for="entry in entries" :key="entry.id" class="ai-history-row" type="button"
          :title="entry.title || '未命名会话'" :aria-current="entry.id === activeId ? 'page' : undefined"
          :disabled="sending" @click="$emit('select', entry.id)">
          <span>{{ entry.title || '未命名会话' }}</span>
        </button>
      </section>
      <div v-if="error" class="ai-history-error" role="alert">
        <span>{{ error }}</span>
        <button type="button" class="ai-history-more" @click="load(failedAppend)">重试</button>
      </div>
      <button v-else-if="more" type="button" class="ai-history-more" :disabled="loading" @click="load(true)">
        {{ loading ? '正在读取…' : '加载更早的会话' }}
      </button>
    </nav>
    <footer v-if="isAdmin" class="ai-history-footer">
      <button type="button" @click="$emit('settings')"><Setting aria-hidden="true" />模型设置</button>
    </footer>
  </aside>
</template>

<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { EditPen, Fold, Setting } from '@element-plus/icons-vue'
import { assistantRequest } from '@/composables/useAiAssistant'
import { formatShanghaiDate } from '@/composables/useShanghaiTime'

defineProps({ activeId: { type: String, default: '' }, sending: Boolean, isAdmin: Boolean })
defineEmits(['select', 'new', 'close', 'settings'])

const pageSize = 40
const dayMs = 86_400_000
const items = ref([])
const loading = ref(false)
const error = ref('')
const more = ref(false)
const failedAppend = ref(false)
const today = ref('')
let offset = 0
let request
let midnightTimer

function updateDay() {
  const now = Date.now()
  today.value = formatShanghaiDate(new Date(now).toISOString())
  const nextMidnight = Date.parse(today.value + 'T00:00:00+08:00') + dayMs
  midnightTimer = setTimeout(updateDay, Math.max(1, nextMidnight - now))
}

function groupLabel(day) {
  if (!day) return '时间未知'
  const ageDays = (Date.parse(today.value) - Date.parse(day)) / dayMs
  if (ageDays === 0) return '今天'
  if (ageDays === 1) return '昨天'
  if (ageDays < 0) return day
  return ageDays < 7 ? '近 7 天' : '更早'
}

const groups = computed(() => {
  const grouped = new Map()
  for (const item of items.value) {
    const label = groupLabel(formatShanghaiDate(item.updated_at) || formatShanghaiDate(item.created_at))
    if (!grouped.has(label)) grouped.set(label, [])
    grouped.get(label).push(item)
  }
  return [...grouped]
})

async function load(append) {
  if (append && (loading.value || !more.value)) return
  request?.abort()
  request = new AbortController()
  const { signal } = request
  const start = append ? offset : 0
  loading.value = true
  error.value = ''
  try {
    const result = await assistantRequest(`/conversations?limit=${pageSize}&offset=${start}`, { signal })
    if (signal.aborted) return
    if (!Array.isArray(result?.items)) throw new Error('会话列表格式无效')
    const merged = new Map((append ? items.value : []).map((item) => [item.id, item]))
    for (const item of result.items) merged.set(item.id, item)
    items.value = [...merged.values()]
    offset = start + result.items.length
    more.value = result.items.length === pageSize
  } catch (cause) {
    if (signal.aborted) return
    if ([401, 403, 404].includes(cause.status)) {
      items.value = []
      offset = 0
      more.value = false
    }
    failedAppend.value = append && more.value
    error.value = cause instanceof TypeError ? '无法连接到会话历史服务' : cause.message || '历史会话读取失败'
  } finally {
    if (!signal.aborted) loading.value = false
  }
}

const refresh = () => load(false)
defineExpose({ refresh })
onMounted(() => { updateDay(); void refresh() })
onBeforeUnmount(() => { request?.abort(); clearTimeout(midnightTimer) })
</script>

<style scoped>
.ai-history { display: flex; flex-direction: column; height: 100%; min-height: 0; min-width: 0; background: #f7f9fb; color: #22384b; }
button { font: inherit; color: inherit; cursor: pointer; }
button:disabled { opacity: .52; cursor: default; }
button:focus-visible { outline: 2px solid #3b79bd; outline-offset: -2px; }
.ai-history-head, .ai-history-brand, .ai-history-new, .ai-history-footer button, .ai-history-fold { display: flex; align-items: center; }
.ai-history-head { justify-content: space-between; flex: 0 0 auto; gap: 8px; padding: 17px 12px 12px 17px; }
.ai-history-brand { gap: 9px; white-space: nowrap; }
.ai-history-brand img { width: 29px; height: 29px; }
.ai-history-brand strong { font-size: 16px; letter-spacing: .02em; }
.ai-history svg { width: 17px; height: 17px; flex: 0 0 auto; }
.ai-history-fold { width: 30px; height: 30px; justify-content: center; border: 0; border-radius: 7px; background: transparent; color: #63788d; }
.ai-history-new { flex: 0 0 auto; justify-content: center; gap: 8px; margin: 4px 12px 12px; padding: 10px 13px; border: 1px solid #e0e5ec; border-radius: 999px; background: #fff; color: #274b74; box-shadow: 0 2px 6px rgba(35, 54, 76, .06); font-weight: 650; }
.ai-history-new:hover:not(:disabled) { background: #f4f8fd; border-color: #cbd9e9; }
.ai-history-scroll { flex: 1 1 auto; min-height: 0; overflow-y: auto; overscroll-behavior: contain; padding: 0 10px 14px; }
.ai-history-scroll > p, .ai-history-error { margin: 9px 8px; color: #546a7f; font-size: 13px; overflow-wrap: anywhere; }
.ai-history-group { margin: 2px 0 13px; }
.ai-history-group h2 { margin: 0; padding: 8px 9px 5px; color: #596e80; font: 500 12px/1.5 var(--font-body, sans-serif); }
.ai-history-row { display: block; width: 100%; min-width: 0; border: 0; border-radius: 7px; padding: 8px 9px; background: transparent; text-align: left; }
.ai-history-row > span { display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; line-height: 1.45; font-size: 14px; }
.ai-history-row:not([aria-current="page"]):hover:not(:disabled), .ai-history-fold:hover, .ai-history-footer button:hover { background: #eaf0f6; }
.ai-history-row[aria-current="page"] { background: #e5efff; color: #195fae; font-weight: 650; }
.ai-history-more { padding: 5px 8px; border: 0; border-radius: 5px; background: transparent; color: #456887; font-size: 13px; }
.ai-history-more:hover:not(:disabled) { text-decoration: underline; }
.ai-history-error { color: #954741; }
.ai-history-footer { flex: 0 0 auto; padding: 8px 10px; border-top: 1px solid #dbe4ee; }
.ai-history-footer button { gap: 9px; width: 100%; padding: 9px; border: 0; border-radius: 7px; background: transparent; text-align: left; font-size: 14px; }
</style>
