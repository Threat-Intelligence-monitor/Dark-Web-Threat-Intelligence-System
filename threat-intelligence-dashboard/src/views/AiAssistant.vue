<template>
  <section class="qa-page" aria-label="AI 情报问答" @keydown.esc="dismissDockedSources">
    <AiChatPanel :open="historyOpen" :floating="mobileHistory" left label="会话历史" @close="closeHistory">
      <AiConversationHistory ref="history" :active-id="conversationId" :sending="sending" :is-admin="isAdmin"
        @new="startConversation" @select="chooseConversation" @settings="showSettings" @close="closeHistory" />
    </AiChatPanel>

    <section class="qa-conversation" :class="{ 'qa-empty': !conversationId }" aria-label="对话">
      <header class="qa-toolbar">
        <button v-if="!historyOpen" ref="historyToggle" class="qa-tool-icon" type="button" title="展开会话侧栏"
          aria-label="展开会话侧栏" :aria-expanded="historyOpen" @click="showHistory"><el-icon><Expand /></el-icon></button>
        <button v-if="!historyOpen" class="qa-tool-icon" type="button" title="新建会话" aria-label="新建会话"
          :disabled="sending" @click="startConversation"><el-icon><EditPen /></el-icon></button>
        <h1 :title="title">{{ conversationId ? title || '当前会话' : '新对话' }}</h1>
        <button v-if="canInspect(readingRun)" class="qa-source-toggle" type="button" aria-label="来源与报告"
          :aria-expanded="evidenceOpen" @click="toggleSources">
          <el-icon><Collection /></el-icon><span>来源与报告</span>
        </button>
        <button v-if="!historyOpen && isAdmin" class="qa-tool-icon" type="button" title="模型设置" aria-label="模型设置"
          @click="showSettings"><el-icon><Setting /></el-icon></button>
      </header>

      <div v-if="conversationId" ref="thread" class="qa-thread" :aria-busy="loading" @scroll.passive="readPosition(true)">
        <div class="qa-transcript">
          <p v-if="loading" class="qa-muted" role="status">正在读取会话…</p>
          <article v-for="run in runs" :key="run.id" v-memo="[run, evidenceOpen && selectedId === run.id]"
            class="qa-turn" :data-run-id="run.id">
            <div class="qa-question" role="group" aria-label="我的提问">
              <p>{{ run.question }}</p>
              <div class="qa-byline"><span v-if="run.plan?.web_depth === 'deep'">深度检索</span>
                <time :datetime="run.created_at">{{ dateLabel(run.created_at) }}</time>
              </div>
            </div>
            <div class="qa-actor"><img src="/assets/xuanjian-mark.svg?v=8" alt=""><strong>玄鉴助手</strong>
              <time v-if="run.completed_at" :datetime="run.completed_at">{{ dateLabel(run.completed_at) }}</time>
            </div>
            <div class="qa-answer">
              <p v-if="planRange(run.plan)" class="qa-range">{{ planRange(run.plan) }}</p>
              <p v-if="pendingRun(run)" class="qa-pending" role="status"><el-icon class="is-loading"><Loading /></el-icon>{{ stageLabel(run) }}…
                <button v-if="run.plan?.web_depth === 'deep'" type="button" class="qa-link" @click="stopRun(run.id)">停止本轮</button>
              </p>
              <p v-else-if="run.status === 'cancelled'" class="qa-muted" role="status">本轮已停止</p>
              <template v-else-if="run.status === 'failed'">
                <p class="qa-error" role="alert">{{ run.error || '本轮处理失败' }}</p>
                <div v-if="reportRuns.has(run.prior_report?.run_id)" class="qa-prior-report">
                  <button type="button" class="qa-link" aria-haspopup="dialog"
                    @click="showSources(reportRuns.get(run.prior_report.run_id), $event.currentTarget, '', true)">查看上次报告</button>
                  <span><time :datetime="run.prior_report.completed_at">{{ dateLabel(run.prior_report.completed_at) || '完成时间未知' }}</time> · {{ run.prior_report.evidence_count }} 个来源</span>
                </div>
              </template>
              <div v-else class="qa-markdown" v-html="renderAnswer(run.answer, run.evidence)" @click="answerClick(run, $event)" />
              <button v-if="canInspect(run)" class="qa-turn-sources" type="button" aria-label="查看本轮来源与报告"
                :aria-expanded="evidenceOpen && selectedId === run.id" @click="showSources(run, $event.currentTarget)">
                <el-icon><Link /></el-icon>{{ run.evidence?.length ? run.evidence.length + ' 个来源' : '检索详情' }}
                <el-icon><ArrowRight /></el-icon>
              </button>
            </div>
          </article>
        </div>
      </div>

      <div class="qa-compose-area">
        <div class="qa-compose-inner">
          <div v-if="!conversationId" class="qa-welcome">
            <img src="/assets/xuanjian-mark.svg?v=8" alt=""><h2>想查什么情报？</h2>
          </div>
          <button v-if="conversationId && awayFromEnd" class="qa-to-bottom qa-tool-icon" type="button"
            aria-label="跳到最新消息" title="跳到最新消息" @click="goToLatest"><el-icon><Bottom /></el-icon></button>
          <form class="qa-input" @submit.prevent="submit">
            <textarea ref="prompt" v-model="draft" rows="1" maxlength="2000" enterkeyhint="send"
              :aria-label="conversationId ? '继续提问' : '输入问题'" placeholder="给玄鉴助手发送消息…" @keydown="keyDown" />
            <div class="qa-input-actions">
              <label v-if="nativeWebAvailable" class="qa-depth-option" :class="{ active: deepSearch }"
                :title="depthBudget">
                <input v-model="deepSearch" type="checkbox" :disabled="sending || loading || checkingStatus"
                  aria-label="深度检索" aria-describedby="qa-depth-budget">
                <el-icon><Compass /></el-icon>深度检索
              </label>
              <small v-if="nativeWebAvailable" id="qa-depth-budget" :class="{ 'qa-sr-only': !deepSearch }">{{ depthBudget }}</small>
              <button class="qa-send" type="submit" :disabled="!canSend" title="发送" aria-label="发送"><el-icon><Top /></el-icon></button>
            </div>
          </form>
          <p v-if="status && !status.model_configured" class="qa-muted" role="status">
            <button v-if="isAdmin" type="button" class="qa-link" @click="showSettings">配置模型 API</button><span v-else>请联系管理员配置模型 API。</span>
          </p>
          <p v-if="statusError" class="qa-error" role="alert">{{ statusError }} <button class="qa-link" @click="loadStatus">重试</button></p>
          <p v-if="error" class="qa-error" role="alert">{{ error }}
            <button v-if="conversationId && !runs.length" class="qa-link" @click="openConversation(conversationId)">重新读取会话</button>
          </p>
        </div>
      </div>
    </section>

    <AiChatPanel :open="evidenceOpen && !!selected" :floating="floatingSources" label="引用来源" @close="closeSources" @opened="locateCitation">
      <AiEvidencePanel ref="evidencePanel" :run="selected" @close="closeSources" @access-changed="reloadConversation" />
    </AiChatPanel>
    <AiSettings v-if="settingsOpen && isAdmin" @close="settingsOpen = false" @saved="loadStatus" />
  </section>
</template>

<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import AiChatPanel from '@/components/ai/AiChatPanel.vue'
import AiConversationHistory from '@/components/ai/AiConversationHistory.vue'
import AiEvidencePanel from '@/components/ai/AiEvidencePanel.vue'
import AiSettings from '@/components/ai/AiSettings.vue'
import { assistantRequest, pendingRun, useAiAssistant } from '@/composables/useAiAssistant'
import { useAuth } from '@/composables/useAuth'
import { dateLabel, isNativeWebProvider, renderAnswer, stageLabel } from '@/prototype/aiAssistantPresentation'
import '@/prototype/aiAssistant.css'

const route = useRoute()
const { isAdmin } = useAuth()
const { conversationId, title, runs, selectedId, selected, draft, deepSearch, error, sending, loading, pending, ask, stopRun, openConversation, navigate } = useAiAssistant()
const historyMedia = matchMedia('(max-width: 900px)')
const sourcesMedia = matchMedia('(max-width: 1199px)')
const mobileHistory = ref(historyMedia.matches)
const floatingSources = ref(sourcesMedia.matches)
const historyOpen = ref(!mobileHistory.value)
const evidenceOpen = ref(false)
const history = ref(null)
const historyToggle = ref(null)
const evidencePanel = ref(null)
const thread = ref(null)
const prompt = ref(null)
const readingId = ref('')
const awayFromEnd = ref(false)
const settingsOpen = ref(false)
const status = ref(null)
const checkingStatus = ref(false)
const statusError = ref('')
let sourceOpener
let citationToFocus = ''
let reportToOpen = ''
let statusRequest
const readingRun = computed(() => runs.value.find(run => run.id === readingId.value) || runs.value.at(-1))
const reportRuns = computed(() => new Map(runs.value.filter(run => run.status === 'succeeded' && run.evidence?.length).map(run => [run.id, run])))
const nativeWebAvailable = computed(() => status.value?.web_configured === true &&
  (status.value.deep_web_ready ?? status.value.native_web_ready ?? isNativeWebProvider(status.value.web_provider)))
const depthBudget = computed(() => {
  const current = status.value
  if (current?.native_web_budget) return current.native_web_budget
  return '按调查问题补查，模型与搜索服务按实际用量计费。'
})
const canSend = computed(() => Boolean(draft.value.trim() && status.value?.model_configured && !checkingStatus.value && !sending.value && !pending.value && !loading.value &&
  (!conversationId.value || runs.value.length)))

function canInspect(run) {
  return Boolean(run && (run.status === 'succeeded' || run.status === 'failed' || run.coverage?.length))
}
function planRange(plan) {
  if (!plan || !(plan.start_date || plan.end_date)) return ''
  return (plan.start_date || '不限起始日期') + ' 至 ' + (plan.end_date || '当前') + ' · 按' + (plan.time_basis === 'collected' ? '采集' : '披露') + '时间筛选'
}
function syncLayout() {
  if (mobileHistory.value !== historyMedia.matches) {
    mobileHistory.value = historyMedia.matches
    historyOpen.value = !mobileHistory.value
  }
  floatingSources.value = sourcesMedia.matches
}

watch(() => route.query.conversation, (id) => {
  const value = typeof id === 'string' ? id : ''
  if (value === conversationId.value) return
  evidenceOpen.value = false
  reportToOpen = citationToFocus = readingId.value = ''
  if (mobileHistory.value) historyOpen.value = false
  void openConversation(value)
}, { immediate: true })

watch(draft, async () => {
  await nextTick()
  if (prompt.value) {
    prompt.value.style.height = 'auto'
    prompt.value.style.height = Math.min(prompt.value.scrollHeight, 144) + 'px'
  }
})

function readPosition(followScroll = false) {
  const pane = thread.value
  if (!pane) return
  const gap = pane.scrollHeight - pane.scrollTop - pane.clientHeight
  awayFromEnd.value = gap > 90
  const turns = [...pane.querySelectorAll('.qa-turn')]
  if (!turns.length) return
  const bounds = pane.getBoundingClientRect()
  const anchor = bounds.top + Math.min(110, pane.clientHeight / 3)
  const active = (gap > 4 && turns.find(el => el.getBoundingClientRect().bottom > anchor)) || turns.at(-1)
  readingId.value = active.dataset.runId
  if (followScroll && evidenceOpen.value && !floatingSources.value && readingId.value !== selectedId.value) {
    const box = turns.find(el => el.dataset.runId === selectedId.value)?.getBoundingClientRect()
    if (box && (box.bottom <= bounds.top || box.top >= bounds.bottom)) {
      if (canInspect(readingRun.value)) selectedId.value = readingId.value
      else evidenceOpen.value = false
    }
  }
}

watch(thread, (pane, _, onCleanup) => {
  if (!pane) return
  const observer = new ResizeObserver(() => readPosition())
  observer.observe(pane)
  onCleanup(() => observer.disconnect())
})

function alignTurn(turn) {
  const pane = thread.value
  if (turn && pane?.contains(turn)) pane.scrollTop += turn.getBoundingClientRect().top - pane.getBoundingClientRect().top - 20
}
watch(() => [runs.value.length, runs.value.at(-1)?.status], async ([count, lastStatus], [oldCount]) => {
  const follow = count !== oldCount || !awayFromEnd.value
  await nextTick()
  const pane = thread.value
  if (!pane) return
  const last = pane.querySelector('.qa-turn:last-child')
  if (follow && last) {
    if (lastStatus === 'succeeded' || lastStatus === 'failed') {
      alignTurn(last)
    } else pane.scrollTop = pane.scrollHeight
  }
  readPosition()
})
function goToLatest() {
  const pane = thread.value
  pane?.scrollTo({ top: pane.scrollHeight, behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'instant' : 'smooth' })
}

async function loadStatus() {
  statusRequest?.abort()
  statusRequest = new AbortController()
  const { signal } = statusRequest
  checkingStatus.value = true
  statusError.value = ''
  try {
    const value = await assistantRequest('/status', { signal })
    if (!signal.aborted) {
      const previousProvider = status.value?.web_provider
      status.value = value
      if (!nativeWebAvailable.value || (previousProvider && value.web_provider !== previousProvider)) deepSearch.value = false
      return value
    }
  } catch (cause) { if (!signal.aborted) { status.value = null; statusError.value = cause.message } }
  finally { if (!signal.aborted) checkingStatus.value = false }
}

async function showHistory() {
  if (floatingSources.value) evidenceOpen.value = false
  historyOpen.value = true
  if (!mobileHistory.value) {
    await nextTick()
    history.value?.$el.querySelector('button')?.focus({ preventScroll: true })
  }
}
async function closeHistory() {
  if (!historyOpen.value) return
  historyOpen.value = false
  await nextTick()
  historyToggle.value?.focus({ preventScroll: true })
}
function chooseConversation(id) {
  if (mobileHistory.value) historyOpen.value = false
  if (id !== conversationId.value) void navigate(id)
}
async function startConversation() {
  if (sending.value) return
  evidenceOpen.value = false
  if (mobileHistory.value) historyOpen.value = false
  if (conversationId.value) await navigate('')
  else await openConversation('')
  await nextTick()
  prompt.value?.focus({ preventScroll: true })
}
function showSettings() {
  if (mobileHistory.value) historyOpen.value = false
  settingsOpen.value = true
}
async function submit() {
  const shownLimits = status.value
  if (!canSend.value) return
  if (deepSearch.value) {
    const question = draft.value
    const chat = conversationId.value
    const provider = status.value?.web_provider
    if (!await loadStatus() || question !== draft.value || chat !== conversationId.value) return
    if (!nativeWebAvailable.value || status.value.web_provider !== provider) {
      error.value = '公网检索设置已变更，本次深度提问尚未发送。'
      return
    }
    if (!deepSearch.value || !canSend.value) return
  }
  const lastId = runs.value.at(-1)?.id
  await ask(nativeWebAvailable.value, status.value?.web_provider, shownLimits)
  if (runs.value.at(-1)?.id !== lastId) {
    evidenceOpen.value = false
    void history.value?.refresh()
  }
  prompt.value?.focus({ preventScroll: true })
}
function keyDown(event) {
  if (event.key !== 'Enter' || event.shiftKey || event.isComposing || event.keyCode === 229) return
  event.preventDefault()
  void submit()
}
async function locateCitation() {
  if (!evidenceOpen.value || !evidencePanel.value) return
  if (reportToOpen) {
    const id = reportToOpen
    reportToOpen = ''
    if (id === selectedId.value) await evidencePanel.value.previewPriorReport(id)
    return
  }
  if (!citationToFocus) {
    evidencePanel.value.$el.querySelector('button')?.focus({ preventScroll: true })
    return
  }
  const id = citationToFocus
  citationToFocus = ''
  await evidencePanel.value.focusEvidence(id)
}
async function showSources(run, opener, citation = '', priorReport = false) {
  if (!canInspect(run)) return
  sourceOpener = opener
  citationToFocus = citation
  reportToOpen = priorReport ? run.id : ''
  selectedId.value = run.id
  if (mobileHistory.value) historyOpen.value = false
  const alreadyOpen = evidenceOpen.value
  evidenceOpen.value = true
  await nextTick()
  if (!evidenceOpen.value || selectedId.value !== run.id) return
  if (priorReport) alignTurn(thread.value?.querySelector(`[data-run-id="${CSS.escape(run.id)}"]`))
  if (!floatingSources.value || alreadyOpen) await locateCitation()
}
async function closeSources() {
  if (!evidenceOpen.value) return
  evidenceOpen.value = false
  reportToOpen = citationToFocus = ''
  const opener = sourceOpener
  await nextTick()
  if (!evidenceOpen.value && opener?.isConnected) {
    if (opener.closest('.qa-prior-report')) alignTurn(opener.closest('.qa-turn'))
    opener.focus({ preventScroll: true })
  }
}
function dismissDockedSources(event) {
  if (evidenceOpen.value && !floatingSources.value && !settingsOpen.value && !event.target.closest('[role="dialog"]')) {
    void closeSources()
  }
}
function toggleSources(event) {
  if (evidenceOpen.value) void closeSources()
  else void showSources(readingRun.value, event.currentTarget)
}
function answerClick(run, event) {
  const button = event.target.closest?.('[data-evidence]')
  const id = button?.dataset.evidence
  if (id && run.evidence?.some(item => item.id === id)) void showSources(run, button, id)
}
async function reloadConversation(reason) {
  const chat = conversationId.value
  evidenceOpen.value = false
  void history.value?.refresh()
  await openConversation(chat)
  if (chat === conversationId.value && !loading.value && !error.value) error.value = reason
}
onMounted(() => {
  void loadStatus()
  historyMedia.addEventListener('change', syncLayout)
  sourcesMedia.addEventListener('change', syncLayout)
  if (!mobileHistory.value && !conversationId.value) prompt.value?.focus({ preventScroll: true })
})
onBeforeUnmount(() => {
  statusRequest?.abort()
  historyMedia.removeEventListener('change', syncLayout)
  sourcesMedia.removeEventListener('change', syncLayout)
})
</script>
