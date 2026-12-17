import { computed, onBeforeUnmount, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'

export async function assistantRequest(path, { body, method, signal } = {}) {
  const response = await fetch('/api/ai-assistant' + path, {
    method: method || (body === undefined ? 'GET' : 'POST'),
    headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
    cache: 'no-store',
    signal,
  })
  const result = await response.json().catch(() => null)
  if (!response.ok) {
    const detail = result?.detail
    const message = Array.isArray(detail) ? detail.map((item) => item.msg).join('；') : detail
    const error = new Error(typeof message === 'string' && message || `请求失败（HTTP ${response.status}）`)
    error.status = response.status
    throw error
  }
  if (result === null) throw new Error('服务返回的数据格式无效')
  return result
}

function requestId() {
  if (crypto.randomUUID) return crypto.randomUUID()
  // crypto.randomUUID is unavailable on HTTP deployments outside localhost.
  const bytes = crypto.getRandomValues(new Uint8Array(16))
  bytes[6] = (bytes[6] & 15) | 64
  bytes[8] = (bytes[8] & 63) | 128
  const hex = [...bytes].map((n) => n.toString(16).padStart(2, '0')).join('')
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join('-')
}

export const pendingRun = (run) => ['queued', 'running'].includes(run?.status)

export function useAiAssistant() {
  const route = useRoute()
  const router = useRouter()
  const conversationId = ref('')
  const title = ref('')
  const runs = ref([])
  const selectedId = ref('')
  const draft = ref('')
  const deepSearch = ref(false)
  const error = ref('')
  const sending = ref(false)
  const loading = ref(false)
  const selected = computed(() => runs.value.find((run) => run.id === selectedId.value))
  const pending = computed(() => runs.value.some(pendingRun))
  let controller = new AbortController()
  let pollTimer
  let previousAttempt

  function reset(id = '') {
    clearTimeout(pollTimer)
    controller.abort()
    controller = new AbortController()
    conversationId.value = id
    title.value = ''
    runs.value = []
    selectedId.value = ''
    draft.value = ''
    deepSearch.value = false
    sending.value = false
    loading.value = false
    error.value = ''
    previousAttempt = null
  }

  async function poll(id, signal) {
    try {
      const run = await assistantRequest('/runs/' + encodeURIComponent(id), { signal })
      if (signal.aborted) return
      if (pendingRun(run) && runs.value.some(item => item.id === id && !pendingRun(item))) return
      runs.value = runs.value.map((item) => item.id === id ? run : item)
      error.value = ''
      if (pendingRun(run)) pollTimer = setTimeout(() => poll(id, signal), 1200)
    } catch (cause) {
      if (signal.aborted) return
      error.value = cause.message
      if ([401, 403, 404].includes(cause.status)) {
        // Access checks apply to the entire conversation, including past answers.
        runs.value = []
        selectedId.value = ''
        title.value = ''
      } else {
        pollTimer = setTimeout(() => poll(id, signal), 4000)
      }
    }
  }

  async function openConversation(id) {
    reset(id)
    if (!id) return
    loading.value = true
    const { signal } = controller
    try {
      const conversation = await assistantRequest('/conversations/' + encodeURIComponent(id), { signal })
      if (signal.aborted) return
      title.value = conversation.title
      runs.value = conversation.runs
      selectedId.value = runs.value.at(-1)?.id || ''
      const active = runs.value.findLast(pendingRun)
      if (active) void poll(active.id, signal)
    } catch (cause) {
      if (!signal.aborted) error.value = cause.message
    } finally {
      if (!signal.aborted) loading.value = false
    }
  }

  function navigate(id) {
    const query = { ...route.query }
    if (id) query.conversation = id
    else delete query.conversation
    return router.push({ path: '/ai-assistant', query })
  }

  async function stopRun(id) {
    const { signal } = controller
    try {
      const run = await assistantRequest('/runs/' + encodeURIComponent(id) + '/cancel', { body: {}, signal })
      if (!signal.aborted) {
        runs.value = runs.value.map(item => item.id === id ? run : item)
        error.value = ''
      }
    } catch (cause) { if (!signal.aborted) error.value = cause.message }
  }

  async function ask(nativeWebAvailable = false, provider, limits) {
    const question = draft.value.trim()
    if (!question || sending.value || loading.value || pending.value) return
    sending.value = true
    error.value = ''
    const { signal } = controller
    const current = conversationId.value
    const webDepth = nativeWebAvailable && deepSearch.value ? 'deep' : 'standard'
    const webProvider = webDepth === 'deep' ? provider : undefined
    if (previousAttempt?.question !== question || previousAttempt?.conversation_id !== current ||
        previousAttempt?.web_depth !== webDepth || previousAttempt?.web_provider !== webProvider) {
      previousAttempt = { question, conversation_id: current, web_depth: webDepth, web_provider: webProvider, request_id: requestId() }
    }
    const body = { ...previousAttempt }
    if (webDepth === 'deep') {
      body.deep_search_query_limit = limits?.deep_search_query_limit
      body.deep_search_document_limit = limits?.deep_search_document_limit
    }
    if (!current) delete body.conversation_id
    try {
      const result = await assistantRequest('/ask', { body, signal })
      if (signal.aborted) return
      previousAttempt = null
      deepSearch.value = false
      conversationId.value = result.conversation_id
      if (!title.value) title.value = question
      runs.value.push({ id: result.run_id, question, status: 'queued', stage: 'queued', plan: { web_depth: webDepth }, evidence: [], coverage: [] })
      selectedId.value = result.run_id
      if (draft.value.trim() === question) draft.value = ''
      if (!current) await navigate(result.conversation_id)
      if (!signal.aborted) void poll(result.run_id, signal)
    } catch (cause) {
      if (!signal.aborted) error.value = cause.message
    } finally {
      if (!signal.aborted) sending.value = false
    }
  }

  onBeforeUnmount(() => { controller.abort(); clearTimeout(pollTimer) })
  return { conversationId, title, runs, selectedId, selected, draft, deepSearch, error, sending, loading, pending, ask, stopRun, openConversation, navigate }
}
