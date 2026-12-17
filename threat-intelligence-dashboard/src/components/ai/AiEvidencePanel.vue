<template>
  <aside class="qa-aside" aria-label="引用来源" @keydown.esc.stop="closePanel">
    <header class="evidence-head">
      <div class="evidence-heading">
        <h2>引用来源</h2>
        <button type="button" class="evidence-close" aria-label="关闭引用来源" title="关闭引用来源" @click="closePanel">
          <el-icon aria-hidden="true"><Close /></el-icon>
        </button>
      </div>
      <p v-if="run?.question" class="evidence-question" :title="run.question">本轮提问 · {{ run.question }}</p>
      <div class="qa-tabs" role="group" aria-label="筛选引用来源">
        <button v-for="tab in tabs" :key="tab.key" type="button" :aria-pressed="filter === tab.key"
          @click="setFilter(tab.key)">{{ tab.label }} <span class="num">{{ tab.count }}</span></button>
      </div>
    </header>
    <div ref="scroller" class="evidence-scroll">
      <p v-if="!items.length" class="evidence-empty">{{ emptyLabel }}</p>
      <p v-if="run?.plan?.continuation" class="qa-coverage">新增 {{ run.plan.continuation.added }} 条 · 更新 {{ run.plan.continuation.updated }} 条 · 沿用 {{ run.plan.continuation.retained }} 条</p>
      <details v-if="run?.investigation?.objectives?.length" class="qa-coverage">
        <summary>调查问题与依据</summary>
        <p v-if="run.plan?.subject_status === 'unidentified'">原始线索未点名机构<span v-if="run.plan.candidate_subject"> · 待核对 {{ run.plan.candidate_subject }}</span></p>
        <ul><li v-for="obj in run.investigation.objectives" :key="obj.id">
          <strong>{{ obj.label }}</strong>
          <span v-if="!obj.evidence_ids.length"> · 暂无对应依据</span>
          <template v-else> · {{ obj.origin_count }} 个去重出处
            <button v-for="id in obj.evidence_ids" :key="id" class="evidence-link" type="button" @click="focusEvidence(id)">{{ id }}</button>
          </template>
        </li></ul>
      </details>
      <details v-if="run?.investigation?.timeline?.length" class="qa-coverage">
        <summary>原文时间线 · {{ run.investigation.timeline.length }} 条</summary>
        <ul><li v-for="point in run.investigation.timeline" :key="point.evidence_id + point.date + point.text">
          <strong>{{ point.date }} · {{ point.kind }}</strong>
          <p>{{ point.text }}</p>
          <a :href="passageUrl(evidence.find(e => e.id === point.evidence_id), point.page)" target="_blank" rel="noopener noreferrer">{{ point.evidence_id }}{{ point.page ? ' · 第 ' + point.page + ' 页' : '' }}</a>
        </li></ul>
      </details>
      <article v-for="item in items" :id="anchor(item.id)" :key="item.id" tabindex="-1" class="qa-source-row">
        <div class="qa-source-meta">
          <span class="qa-key">{{ item.id }}</span>
          <span class="evidence-source" :title="item.sourceName">{{ item.sourceName }}</span>
          <span class="evidence-date">{{ item.published ? '披露 ' + item.published : '披露时间未知' }}</span>
        </div>
        <h3>
          <a v-if="item.href" :href="item.href" target="_blank" rel="noopener noreferrer"
            :aria-label="(item.href === item.detailHref ? '查看记录 ' : '查看原文 ') + item.title">{{ item.title }}</a>
          <template v-else>{{ item.title }}</template>
        </h3>
        <p v-if="item.displayExcerpt" class="evidence-excerpt">
          <span :id="anchor(item.id) + '-summary'">{{ expanded.has(item.id) ? item.displayExcerpt : item.shortExcerpt }}</span>
          <button v-if="item.shortExcerpt !== item.displayExcerpt" type="button" class="evidence-link"
            :aria-expanded="expanded.has(item.id)" :aria-controls="anchor(item.id) + '-summary'"
            @click="toggleExcerpt(item.id)">{{ expanded.has(item.id) ? '收起' : '展开摘要' }}</button>
        </p>
        <div v-if="item.verification || item.collected" class="evidence-context">
          <span v-if="item.continuation_state">{{ {retained:'沿用', added:'新增', updated:'更新'}[item.continuation_state] }}</span>
          <span v-if="item.verification">{{ item.verification }}</span>
          <span v-if="item.collected">采集 {{ item.collected }}</span>
        </div>
        <details v-if="item.passages?.length" class="qa-coverage">
          <summary>原文摘录 · {{ item.passages.length }} 段</summary>
          <ul><li v-for="(passage, i) in item.passages" :key="i">
            <a :href="passageUrl(item, passage.page)" target="_blank" rel="noopener noreferrer">{{ passage.page ? '第 ' + passage.page + ' 页' : passage.section || '查看原文' }}</a>
            <p>{{ passage.text }}</p>
          </li></ul>
        </details>
        <div v-if="item.alternateHref || item.same_origin_as || item.origin_note || item.originHref || item.text_overlap_with" class="evidence-related">
          <a v-if="item.alternateHref" :href="item.alternateHref" target="_blank" rel="noopener noreferrer">
            {{ item.alternateHref === item.detailHref ? '查看记录' : '查看原文' }}
          </a>
          <button v-if="item.same_origin_as" class="evidence-link" type="button" @click="focusEvidence(item.same_origin_as)">同源引用 {{ item.same_origin_as }}</button>
          <span v-else-if="item.origin_note">{{ item.origin_note }}</span>
          <button v-if="item.text_overlap_with && evidence.some(e => e.id === item.text_overlap_with)" type="button" class="evidence-link" @click="focusEvidence(item.text_overlap_with)">摘录高度重合 {{ item.text_overlap_with }}</button>
          <a v-if="item.originHref" :href="item.originHref" target="_blank" rel="noopener noreferrer">同源出处</a>
        </div>
      </article>
      <details v-if="run?.coverage?.length" :key="run.id" class="qa-coverage" :open="incomplete || hasResearchSteps">
        <summary>检索覆盖情况<span v-if="incomplete"> · 部分来源未完整覆盖</span></summary>
        <ul><li v-for="item in run.coverage" :key="item.source"><strong>{{ item.label || sourceLabel(item.source) }}</strong>
          {{ coverageLabel(item.status) }}<span v-if="item.count != null"> · {{ item.count }} 条</span>
          <small v-if="item.note">{{ item.note }}</small>
          <template v-if="item.source === 'web' && item.research_steps?.length">
            <ol class="qa-research-steps">
              <li v-for="(step, index) in item.research_steps" :key="index">
                <strong>{{ step.label }}</strong> · {{ coverageLabel(step.status) }}
                <small>{{ stepMetrics(step) }}</small>
                <small v-if="step.note && step.note !== item.note">{{ step.note }}</small>
              </li>
            </ol>
            <small v-if="Number.isInteger(item.distinct_domains) && item.distinct_domains >= 0">候选网页涉及 {{ item.distinct_domains }} 个域名</small>
          </template>
        </li></ul>
      </details>
    </div>
    <footer class="evidence-footer" aria-label="本轮报告">
      <p v-if="reportError && !preview" class="evidence-error" role="alert">{{ reportError }}</p>
      <div class="evidence-actions">
        <button type="button" class="report-action" aria-label="查看报告正文" :disabled="!canReport" @click="makeReport(false)">
          <el-icon aria-hidden="true"><Document /></el-icon>{{ working === 'preview' ? '正在读取…' : '报告正文' }}
        </button>
        <button type="button" class="report-action" aria-label="生成 Word 报告" :disabled="!canReport" @click="makeReport(true)">
          <el-icon aria-hidden="true"><Download /></el-icon>{{ working === 'word' ? '正在导出…' : '导出 Word' }}
        </button>
      </div>
    </footer>
    <el-dialog v-model="preview" :title="report?.prior ? '上次报告' : '报告正文'" width="min(760px, 94vw)"
      :top="report?.prior ? '6vh' : undefined" :body-class="report?.prior ? 'qa-prior-report-body' : undefined"
      append-to-body destroy-on-close @close="stopPreviewDownload" @closed="afterPreviewClosed">
      <p v-if="report?.prior" class="evidence-report-date">{{ report.completedAt || '完成时间未知' }} · {{ report.evidence.length }} 个来源</p>
      <div v-if="report" class="qa-markdown" v-html="renderAnswer(report.markdown, report.evidence)" @click="reportCitation" />
      <template v-if="report?.prior" #footer>
        <p v-if="reportError" class="evidence-error" role="alert">{{ reportError }}</p>
        <button type="button" class="report-action" :disabled="!canReport" @click="makeReport(true)">
          <el-icon aria-hidden="true"><Download /></el-icon>{{ working === 'word' ? '正在导出…' : '导出 Word' }}
        </button>
      </template>
    </el-dialog>
  </aside>
</template>

<script setup>
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { assistantRequest, pendingRun } from '@/composables/useAiAssistant'
import { coverageLabel, dateLabel, evidenceUrl, isNativeWebEvidence, passageUrl, renderAnswer } from '@/prototype/aiAssistantPresentation'

const props = defineProps({ run: { type: Object, default: null } })
const emit = defineEmits(['close', 'access-changed'])
const scroller = ref(null)
const filter = ref('all')
const expanded = ref(new Set())
const preview = ref(false)
const report = ref(null)
const reportError = ref('')
const working = ref('')
const evidence = computed(() => props.run?.evidence || [])
const canReport = computed(() => props.run?.status === 'succeeded' && !working.value)
const tabs = computed(() => [
  { key: 'all', label: '全部', count: evidence.value.length },
  { key: 'local', label: '平台库', count: evidence.value.filter((item) => item.kind === 'local').length },
  { key: 'web', label: '公网', count: evidence.value.filter((item) => item.kind === 'web').length },
])
const incomplete = computed(() => props.run?.coverage?.some((item) => ['partial', 'unavailable', 'error', 'skipped'].includes(item.status)))
const hasResearchSteps = computed(() => props.run?.coverage?.some((item) => item.source === 'web' && item.research_steps?.length))
const sourceNames = { events: '事件情报', code: '代码监测', documents: '文档暴露', social: '社交监测', telegram: 'Telegram', web: '公网' }
const sourceLabel = (key) => sourceNames[key] || '其他来源'
const anchor = (id) => `qa-${props.run?.id}-${id}`
let controller
let citationAfterClose = ''

const items = computed(() => evidence.value.filter((item) => filter.value === 'all' || item.kind === filter.value).map((item) => {
  const detailHref = evidenceUrl(item.detail_url, true)
  const original = evidenceUrl(item.kind === 'web' && item.read_url || item.url)
  const href = item.kind === 'web' ? original || detailHref : detailHref || original
  const raw = String(item.excerpt || '').trim()
  const modelSummary = isNativeWebEvidence(item) &&
    (item.excerpt_kind === 'summary' || item.verification?.includes('模型联网摘要'))
  const displayExcerpt = modelSummary ? raw.replace(/(?<!\\)\*\*(?=\S)([^*]*?\S)\*\*/g, '$1') : raw
  const chars = Array.from(displayExcerpt)
  return { ...item, detailHref, href, originHref: evidenceUrl(item.origin_url),
    alternateHref: detailHref && original && detailHref !== original ? (href === original ? detailHref : original) : '',
    sourceName: item.source_label || sourceLabel(item.source), published: dateLabel(item.published_at),
    collected: dateLabel(item.collected_at), displayExcerpt,
    shortExcerpt: chars.length > 104 ? chars.slice(0, 104).join('').trimEnd() + '…' : displayExcerpt }
}))
const emptyLabel = computed(() => {
  if (pendingRun(props.run)) return '正在检索资料…'
  return filter.value === 'all' ? '本轮暂无引用。' : `本轮暂无${filter.value === 'web' ? '公网' : '平台库'}引用。`
})

function stepMetrics(step) {
  if (step.kind === 'public_document_read' || step.stage === 'read') {
    return `尝试 ${step.attempted || 0} 篇 · 读到正文 ${step.opened || 0} 篇 · 摘录 ${step.passages || 0} 段`
  }
  const dispatched = Number.isInteger(step.queries_sent) ? `已发查询 ${step.queries_sent} 次 · ` : ''
  if (step.counts_known === false) {
    const citations = Number.isInteger(step.citations) && step.citations >= 0 ? ` · 引用 ${step.citations}` : ''
    return dispatched + '服务商未提供联网动作明细' + citations
  }
  const actions = [['searches', '搜索'], ['opened', '打开网页'], ['finds', '页内查找']]
  if (step.status === 'error' && !actions.some(([key]) => Number.isInteger(step[key]) && step[key] > 0)) {
    return dispatched + '未取得可核验的已完成动作' + (step.citations > 0 ? ` · 引用 ${step.citations}` : '')
  }
  return dispatched + [...actions, ['citations', '引用']]
    .filter(([key]) => Number.isInteger(step[key]) && step[key] >= 0)
    .map(([key, label]) => `${label} ${step[key]}`).join(' · ')
}

function setFilter(key) {
  filter.value = key
  if (scroller.value) scroller.value.scrollTop = 0
}

function toggleExcerpt(id) {
  if (expanded.value.has(id)) expanded.value.delete(id)
  else expanded.value.add(id)
}
async function focusEvidence(id) {
  const runId = props.run?.id
  const item = evidence.value.find((row) => row.id === id)
  if (!item) return
  if (filter.value !== 'all' && filter.value !== item.kind) filter.value = 'all'
  await nextTick()
  const view = scroller.value
  const el = document.getElementById(anchor(id))
  if (props.run?.id !== runId || !view || !el || !view.contains(el)) return
  el.focus({ preventScroll: true })
  const row = el.getBoundingClientRect()
  const clip = view.getBoundingClientRect()
  if (row.top < clip.top || row.height > view.clientHeight) view.scrollTop += row.top - clip.top
  else if (row.bottom > clip.bottom) view.scrollTop += row.bottom - clip.bottom
}
function previewPriorReport(id) {
  if (props.run?.id === id) return makeReport(false, true)
}
defineExpose({ focusEvidence, previewPriorReport })
function reportCitation(event) {
  const id = event.target.closest?.('[data-evidence]')?.dataset.evidence
  if (id) { citationAfterClose = id; preview.value = false }
}
function afterPreviewClosed() {
  const id = citationAfterClose
  citationAfterClose = ''
  if (id && report.value?.runId === props.run?.id) void focusEvidence(id)
}
function stopPreviewDownload() {
  if (working.value === 'word') {
    controller?.abort()
    working.value = ''
  }
}
async function makeReport(download, prior = false) {
  if (!canReport.value) return
  const run = props.run
  const snapshot = { runId: run.id, completedAt: dateLabel(run.completed_at), evidence: evidence.value.map((row) => ({ ...row })) }
  controller = new AbortController()
  const { signal } = controller
  working.value = download ? 'word' : 'preview'
  reportError.value = ''
  try {
    const result = await assistantRequest('/runs/' + encodeURIComponent(run.id) + '/report', { body: {}, signal })
    if (signal.aborted || run.id !== props.run?.id) return
    if (result.run_id && result.run_id !== run.id) throw new Error('报告与当前回答不匹配，请重新读取。')
    if (download) {
      const { exportAiReportWord } = await import('@/prototype/aiAggregationWordExport')
      if (signal.aborted || run.id !== props.run?.id) return
      await exportAiReportWord({ ...result, ...snapshot }, { signal })
    } else {
      report.value = { ...result, ...snapshot, prior }
      preview.value = true
    }
  } catch (error) {
    if (!signal.aborted && run.id === props.run?.id) {
      reportError.value = error.message
      if ([401, 403, 404].includes(error.status)) emit('access-changed', error.message)
    }
  }
  finally { if (!signal.aborted) working.value = '' }
}

function cancelReport() {
  controller?.abort()
  controller = null
  citationAfterClose = ''
  working.value = ''
  preview.value = false
  report.value = null
  reportError.value = ''
}
function closePanel() {
  cancelReport()
  emit('close')
}
watch(() => props.run?.id, () => {
  cancelReport()
  expanded.value.clear()
  setFilter('all')
}, { flush: 'sync' })
onBeforeUnmount(cancelReport)
</script>

<style scoped>
.qa-aside { display: flex; flex-direction: column; height: 100%; min-height: 0; min-width: 0; border-left: 1px solid var(--border); background: var(--surface, white); color: var(--fg); }
.evidence-head, .evidence-footer { flex: none; padding: 14px 20px 12px; }
.evidence-head { border-bottom: 1px solid var(--border); }
.evidence-heading, .qa-tabs, .qa-source-meta, .evidence-context, .evidence-related, .evidence-actions { display: flex; align-items: center; }
.evidence-heading { justify-content: space-between; gap: 12px; }
.evidence-heading h2 { margin: 0; font-size: 17px; line-height: 1.4; font-weight: 650; }
.evidence-close, .evidence-link, .qa-tabs button { border: 0; background: transparent; color: var(--muted); font: inherit; cursor: pointer; }
.evidence-close { display: grid; flex: none; place-items: center; width: 32px; height: 32px; padding: 0; border-radius: 7px; font-size: 18px; }
.evidence-close:hover, .qa-tabs button:hover, .report-action:hover:enabled { background: var(--bg); color: var(--fg); }
.evidence-question { margin: 3px 0 10px; color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 12px; }
.qa-tabs { gap: 4px; }
.qa-tabs button { padding: 4px 9px; border-radius: 6px; font-size: 12px; }
.qa-tabs button[aria-pressed="true"] { background: #edf5fc; color: #216aa3; font-weight: 650; }
.qa-tabs .num { margin-left: 2px; font-variant-numeric: tabular-nums; }
.evidence-scroll { flex: 1 1 0; min-height: 0; overflow: auto; overscroll-behavior: contain; padding: 0 20px; scrollbar-width: thin; }
.evidence-empty { margin: 18px 0; color: var(--muted); font-size: 13px; }
.qa-source-row { min-width: 0; padding: 14px 0 13px; overflow-wrap: anywhere; }
.qa-source-row + .qa-source-row, .qa-coverage { border-top: 1px solid var(--border); }
.qa-source-row:focus { outline: 1px solid #9bc7e8; outline-offset: 1px; border-radius: 4px; background: #f3f8fd; }
.qa-source-meta { flex-wrap: wrap; gap: 4px 7px; color: var(--muted); font-size: 12px; line-height: 1.5; }
.qa-key { flex: none; padding: 1px 5px; border: 0; border-radius: 4px; background: #eef2f6; color: #415465; font: 600 11px/1.5 var(--font-mono); }
.evidence-source { flex: 1 1 100px; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.evidence-date { flex: none; font-variant-numeric: tabular-nums; }
.qa-source-row h3 { margin: 6px 0 4px; font-size: 15px; line-height: 1.48; font-weight: 650; }
.qa-source-row h3 a { color: inherit; text-decoration: none; }
.qa-source-row h3 a:hover, .evidence-related a:hover, .evidence-link:hover { color: #176da7; text-decoration: underline; }
.evidence-excerpt { margin: 3px 0 5px; color: #465b6a; font-size: 13px; line-height: 1.65; white-space: pre-line; }
.evidence-link, .evidence-related a { padding: 0; color: #176da7; font-size: 12px; text-decoration: none; }
.evidence-context, .evidence-related { gap: 3px 9px; flex-wrap: wrap; color: var(--muted); font-size: 12px; line-height: 1.55; }
.evidence-related { margin-top: 4px; }
.qa-coverage { padding: 12px 0 16px; color: var(--muted); font-size: 12px; line-height: 1.65; }
.qa-coverage summary { cursor: pointer; color: var(--fg); }
.qa-coverage summary span { color: var(--muted); }
.qa-coverage ul { list-style: none; margin: 8px 0 0; padding: 0; }
.qa-coverage li { padding: 3px 0; }
.qa-coverage small { display: block; font-size: 12px; overflow-wrap: anywhere; }
.qa-research-steps { margin: 4px 0; padding-left: 1.4em; }
.evidence-footer { padding-top: 10px; padding-bottom: 10px; border-top: 1px solid var(--border); }
.evidence-actions { justify-content: flex-end; gap: 7px; }
.report-action { display: inline-flex; align-items: center; justify-content: center; gap: 6px; min-height: 32px; padding: 3px 10px; border: 1px solid var(--border); border-radius: 6px; background: var(--surface); color: var(--fg); font: inherit; font-size: 13px; cursor: pointer; }
.report-action:disabled { opacity: .55; cursor: default; }
.evidence-error { margin: 0 0 6px; color: var(--danger); font-size: 12px; overflow-wrap: anywhere; }
:global(.qa-prior-report-body) { max-height: calc(86dvh - 128px); overflow: auto; overscroll-behavior: contain; }
.evidence-report-date { margin: 0 0 12px; color: var(--muted); font-size: 13px; font-variant-numeric: tabular-nums; }
</style>
