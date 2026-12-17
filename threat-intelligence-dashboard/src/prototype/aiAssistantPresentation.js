import MarkdownIt from 'markdown-it'
import { formatShanghaiDateTime } from '../composables/useShanghaiTime.js'

const markdown = new MarkdownIt({ html: false, linkify: false, breaks: true })
const escape = markdown.utils.escapeHtml
const stages = { queued: '排队中', planning: '正在解析问题', searching: '正在检索资料', answering: '正在生成回答', succeeded: '回答完成', failed: '未能完成', cancelled: '已停止' }
const coverageStates = { ok: '完成', empty: '零命中', partial: '部分覆盖', unavailable: '不可用', error: '失败', skipped: '已跳过', running: '检索中' }
export const stageLabel = (run) => stages[run?.stage] || stages[run?.status] || '处理中'
export const coverageLabel = (value) => coverageStates[value] || '未知'
export const isNativeWebProvider = (value) => value === 'openai' || value === 'deepseek'
export const isNativeWebEvidence = (item) => item?.source === 'web' &&
  (item.native_web === true || (item.native_web === undefined && isNativeWebProvider(item.provider)))
export const dateLabel = (value) => /^\d{4}-\d{2}-\d{2}$/.test(value || '') ? value : formatShanghaiDateTime(value)

// Only application paths can be relative. Browsers otherwise also interpret
// paths starting with a second slash or a backslash as an external origin.
export function evidenceUrl(value, localOnly = false) {
  if (typeof value !== 'string' || !value || /[\\\u0000-\u001f\u007f]/.test(value)) return ''
  if (!/^(https?:\/\/|\/(?!\/))/i.test(value)) return ''
  try {
    const base = typeof window === 'undefined' ? undefined : window.location.origin
    const url = new URL(value, base)
    if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password) return ''
    return localOnly && url.origin !== base ? '' : url.href
  } catch { return '' }
}

// Model text and evidence excerpts are untrusted. Footnotes only address this
// run's evidence, and links only navigate to URLs supplied by its read tools.
markdown.renderer.rules.image = (tokens, index) => escape(tokens[index].content || '')
markdown.renderer.rules.link_open = (tokens, index, options, env) => {
  const href = evidenceUrl(tokens[index].attrGet('href'))
  const allowed = href && env.urls.has(href)
  env.inLink = Boolean(allowed)
  return allowed ? `<a href="${escape(href)}" target="_blank" rel="noopener noreferrer">` : '<span>'
}
markdown.renderer.rules.link_close = (tokens, index, options, env) => {
  const closing = env.inLink ? '</a>' : '</span>'
  env.inLink = false
  return closing
}
markdown.renderer.rules.text = (tokens, index, options, env) => {
  const text = escape(tokens[index].content)
  if (env.inLink) return text
  return text.replace(/\[(E\d+)\]/g, (original, id) => {
    const href = env.nativeLinks.get(original)
    if (href) return `<a class="qa-reference" href="${escape(href)}" target="_blank" rel="noopener noreferrer" aria-label="打开 ${id} 来源原文">${original} ↗</a>`
    return env.ids.has(id) ? `<button type="button" class="qa-reference" data-evidence="${id}" aria-label="查看证据 ${id}">${id}</button>` : original
  })
}

export function renderAnswer(text, evidence = []) {
  return markdown.render(String(text || ''), { ids: new Set(evidence.map((item) => item.id)),
    nativeLinks: nativeCitationTargets(evidence), urls: citationUrls(evidence), inLink: false })
}

export function nativeCitationTargets(evidence = []) {
  const links = new Map()
  for (const item of evidence) {
    if (!isNativeWebEvidence(item) || !/^https?:\/\//i.test(item.url)) continue
    const href = evidenceUrl(item.read_url || item.url)
    if (href) links.set(`[${item.id}]`, href)
  }
  return links
}

export function passageUrl(item, page) {
  if (item?.source !== 'web') return ''
  const href = evidenceUrl(item.read_url || item.url)
  if (!href || !Number.isInteger(page) || page < 1) return href
  const url = new URL(href)
  url.hash = 'page=' + page
  return url.href
}

export function citationUrls(evidence = []) {
  return new Set(evidence.flatMap((item) => [evidenceUrl(item.url), evidenceUrl(item.detail_url, true), evidenceUrl(item.origin_url),
    evidenceUrl(item.read_url), ...(item.passages || []).map(p => passageUrl(item, p.page))]).filter(Boolean))
}
