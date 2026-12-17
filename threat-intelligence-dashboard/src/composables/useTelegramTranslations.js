import { reactive } from 'vue'

export function useTelegramTranslations(request, scope = 'message') {
  if (!['message', 'ocr'].includes(scope)) throw new Error('Unknown Telegram translation scope')
  const contentLabel = scope === 'ocr' ? '图片文字' : '正文'
  const states = reactive(new Map())
  const requests = new Map()
  let disposed = false

  function cancel(id) {
    const pending = requests.get(id)
    if (pending) pending.controller.abort()
    requests.delete(id)
  }

  function sync(messages) {
    for (const message of messages) {
      const id = String(message.id)
      const version = message.content_version || ''
      if (states.get(id)?.version === version) continue
      cancel(id)
      states.set(id, { version, language: 'original', text: '', pending: '', error: '', retryLanguage: '', stale: false, cache: {} })
    }
  }

  function view(message) {
    const state = states.get(String(message.id))
    if (state && state.version !== (message.content_version || '')) {
      return { language: 'original', text: message.text || '', pending: '', error: `${contentLabel}已更新`, stale: true, retryLanguage: '' }
    }
    return {
      language: state?.language || 'original',
      text: state?.language && state.language !== 'original' ? state.text : message.text || '',
      pending: state?.pending || '',
      error: state?.error || '',
      retryLanguage: state?.retryLanguage || '',
      stale: state?.stale || false,
    }
  }

  function select(message, language) {
    if (disposed || !['original', 'zh-CN', 'en'].includes(language)) return Promise.resolve()
    const id = String(message.id)
    if (!states.has(id)) sync([message])
    const state = states.get(id)
    if (state.version !== (message.content_version || '')) return Promise.resolve()
    if (language === 'original') {
      cancel(id)
      state.language = 'original'
      state.text = ''
      state.pending = ''
      if (!state.stale) state.error = ''
      state.retryLanguage = ''
      return Promise.resolve()
    }
    if (state.stale || !message.text?.trim() || !/^[a-f0-9]{64}$/i.test(state.version)) return Promise.resolve()
    const existing = requests.get(id)
    if (existing?.language === language && !existing.controller.signal.aborted) return existing.promise
    cancel(id)
    state.error = ''
    state.retryLanguage = ''
    if (Object.prototype.hasOwnProperty.call(state.cache, language)) {
      state.language = language
      state.text = state.cache[language]
      state.pending = ''
      return Promise.resolve()
    }

    const pending = { language, controller: new AbortController(), promise: null }
    state.pending = language
    requests.set(id, pending)
    const current = () => !disposed && !pending.controller.signal.aborted
      && requests.get(id) === pending && states.get(id) === state
    pending.promise = (async () => {
      try {
        const response = await request(`/api/social-monitoring/telegram/messages/${encodeURIComponent(id)}/translation`, {
          method: 'POST', signal: pending.controller.signal,
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ target_language: language, content_version: state.version, scope }),
        })
        const payload = await response.json().catch(() => ({}))
        if (!current()) return
        if (!response.ok) {
          const reason = response.status === 502 && typeof payload.detail === 'string'
            ? payload.detail.trim().slice(0, 120)
            : ''
          const error = new Error(response.status === 409 ? `${contentLabel}已更新` : reason || '翻译失败')
          error.status = response.status
          throw error
        }
        if ((payload.scope || 'message') !== scope || String(payload.message_id) !== id || payload.content_version !== state.version
          || payload.language !== language || typeof payload.text !== 'string' || !payload.text.trim()
          || payload.translated !== true) throw new Error('翻译结果无效')
        state.cache[language] = payload.text
        state.language = language
        state.text = payload.text
      } catch (error) {
        if (!current()) return
        state.language = 'original'
        state.text = ''
        state.error = [409, 502].includes(error.status) ? error.message : '翻译失败'
        state.retryLanguage = language
        if (error.status === 409) {
          state.cache = {}
          state.stale = true
        }
      } finally {
        if (requests.get(id) === pending) {
          state.pending = ''
          requests.delete(id)
        }
      }
    })()
    return pending.promise
  }

  function dispose() {
    disposed = true
    for (const id of requests.keys()) cancel(id)
    states.clear()
  }

  return { view, select, sync, dispose }
}
