<template>
  <el-dialog v-model="visible" title="模型与公网检索设置" width="min(530px, 94vw)" class="qa-provider-dialog"
    align-center destroy-on-close @closed="$emit('close')">
    <p v-if="loading" role="status">正在读取配置…</p>
    <form v-else-if="saved" id="qa-settings-form" class="qa-settings" @submit.prevent="save">
      <label>服务商
        <select :value="form.provider_id" class="select" aria-label="服务商" required @change="selectProvider($event.target.value)">
          <optgroup v-for="[group, entries] in providerGroups" :key="group" :label="group">
            <option v-for="entry in entries" :key="entry.id" :value="entry.id">{{ entry.label }}</option>
          </optgroup>
        </select>
      </label>
      <label>API 协议
        <select :value="form.protocol" class="select" aria-label="API 协议" required @change="editService('protocol', $event.target.value)">
          <option v-for="item in protocolChoices" :key="item.id" :value="item.id" :disabled="!provider.protocols.includes(item.id)">{{ item.label }}</option>
        </select>
      </label>
      <div class="qa-endpoint-row" :class="{ 'qa-has-regions': provider.endpoints?.length > 1 }">
        <label>模型服务地址<input :value="form.base_url" class="input" type="url" :placeholder="provider.base_url || '填写当前服务的 HTTP(S) 地址'" autocomplete="off" @input="editService('base_url', $event.target.value.trim())"></label>
        <label v-if="provider.endpoints?.length > 1">区域 / 端点
          <select class="select" aria-label="区域或端点" :value="regionUrl" @change="editService('base_url', $event.target.value)">
            <option v-if="!regionUrl" value="" disabled>自填地址</option>
            <option v-for="entry in provider.endpoints" :key="entry.url" :value="entry.url">{{ entry.label }}</option>
          </select>
        </label>
      </div>
      <small v-if="invalidResource" class="qa-error">请填写该服务商的 HTTPS 资源地址。</small>
      <small v-if="invalidProtocol" class="qa-error">请选择该服务商支持的 API 协议。</small>
      <label>模型 API 密钥<input :value="form.api_key" type="password" class="input" autocomplete="new-password" :disabled="!currentOrigin || invalidResource" :placeholder="keyPlaceholder" @input="editKey"></label>
      <label v-if="saved.api_key_configured && (!originChanged || !requiresKey)" class="qa-check">
        <input v-model="form.clear_api_key" type="checkbox" :disabled="Boolean(form.api_key)">{{ originChanged ? '使用无密钥网关，保存时清除原密钥' : '清除已保存的模型密钥' }}
      </label>
      <small v-if="needsNewKey" class="qa-error">{{ requiresKey ? '模型服务地址已变更，请填写当前服务的 API 密钥。' : '模型服务地址已变更，请填写新密钥或选择无密钥网关。' }}</small>
      <small v-else-if="form.api_key && saved.api_key_configured">保存后将使用刚填写的模型密钥。</small>
      <div class="qa-model-field">
        <label for="qa-model-name">{{ manualCatalog ? '模型或部署 ID' : '模型名称' }}</label>
        <input v-if="manualCatalog" id="qa-model-name" v-model.trim="form.model" class="input" autocomplete="off" placeholder="输入模型或部署 ID">
        <div v-else class="qa-model-row">
          <el-autocomplete id="qa-model-name" ref="modelPicker" v-model="form.model" aria-label="模型名称"
            :fetch-suggestions="suggestModels" :debounce="0" clearable autocomplete="off" placeholder="选择或输入模型名称"
            @input="autoSelected = ''" @select="autoSelected = ''">
            <template #suffix><el-icon><ArrowDown /></el-icon></template>
          </el-autocomplete>
          <button type="button" class="btn btn-secondary" :disabled="!canLookup || listing || busy" @click="lookupModels(true)">
            {{ listing ? '读取中…' : modelIds.length ? '刷新模型' : '获取模型' }}
          </button>
        </div>
        <small v-if="manualCatalog || provider.model_hint">{{ provider.model_hint || '使用服务商控制台中的模型或部署 ID。' }}
          <a v-if="providerDocs" :href="providerDocs" target="_blank" rel="noopener noreferrer">服务文档 ↗</a>
        </small>
        <small v-if="catalogNote" :class="{ 'qa-error': catalogError }" role="status">{{ catalogNote }}</small>
      </div>
      <button type="button" class="btn btn-secondary" :disabled="busy || dirty" @click="test('model')">测试模型连接</button>
      <div class="qa-web-settings">
        <label>公网检索
          <select v-model="webMode" class="select" aria-label="公网检索">
            <option value="off">关闭</option>
            <option v-if="provider.native_provider" :value="provider.native_provider" :disabled="!supportsNativeWeb">{{ nativeLabel(provider) }}</option>
            <option v-if="mismatchedNative" :value="webMode" disabled>{{ savedNativeLabel }}</option>
            <option value="exa">Exa</option>
          </select>
        </label>
        <small v-if="incompatibleWeb" class="qa-error" role="alert">当前服务、协议或模型与已选联网方式不匹配。请选择支持的模型或更改公网检索方式。</small>
        <small v-else-if="nativeSelected">{{ provider.native_note || '联网检索使用当前模型服务，用量和费用按服务商规则计算。' }}</small>
        <div v-if="showSearchBudgets" class="qa-budget-fields">
          <label v-for="control in searchBudgets" :key="control.key">{{ control.label }}
            <input v-model.number="form[control.key]" class="input" type="number" :min="control.min" :max="control.max" step="1" required>
          </label>
        </div>
        <template v-if="showReviewLimit">
          <label>第二轮复核输出上限（token）
            <input v-model.number="form.deepseek_verify_max_output_tokens" class="input" type="number"
              min="1" :max="saved.deepseek_max_output_tokens" step="1" required aria-describedby="qa-review-limit-hint">
          </label>
          <small id="qa-review-limit-hint">可填 1 至 {{ saved.deepseek_max_output_tokens.toLocaleString('zh-CN') }}。<template v-if="form.model.trim() !== 'deepseek-v4-pro'">Flash 联网时按每一步推理限制输出。</template></small>
        </template>
        <template v-if="webMode === 'exa'">
          <label>Exa API 密钥<input v-model="form.web_api_key" type="password" class="input" autocomplete="new-password" :disabled="form.clear_web_api_key" :placeholder="saved.web_api_key_configured ? '已配置，留空保留原值' : '输入 Exa API 密钥'"></label>
          <label v-if="saved.web_api_key_configured" class="qa-check"><input v-model="form.clear_web_api_key" type="checkbox">清除已保存的 Exa 密钥</label>
        </template>
        <button v-if="form.web_enabled" type="button" class="btn btn-secondary" :disabled="busy || dirty || incompatibleWeb" @click="test('web')">测试公网检索</button>
      </div>
      <small v-if="dirty">保存后可测试连接。</small>
    </form>
    <p v-if="message" :class="{ 'qa-error': failure }" role="status">{{ message }}</p>
    <template #footer>
      <button v-if="!loading && !saved" class="btn btn-secondary" @click="load">重试</button>
      <button class="btn btn-secondary" @click="visible = false">关闭</button>
      <button form="qa-settings-form" class="btn btn-primary" type="submit" :disabled="!canSave">保存配置</button>
    </template>
  </el-dialog>
</template>

<script setup>
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { ArrowDown } from '@element-plus/icons-vue'
import { assistantRequest } from '@/composables/useAiAssistant'
import { evidenceUrl } from '@/prototype/aiAssistantPresentation'

const emit = defineEmits(['close', 'saved'])
const providers = ref([])
const protocols = ref([])
const byId = computed(() => new Map(providers.value.map((item) => [item.id, item])))
const providerGroups = computed(() => {
  const groups = new Map(['国内厂商', '国际厂商', '网关与本地', '自定义'].map((name) => [name, []]))
  for (const entry of providers.value) {
    if (!groups.has(entry.group)) groups.set(entry.group, [])
    groups.get(entry.group).push(entry)
  }
  return [...groups].filter(([, entries]) => entries.length)
})
const controller = new AbortController()
const visible = ref(true)
const loading = ref(true)
const saved = ref(null)
const form = ref({})
const busy = ref(false)
const message = ref('')
const failure = ref(false)
const modelPicker = ref(null)
const modelIds = ref([])
const nativeModels = ref(null)
const listing = ref(false)
const catalogNote = ref('')
const catalogError = ref(false)
const draftKeyOrigin = ref('')
let autoSelected = ''
let catalogRequest
let catalogTimer
const fields = ['provider_id', 'protocol', 'base_url', 'model', 'web_enabled', 'web_provider']
const searchBudgets = [
  { key: 'deep_search_query_limit', label: '每轮查询上限（次）', min: 1, max: 32 },
  { key: 'deep_search_document_limit', label: '每轮原文阅读上限（篇）', min: 0, max: 20 },
]
const webMode = computed({
  get: () => form.value.web_enabled ? form.value.web_provider : 'off',
  set(mode) {
    form.value.web_enabled = mode !== 'off'
    if (mode !== 'off') form.value.web_provider = mode
    if (mode !== 'exa') {
      form.value.web_api_key = ''
      form.value.clear_web_api_key = false
    }
  },
})
const providerDirty = computed(() => saved.value && (fields.some((key) => saved.value[key] !== form.value[key]) ||
  form.value.api_key || form.value.web_api_key || form.value.clear_api_key || form.value.clear_web_api_key))
function address(base) {
  try {
    if (!/^https?:\/\//i.test(base) || /[\\\s{}<>\u0000-\u001f\u007f]/.test(base)) return null
    const url = new URL(base)
    if (url.username || url.password || url.search || url.hash || url.port === '0') return null
    const host = url.hostname.toLowerCase().replace(/\.+$/, '')
    if (!host) return null
    url.hostname = host
    return url
  }
  catch { return null }
}
const provider = computed(() => byId.value.get(form.value.provider_id))
const manualCatalog = computed(() => provider.value?.catalog === 'manual' ||
  provider.value?.manual_catalog_hosts?.includes(currentHost.value))
const providerDocs = computed(() => /^https:\/\//i.test(provider.value?.docs_url || '') ? evidenceUrl(provider.value.docs_url) : '')
const knownAddresses = computed(() => providers.value.flatMap((entry) => {
  const urls = [entry.base_url, ...(entry.endpoints || []).map((option) => option.url)]
  return urls.map((value) => ({ entry, url: address(value) })).filter((item) => item.url)
}))
const protocolChoices = computed(() => protocols.value.filter((item) =>
  item.id === form.value.protocol || provider.value?.protocols.includes(item.id)))
const invalidProtocol = computed(() => provider.value && !provider.value.protocols.includes(form.value.protocol))
function effectiveUrl(settings) {
  const preset = byId.value.get(settings.provider_id)
  // Resource-specific and custom presets with no default require an explicit address.
  return settings.base_url || (preset ? preset.base_url : protocols.value.find((p) => p.id === settings.protocol)?.url) || ''
}
const modelOrigin = (settings) => address(effectiveUrl(settings))?.origin || ''
const currentOrigin = computed(() => modelOrigin(form.value))
const currentHost = computed(() => address(effectiveUrl(form.value))?.hostname || '')
const originChanged = computed(() => Boolean(saved.value && currentOrigin.value && currentOrigin.value !== modelOrigin(saved.value)))
function resourceMatches(entry, url) {
  return url.protocol === 'https:' && !url.port && entry.host_suffixes?.some((suffix) => {
    const ending = '.' + suffix.toLowerCase().replace(/^\*?\./, '')
    return resourceHost(url.hostname, ending)
  })
}
function resourceHost(host, suffix) {
  return host.endsWith(suffix) && /^[a-z0-9][a-z0-9-]*$/.test(host.slice(0, -suffix.length))
}
function identifyProvider(raw, preferred = 'custom') {
  const url = address(raw)
  if (!url) return byId.value.has(preferred) ? preferred : 'custom'
  const sameOrigin = knownAddresses.value.filter((item) => item.url.origin === url.origin && item.entry.id !== 'local')
  const known = sameOrigin.find((item) => item.url.pathname === url.pathname) ||
    sameOrigin.find((item) => item.entry.id === preferred) || sameOrigin[0]
  if (known) return known.entry.id
  const resource = providers.value.find((entry) => resourceMatches(entry, url))
  if (resource) return resource.id
  return ['local', 'azure'].includes(preferred) ? preferred : 'custom'
}
const invalidResource = computed(() => {
  const url = address(effectiveUrl(form.value))
  return url && provider.value?.host_suffixes?.length && !resourceMatches(provider.value, url) &&
    !knownAddresses.value.some((item) => item.entry.id === provider.value.id && item.url.origin === url.origin)
})
const regionUrl = computed(() => {
  const value = address(effectiveUrl(form.value))?.href.replace(/\/$/, '')
  return provider.value?.endpoints?.find((item) => address(item.url)?.href.replace(/\/$/, '') === value)?.url || ''
})
const requiresKey = computed(() => {
  return provider.value?.requires_key || knownAddresses.value.some((item) => item.entry.requires_key && item.url.hostname === currentHost.value)
})
const nativePattern = computed(() => {
  const entry = provider.value
  const region = Object.entries(entry?.native_regions || {}).find(([key]) => key === currentHost.value ||
    (key.startsWith('.') && resourceHost(currentHost.value, key)))
  return region ? region[1] : entry?.native_model_pattern
})
function modelMatches(pattern, model) {
  if (!pattern) return true
  try { return new RegExp('^(?:' + pattern + ')$').test(String(model || '').trim()) }
  catch { return false }
}
const nativeLabel = (entry) => entry?.native_label || `模型自带搜索（${entry?.label || webMode.value}）`
const nativeSelected = computed(() => !['off', 'exa'].includes(webMode.value))
const mismatchedNative = computed(() => nativeSelected.value && webMode.value !== provider.value?.native_provider)
const savedNativeLabel = computed(() => nativeLabel(providers.value.find((item) => item.native_provider === webMode.value)))
const supportsNativeWeb = computed(() => {
  const entry = provider.value
  const model = form.value.model?.trim()
  if (!entry?.native_provider || !model || !currentOrigin.value || invalidResource.value ||
      !entry.native_protocols?.includes(form.value.protocol)) return false
  if (entry.native_catalog_capability) {
    const declared = nativeModels.value?.[model]
    if (typeof declared === 'boolean') return declared
    const stored = saved.value
    if (nativeModels.value === null && stored?.native_web_ready === true && !originChanged.value &&
        stored.provider_id === entry.id && stored.protocol === form.value.protocol && stored.model === model &&
        !form.value.api_key && !form.value.clear_api_key) return true
  }
  return modelMatches(nativePattern.value, model)
})
const incompatibleWeb = computed(() => nativeSelected.value && (mismatchedNative.value || !supportsNativeWeb.value))
const showReviewLimit = computed(() => webMode.value === 'deepseek' && !incompatibleWeb.value &&
  Number.isInteger(saved.value?.deepseek_max_output_tokens))
const reviewLimitChanged = computed(() => showReviewLimit.value &&
  form.value.deepseek_verify_max_output_tokens !== saved.value.deepseek_verify_max_output_tokens)
const showSearchBudgets = computed(() => webMode.value !== 'off' && !incompatibleWeb.value &&
  searchBudgets.every(({ key }) => Number.isInteger(saved.value?.[key])))
const budgetChanged = key => showSearchBudgets.value && form.value[key] !== saved.value[key]
const dirty = computed(() => providerDirty.value || reviewLimitChanged.value || searchBudgets.some(({ key }) => budgetChanged(key)))
const keyPlaceholder = computed(() => {
  if (!currentOrigin.value) return '请先填写有效的服务地址'
  if (form.value.clear_api_key) return '已选择清除，输入新密钥可改为更换'
  return saved.value?.api_key_configured && !originChanged.value ? '已配置，留空保留原值' : '输入当前服务的 API 密钥'
})
const needsNewKey = computed(() => {
  if (form.value.api_key) return !currentOrigin.value || draftKeyOrigin.value !== currentOrigin.value
  return originChanged.value && (requiresKey.value || (saved.value?.api_key_configured && !form.value.clear_api_key))
})
const canLookup = computed(() => {
  if (!visible.value || !saved.value || manualCatalog.value || !currentOrigin.value || invalidResource.value || invalidProtocol.value || needsNewKey.value) return false
  const hasKey = !form.value.clear_api_key && (form.value.api_key || (!originChanged.value && saved.value.api_key_configured))
  return Boolean(hasKey || !requiresKey.value)
})
const canSave = computed(() => saved.value && !busy.value && dirty.value && currentOrigin.value && !invalidResource.value &&
  !invalidProtocol.value && !needsNewKey.value && !incompatibleWeb.value)

function resetCatalog() {
  clearTimeout(catalogTimer)
  catalogRequest?.abort()
  catalogRequest = null
  listing.value = false
  modelIds.value = []
  nativeModels.value = null
  catalogNote.value = ''
  catalogError.value = false
  modelPicker.value?.getData('')
}
watch([() => form.value.provider_id, () => form.value.protocol, () => form.value.base_url, () => form.value.api_key,
  () => form.value.clear_api_key], () => { resetCatalog(); scheduleLookup() }, { flush: 'sync' })
watch(visible, (open) => { if (!open) resetCatalog() })

function applyService(next) {
  const nextOrigin = modelOrigin(next)
  if (nextOrigin !== currentOrigin.value || next.provider_id !== form.value.provider_id) {
    if (nativeSelected.value) next.web_enabled = false
    if (nextOrigin !== currentOrigin.value) {
      next.api_key = ''
      next.clear_api_key = false
      draftKeyOrigin.value = ''
    }
    next.model = nextOrigin && nextOrigin === modelOrigin(saved.value) && next.provider_id === saved.value.provider_id ? saved.value.model : ''
    autoSelected = ''
  }
  message.value = ''
  form.value = next
}
function selectProvider(id) {
  const entry = byId.value.get(id)
  if (!entry || id === form.value.provider_id) return
  const base = entry.base_url || (saved.value.provider_id === id ? saved.value.base_url : '')
  applyService({ ...form.value, provider_id: id, protocol: entry.protocol, base_url: base || '' })
}
function editService(field, value) {
  if (form.value[field] === value) return
  const next = { ...form.value, [field]: value }
  if (field === 'base_url' && address(value)) {
    next.provider_id = identifyProvider(value, form.value.provider_id)
    const entry = byId.value.get(next.provider_id)
    if (entry && !entry.protocols.includes(next.protocol)) next.protocol = entry.protocol
  }
  applyService(next)
}
function editKey(event) {
  const key = event.target.value.trim()
  draftKeyOrigin.value = key ? currentOrigin.value : ''
  form.value = { ...form.value, api_key: key, clear_api_key: key ? false : form.value.clear_api_key }
}
function scheduleLookup() {
  clearTimeout(catalogTimer)
  if (canLookup.value && !listing.value && !modelIds.value.length) {
    catalogTimer = setTimeout(() => lookupModels(false), 700)
  }
}
function suggestModels(query, done) {
  const term = String(query || '').trim().toLowerCase()
  // Opening a populated field should also allow changing to a different model.
  const all = !term || modelIds.value.some((id) => id.toLowerCase() === term)
  done(modelIds.value.filter((id) => all || id.toLowerCase().includes(term)).map((value) => ({ value })))
}
async function lookupModels(focusList) {
  clearTimeout(catalogTimer)
  if (!canLookup.value || listing.value) return
  const request = new AbortController()
  catalogRequest = request
  listing.value = true
  catalogError.value = false
  catalogNote.value = ''
  try {
    const { provider_id, protocol, api_key, clear_api_key } = form.value
    const result = await assistantRequest('/settings/models', {
      body: { provider_id, protocol, base_url: effectiveUrl(form.value), api_key: clear_api_key ? '' : api_key, clear_api_key }, signal: request.signal,
    })
    if (catalogRequest !== request) return
    modelIds.value = result.models
    nativeModels.value = result.native_models || {}
    const current = form.value.model.trim()
    const staleDeepSeekModel = provider_id === 'deepseek' && current === saved.value.model && !modelMatches(provider.value.native_model_pattern, current)
    if (current && result.models.length && !result.truncated && !result.models.includes(current) && (current === autoSelected || staleDeepSeekModel)) {
      form.value.model = ''
      autoSelected = ''
    }
    if (!form.value.model.trim() && result.models.length === 1 && !result.truncated) {
      autoSelected = form.value.model = result.models[0]
      catalogNote.value = '已自动填入唯一可用模型。'
    } else if (result.models.length) {
      catalogNote.value = (result.truncated ? '已读取部分模型，共 ' : '已读取 ') + result.models.length + ' 个模型，可搜索选择。'
    } else {
      catalogNote.value = '服务未列出模型，可手动输入模型名称。'
    }
    if (focusList && result.models.length) modelPicker.value?.focus()
    modelPicker.value?.getData(form.value.model)
  } catch (error) {
    if (catalogRequest !== request) return
    catalogError.value = true
    catalogNote.value = error.status === 401 || /\bHTTP\s*401\b/i.test(error.message)
      ? '模型目录鉴权失败（HTTP 401）。请检查当前服务的 API 密钥，再刷新模型。'
      : error.message + '。也可手动输入模型名称。'
  } finally {
    if (catalogRequest === request) {
      catalogRequest = null
      listing.value = false
    }
  }
}

function accept(settings) {
  autoSelected = ''
  draftKeyOrigin.value = ''
  const id = byId.value.has(settings.provider_id) ? settings.provider_id : identifyProvider(effectiveUrl(settings))
  saved.value = { web_provider: 'exa', ...settings, provider_id: id }
  form.value = { ...Object.fromEntries(fields.map((key) => [key, saved.value[key]])),
    ...Object.fromEntries(searchBudgets.map(({ key }) => [key, settings[key]])),
    deepseek_verify_max_output_tokens: settings.deepseek_verify_max_output_tokens,
    api_key: '', web_api_key: '', clear_api_key: false, clear_web_api_key: false }
  scheduleLookup()
}

async function load() {
  loading.value = true
  message.value = ''
  try {
    const options = { signal: controller.signal }
    const [settings, catalog] = await Promise.all([assistantRequest('/settings', options), assistantRequest('/settings/providers', options)])
    if (!Array.isArray(catalog.providers) || !catalog.providers.some((p) => p.id === 'custom') || !catalog.protocols?.length) {
      throw new Error('服务商目录格式无效，请刷新重试')
    }
    providers.value = catalog.providers
    protocols.value = catalog.protocols
    accept(settings)
  }
  catch (error) { failure.value = true; message.value = error.message }
  finally { loading.value = false }
}

async function save() {
  if (!canSave.value) return
  busy.value = true
  message.value = ''
  try {
    const body = providerDirty.value ? { ...form.value, base_url: effectiveUrl(form.value) } : {}
    for (const { key } of searchBudgets) {
      if (budgetChanged(key)) body[key] = form.value[key]
      else delete body[key]
    }
    if (reviewLimitChanged.value) body.deepseek_verify_max_output_tokens = form.value.deepseek_verify_max_output_tokens
    else delete body.deepseek_verify_max_output_tokens
    if (body.clear_api_key) delete body.api_key
    if (webMode.value !== 'exa') {
      delete body.web_api_key
      delete body.clear_web_api_key
    } else if (body.clear_web_api_key) delete body.web_api_key
    const settings = await assistantRequest('/settings', { method: 'PUT', body, signal: controller.signal })
    accept(settings)
    emit('saved')
    failure.value = false
    message.value = '配置已保存'
  } catch (error) { failure.value = true; message.value = error.message }
  finally { busy.value = false }
}

async function test(target) {
  if (busy.value || dirty.value || (target === 'web' && (!form.value.web_enabled || incompatibleWeb.value))) return
  busy.value = true
  failure.value = false
  message.value = '正在测试连接…'
  try {
    const result = await assistantRequest('/settings/test', { body: { target }, signal: controller.signal })
    message.value = result.message
  } catch (error) { failure.value = true; message.value = error.message }
  finally { busy.value = false }
}

onMounted(load)
onBeforeUnmount(() => { visible.value = false; controller.abort(); resetCatalog(); form.value.api_key = ''; form.value.web_api_key = '' })
</script>

<style>
.el-dialog.qa-provider-dialog { display: flex; flex-direction: column; max-height: calc(100dvh - 24px); }
.qa-provider-dialog > .el-dialog__header, .qa-provider-dialog > .el-dialog__footer { flex: none; }
.qa-provider-dialog > .el-dialog__body { min-height: 0; overflow-y: auto; overscroll-behavior: contain; scrollbar-width: thin; }
</style>

<style scoped>
.qa-settings, .qa-settings label, .qa-web-settings { display: grid; gap: 6px; }
.qa-settings, .qa-web-settings { gap: 13px; }
.qa-settings label { color: var(--fg); font-weight: 600; }
.qa-settings .input, .qa-settings .select { width: 100%; font-weight: 400; }
.qa-endpoint-row { display: grid; gap: 8px; }
.qa-endpoint-row.qa-has-regions { grid-template-columns: minmax(0, 1fr) minmax(100px, 36%); }
.qa-model-field a { color: var(--accent); margin-inline-start: .3em; }
.qa-model-field { display: grid; gap: 6px; }
.qa-model-row { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: stretch; gap: 8px; }
.qa-model-row :deep(.el-autocomplete) { width: 100%; min-width: 0; }
.qa-model-row :deep(.el-input__wrapper) { min-height: 34px; border-radius: 3px; }
.qa-model-field small { color: var(--muted); font-size: 12px; }
.qa-model-field small.qa-error { color: var(--danger); }
.qa-settings .qa-check { display: flex; align-items: center; font-size: 13px; font-weight: 500; }
.qa-settings button { justify-self: start; }
button:disabled { opacity: .55; cursor: not-allowed; }
.qa-web-settings { padding-top: 14px; border-top: 1px solid var(--border); }
.qa-budget-fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(155px, 1fr)); gap: 8px; }
.qa-web-settings small { line-height: 1.55; color: var(--muted); }
.qa-web-settings small.qa-error { color: var(--danger); }
.qa-error { color: var(--danger); }
</style>
