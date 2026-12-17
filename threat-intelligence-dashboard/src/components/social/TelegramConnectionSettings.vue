<template>
  <el-dialog v-model="visible" title="Telegram 连接配置" width="min(580px, 94vw)" :close-on-click-modal="false" destroy-on-close>
    <div class="tg-connection">
      <div class="tg-connection-status">
        <div><span>连接参数</span><el-tag :type="connection.configured ? 'success' : 'info'" effect="plain">{{ !statusLoaded ? '未读取' : connection.configured ? '已保存' : '未配置' }}</el-tag></div>
        <div><span>账号授权</span><el-tag :type="authorized ? 'success' : 'info'" effect="plain">{{ authorizationLabel }}</el-tag></div>
        <el-button :loading="busy === 'load'" :disabled="Boolean(busy)" @click="loadStatus">刷新状态</el-button>
      </div>
      <p v-if="error" class="tg-connection-error" role="alert">{{ error }}</p>
      <p v-if="notice" class="tg-connection-notice" role="status">{{ notice }}</p>

      <section aria-label="连接参数">
        <div class="tg-connection-section-head">
          <h3>连接参数</h3>
          <a href="https://my.telegram.org/apps" target="_blank" rel="noopener noreferrer">获取 API ID / Hash ↗</a>
        </div>
        <p v-if="connection.managed_externally" class="tg-connection-hint">由服务器环境变量管理</p>
        <el-form label-position="top" :disabled="Boolean(busy) || connection.managed_externally" @submit.prevent="saveConnection">
          <div class="tg-connection-grid">
            <el-form-item label="API ID">
              <el-input v-model.trim="form.api_id" inputmode="numeric" maxlength="10" autocomplete="off" placeholder="输入 API ID" />
            </el-form-item>
            <el-form-item label="API Hash">
              <el-input v-model.trim="form.api_hash" type="password" show-password maxlength="32" autocomplete="new-password" :placeholder="connection.api_hash_saved ? '已保存，留空保留' : '输入 32 位 API Hash'" />
            </el-form-item>
          </div>
          <el-form-item label="代理地址（可选）">
            <el-input v-model.trim="form.proxy_url" type="password" show-password maxlength="2048" autocomplete="new-password" :disabled="form.clear_proxy" :placeholder="connection.proxy_saved ? '已配置，留空保留' : 'http://主机:端口'" />
            <el-checkbox v-if="connection.proxy_saved" v-model="form.clear_proxy" @change="clearProxyInput">清除已保存代理</el-checkbox>
          </el-form-item>
          <el-button native-type="submit" type="primary" :loading="busy === 'save'" :disabled="Boolean(busy) || connection.managed_externally">保存连接配置</el-button>
        </el-form>
      </section>

      <section v-if="statusLoaded" aria-label="账号授权">
        <h3>账号授权</h3>
        <div v-if="!connection.dependency_available" class="tg-connection-install" role="note">
          <strong>采集服务器尚未安装账号模式依赖</strong>
          <code>python -m pip install -r requirements-telegram.txt</code>
        </div>
        <p v-else-if="!connection.configured" class="tg-connection-hint">请先保存连接参数</p>
        <template v-else-if="!authorized">
          <el-form v-if="connection.pending_stage === 'none'" label-position="top" :disabled="Boolean(busy)" @submit.prevent="sendCode">
            <el-form-item label="Telegram 手机号">
              <el-input v-model.trim="form.phone_number" inputmode="tel" autocomplete="off" maxlength="24" placeholder="包含 + 和国家区号" />
            </el-form-item>
            <el-button native-type="submit" type="primary" :loading="busy === 'code'" :disabled="!canAuthorize">发送验证码</el-button>
          </el-form>
          <el-form v-else label-position="top" :disabled="Boolean(busy)" @submit.prevent="verifyLogin">
            <p v-if="connection.masked_phone" class="tg-connection-hint">{{ connection.masked_phone }}</p>
            <el-form-item v-if="connection.pending_stage === 'code'" label="Telegram 验证码">
              <el-input v-model.trim="form.code" type="password" show-password inputmode="numeric" autocomplete="one-time-code" maxlength="12" placeholder="输入 Telegram 收到的验证码" />
            </el-form-item>
            <el-form-item v-else label="Telegram 两步验证密码">
              <el-input v-model="form.password" type="password" show-password maxlength="256" autocomplete="new-password" placeholder="输入 Telegram 账号的两步验证密码" />
            </el-form-item>
            <div class="tg-connection-actions">
              <el-button native-type="submit" type="primary" :loading="busy === 'verify'" :disabled="!canAuthorize">验证并登录</el-button>
              <el-button :loading="busy === 'cancel'" :disabled="Boolean(busy)" @click="cancelLogin">取消本次授权</el-button>
            </div>
          </el-form>
        </template>
        <div v-if="connection.session_present" class="tg-connection-actions">
          <el-button v-if="connection.configured && connection.dependency_available && connection.pending_stage === 'none'" :loading="busy === 'test'" :disabled="Boolean(busy)" @click="testConnection">测试现有会话</el-button>
          <el-button type="danger" plain :loading="busy === 'disconnect'" :disabled="Boolean(busy) || disconnectConfirming || connection.managed_externally || connection.pending_stage !== 'none'" @click="disconnectAccount">断开账号</el-button>
        </div>
      </section>

      <section aria-label="在线翻译">
        <div class="tg-connection-section-head">
          <h3 class="tg-connection-actions">在线翻译
            <el-tag :type="translationConfigured ? 'success' : 'info'" effect="plain">{{ !online.loaded ? '未读取' : translationConfigured ? '已保存' : '未配置' }}</el-tag>
          </h3>
          <a v-if="usesVolcengine" href="https://docs.volcengine.com/docs/iam/api-access-key-management?lang=zh" target="_blank" rel="noopener noreferrer">获取 AK 和 SK ↗</a>
          <a v-else href="https://help.aliyun.com/zh/model-studio/get-api-key" target="_blank" rel="noopener noreferrer">百炼北京 · 获取凭据 ↗</a>
        </div>
        <el-form label-position="top" :disabled="Boolean(busy)" @submit.prevent="saveTranslation">
          <el-form-item label="翻译渠道">
            <el-select v-model="online.provider" @change="clearTranslationSecrets">
              <el-option label="火山引擎文本翻译" value="volcengine" />
              <el-option label="阿里云百炼 Qwen-MT Flash" value="qwen-mt-flash" />
            </el-select>
          </el-form-item>
          <div v-if="usesVolcengine" class="tg-connection-grid">
            <el-form-item label="Access Key ID（AK）">
              <el-input v-model.trim="online.access_key_id" type="password" maxlength="256" autocomplete="new-password" :placeholder="translationConfigured ? '填写新 AK 可替换' : '输入 Access Key ID'" />
            </el-form-item>
            <el-form-item label="Secret Access Key（SK）">
              <el-input v-model.trim="online.secret_access_key" type="password" maxlength="256" autocomplete="new-password" :placeholder="translationConfigured ? '填写新 SK 可替换' : '输入 Secret Access Key'" />
            </el-form-item>
          </div>
          <div v-else class="tg-connection-grid">
            <el-form-item label="业务空间 ID">
              <el-input v-model.trim="online.workspace_id" maxlength="63" autocomplete="off" placeholder="llm-…" />
            </el-form-item>
            <el-form-item label="百炼 API Key">
              <el-input v-model.trim="online.api_key" type="password" maxlength="256" autocomplete="new-password" :placeholder="translationConfigured ? '输入新 Key 可替换' : '输入 API Key'" />
            </el-form-item>
          </div>
          <el-button native-type="submit" type="primary" :loading="busy === 'saveTranslation'" :disabled="Boolean(busy) || !canSaveTranslation">保存翻译配置</el-button>
        </el-form>
      </section>
    </div>
    <template #footer><el-button @click="visible = false">关闭</el-button></template>
  </el-dialog>
</template>

<script setup>
import { computed, onBeforeUnmount, reactive, ref, watch } from 'vue'
import { ElMessageBox } from 'element-plus'
import { getAuthHeaders } from '@/composables/useAuth'

const props = defineProps({ modelValue: { type: Boolean, default: false } })
const emit = defineEmits(['update:modelValue', 'updated'])
const visible = computed({ get: () => props.modelValue, set: value => emit('update:modelValue', value) })
const emptyConnection = () => ({ configured: false, api_id: null, api_hash_saved: false, proxy_saved: false, session_present: false, dependency_available: false, authorization: 'unknown', pending_stage: 'none', masked_phone: '', managed_externally: false })
const connection = reactive(emptyConnection())
const statusLoaded = ref(false)
const form = reactive({ api_id: '', api_hash: '', proxy_url: '', clear_proxy: false, phone_number: '', code: '', password: '' })
const emptyOnline = () => ({
  loaded: false, configuredProvider: '', provider: 'volcengine',
  workspace_id: '', api_key: '', access_key_id: '', secret_access_key: '',
})
const online = reactive(emptyOnline())
const usesVolcengine = computed(() => online.provider === 'volcengine')
const translationConfigured = computed(() => online.configuredProvider === online.provider)
const canSaveTranslation = computed(() => usesVolcengine.value
  ? Boolean(online.access_key_id && online.secret_access_key)
  : Boolean(online.workspace_id && online.api_key))
const busy = ref('')
const disconnectConfirming = ref(false)
const error = ref('')
const notice = ref('')
const authorized = computed(() => connection.authorization === 'authorized')
const canAuthorize = computed(() => connection.configured && connection.dependency_available && !busy.value)
const authorizationLabel = computed(() => !statusLoaded.value ? '未读取' : authorized.value ? '已授权' : connection.pending_stage === 'password' ? '等待两步密码' : connection.pending_stage === 'code' ? '等待验证码' : connection.session_present ? '会话待验证' : '未授权')
let controller = null
let requestId = 0

function applyStatus(payload) {
  statusLoaded.value = true
  for (const field of ['configured', 'api_hash_saved', 'proxy_saved', 'session_present', 'dependency_available', 'managed_externally']) {
    if (field in payload) connection[field] = Boolean(payload[field])
  }
  if ('api_id' in payload) connection.api_id = payload.api_id
  if (['authorized', 'not_authorized', 'unknown'].includes(payload.authorization)) connection.authorization = payload.authorization
  if (['none', 'code', 'password'].includes(payload.pending_stage)) connection.pending_stage = payload.pending_stage
  if ('masked_phone' in payload) connection.masked_phone = /[*•…]/.test(payload.masked_phone || '') ? String(payload.masked_phone) : ''
  if (payload.status === 'code_sent') connection.pending_stage = 'code'
  if (payload.status === 'password_required') connection.pending_stage = 'password'
  if (payload.status === 'authorized') { connection.authorization = 'authorized'; connection.pending_stage = 'none' }
}

function clearConfigSecrets() { form.api_hash = ''; form.proxy_url = ''; form.clear_proxy = false }
function clearTranslationSecrets() { online.api_key = ''; online.access_key_id = ''; online.secret_access_key = '' }
function clearLoginInputs() { form.phone_number = ''; form.code = ''; form.password = '' }
function clearProxyInput(value) { if (value) form.proxy_url = '' }
function close() {
  ++requestId
  controller?.abort()
  controller = null
  busy.value = ''
  clearConfigSecrets()
  clearLoginInputs()
  form.api_id = ''
  error.value = ''
  notice.value = ''
  Object.assign(connection, emptyConnection())
  Object.assign(online, emptyOnline())
  statusLoaded.value = false
}

function requestError(status, payload, secrets) {
  let message = typeof payload.detail === 'string' ? payload.detail : ({ 401: '平台登录已过期，请重新登录。', 403: '当前账号没有连接配置权限。', 404: '连接配置接口暂不可用，请刷新后重试。', 409: '连接状态已变化，请刷新后重试。', 422: '请检查输入格式。', 429: '请求过于频繁，请稍后重试。' }[status] || `请求未完成（HTTP ${status}）。`)
  for (const secret of secrets) if (secret) message = message.split(secret).join('[已隐藏]')
  return message.replace(/(?:https?|socks[45]):\/\/[^\s/]+@/gi, '[代理凭据已隐藏]@').replace(/\+[1-9][\d ()-]{5,}\d/g, '[手机号已隐藏]').replace(/\b[a-f0-9]{32,}\b/gi, '[密钥已隐藏]').slice(0, 300)
}

async function request(action, path = '', payload = null, method = 'POST') {
  if (busy.value || !props.modelValue) return null
  const generation = ++requestId
  const current = new AbortController()
  const secrets = [form.api_hash, form.proxy_url, form.phone_number, form.code, form.password, payload?.api_hash, payload?.proxy_url, payload?.phone_number, payload?.code, payload?.password, payload?.api_key]
  secrets.push(payload?.access_key_id, payload?.secret_access_key)
  controller = current
  busy.value = action
  error.value = ''
  notice.value = ''
  try {
    const response = await fetch(`/api/social-monitoring/telegram/account${path}`, {
      method, signal: current.signal, cache: 'no-store',
      headers: getAuthHeaders(payload === null ? {} : { 'Content-Type': 'application/json' }),
      ...(payload === null ? {} : { body: JSON.stringify(payload) }),
    })
    const result = await response.json().catch(() => ({}))
    if (generation !== requestId || current.signal.aborted || !props.modelValue) return null
    if (!response.ok) { error.value = requestError(response.status, result, secrets); return null }
    if (path === '/translation') {
      online.loaded = true
      online.provider = result.provider || 'qwen-mt-flash'
      online.configuredProvider = result.configured ? online.provider : ''
      online.workspace_id = result.workspace_id || ''
    } else applyStatus(result)
    return result
  } catch {
    if (generation === requestId && !current.signal.aborted && props.modelValue) error.value = '连接请求失败，请检查平台服务后重试。'
    return null
  } finally {
    if (generation === requestId) { busy.value = ''; controller = null }
  }
}

async function loadStatus() {
  const result = await request('load', '', null, 'GET')
  if (!result) return
  if (!form.api_id) form.api_id = connection.api_id == null ? '' : String(connection.api_id)
  await request('load', '/translation', null, 'GET')
}

async function saveTranslation() {
  if (!canSaveTranslation.value) return
  const payload = usesVolcengine.value
    ? { provider: online.provider, access_key_id: online.access_key_id, secret_access_key: online.secret_access_key }
    : { provider: online.provider, workspace_id: online.workspace_id, api_key: online.api_key }
  const result = await request('saveTranslation', '/translation', payload, 'PUT')
  if (!result) return
  clearTranslationSecrets()
  notice.value = '翻译配置已保存。'
}

async function saveConnection() {
  if (busy.value || connection.managed_externally) return
  const id = Number(form.api_id)
  if (!/^\d+$/.test(form.api_id) || !Number.isInteger(id) || id <= 0 || id >= 2 ** 31) { error.value = '请输入有效的数字 API ID。'; return }
  if ((!form.api_hash && !connection.api_hash_saved) || (form.api_hash && !/^[a-f0-9]{32}$/i.test(form.api_hash))) { error.value = '请输入 32 位 API Hash；已有配置可留空保留。'; return }
  const result = await request('save', '', { api_id: id, api_hash: form.api_hash, proxy_url: form.proxy_url, clear_proxy: form.clear_proxy }, 'PUT')
  if (!result) return
  clearConfigSecrets()
  notice.value = '连接参数已保存。'
  emit('updated')
}

async function sendCode() {
  if (!canAuthorize.value || authorized.value) return
  const phone = form.phone_number.replace(/[\s()-]/g, '')
  if (!/^\+[1-9]\d{5,14}$/.test(phone)) { error.value = '请输入包含 + 和国家区号的完整手机号。'; return }
  const result = await request('code', '/login/code', { phone_number: phone })
  if (!result) return
  clearLoginInputs()
  notice.value = result.status === 'authorized' ? '账号已授权。' : '验证码已发送，请查看 Telegram 消息或短信。'
  emit('updated')
}

async function verifyLogin() {
  if (!canAuthorize.value) return
  const code = form.code.replace(/\s/g, '')
  if (connection.pending_stage === 'code' && !/^\d{4,12}$/.test(code)) { error.value = '请输入有效的验证码。'; return }
  if (connection.pending_stage === 'password' && !form.password) { error.value = '请输入 Telegram 两步验证密码。'; return }
  const result = await request('verify', '/login/verify', { code: connection.pending_stage === 'code' ? code : '', password: connection.pending_stage === 'password' ? form.password : '' })
  if (!result) return
  clearLoginInputs()
  notice.value = result.status === 'password_required' ? '该账号启用了两步验证，请继续输入 Telegram 两步验证密码。' : result.status === 'authorized' ? '账号授权成功。' : '授权状态已更新。'
  emit('updated')
}

async function testConnection() {
  if (!connection.dependency_available || !connection.session_present) return
  const result = await request('test', '/test')
  if (!result) return
  notice.value = authorized.value ? '连接正常，账号已授权。' : '会话尚未授权，请完成手机号验证。'
  emit('updated')
}

async function cancelLogin() {
  const result = await request('cancel', '/login/cancel')
  if (!result) return
  clearLoginInputs()
  connection.pending_stage = 'none'
  connection.masked_phone = ''
  notice.value = '本次授权已取消，已保存的连接参数仍可使用。'
  emit('updated')
}

async function disconnectAccount() {
  if (busy.value || disconnectConfirming.value || connection.managed_externally || connection.pending_stage !== 'none') return
  disconnectConfirming.value = true
  try {
    await ElMessageBox.confirm('将移除此功能保存在采集服务器上的本地会话，账号模式需要重新授权。连接参数保留，公开网页来源仍可使用。', '断开 Telegram 账号', { confirmButtonText: '断开账号', cancelButtonText: '取消', type: 'warning' })
  } catch { return }
  finally { disconnectConfirming.value = false }
  const result = await request('disconnect', '/session', null, 'DELETE')
  if (!result) return
  clearLoginInputs()
  notice.value = '本地会话已移除，连接参数已保留，可重新进行账号授权。'
  emit('updated')
}

watch(() => props.modelValue, open => { if (open) loadStatus(); else close() }, { immediate: true })
onBeforeUnmount(close)
</script>

<style scoped>
.tg-connection { display:grid; gap:14px; color:#243447; font:14px/1.5 'Inter','PingFang SC','Microsoft YaHei',system-ui,sans-serif; }
.tg-connection-status,.tg-connection-status > div,.tg-connection-actions { display:flex; align-items:center; flex-wrap:wrap; gap:10px; }
.tg-connection-status { gap:8px 16px; padding:8px 10px; border:1px solid #e3e8ee; border-radius:6px; background:#f5f8fc; }
.tg-connection-status > .el-button { margin-left:auto; }
.tg-connection section + section { border-top:1px solid #e3e8ee; padding-top:12px; }
.tg-connection h3 { margin:0 0 10px; font-family:inherit; font-size:15px; font-weight:650; }
.tg-connection-section-head { display:flex; align-items:baseline; justify-content:space-between; gap:8px; }
.tg-connection-section-head a { color:#356d9e; font-size:13px; }
.tg-connection-hint { margin:0 0 10px; color:#647084; font-size:13px; overflow-wrap:anywhere; }
.tg-connection-grid { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:12px; }
.tg-connection :deep(.el-form-item__label),.tg-connection :deep(.el-input__inner),.tg-connection :deep(.el-button) { font-size:14px; }
.tg-connection :deep(.el-button + .el-button) { margin-left:0; }
.tg-connection :deep(.el-form-item) { margin-bottom:14px; }
.tg-connection-error,.tg-connection-notice { margin:0; padding:10px 12px; border:1px solid #e8c4ca; border-radius:6px; background:#fff8f8; color:#ad3c4d; overflow-wrap:anywhere; }
.tg-connection-notice { border-color:#cddfd5; background:#f5faf7; color:#376f55; }
.tg-connection-install { display:grid; gap:6px; padding:12px; border:1px solid #e7dac4; border-radius:6px; background:#fffbf3; color:#765b32; }
.tg-connection-install code { user-select:text; white-space:normal; overflow-wrap:anywhere; }
.tg-connection form + .tg-connection-actions { margin-top:10px; }
@media(max-width:600px) { .tg-connection-grid { grid-template-columns:1fr; gap:0; }.tg-connection-status { gap:10px; }.tg-connection-status > .el-button { margin-left:0; } }
</style>
