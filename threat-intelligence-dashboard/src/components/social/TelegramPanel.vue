<template>
  <el-config-provider :locale="zhCn">
  <div class="tg-page">
    <header v-if="props.manageSources" class="tg-access-heading">
      <h1>Telegram 接入</h1>
      <div class="tg-actions">
        <RouterLink :to="{ name: 'CollectorSites', query: { view: 'access' } }">返回平台接入</RouterLink>
        <RouterLink :to="{ name: 'SocialMonitoring', query: { platform: 'telegram' } }">查看情报</RouterLink>
      </div>
    </header>
    <div v-if="loadError" class="tg-error" role="alert">{{ loadError }}</div>

    <template v-if="!props.manageSources">
        <form class="tg-search" @submit.prevent="search">
          <div class="tg-search-row">
            <el-input v-model.trim="filters.q" clearable maxlength="300" placeholder="搜索原文、图片文字、频道或发送人" aria-label="搜索 Telegram 原文和图片文字"><template #prefix><el-icon><Search /></el-icon></template></el-input>
            <el-date-picker v-model="dateRange" type="daterange" value-format="YYYY-MM-DD" range-separator="—" popper-class="tg-date-range-popper" start-placeholder="开始日期" end-placeholder="结束日期" aria-label="发布时间（北京时间）" title="发布时间（北京时间）" @change="search" />
            <el-button native-type="submit" :loading="loading">搜索</el-button>
            <el-button :icon="Filter" :aria-expanded="filtersOpen" :class="{ 'is-selected': filtersOpen }" @click="filtersOpen = !filtersOpen">筛选<span v-if="advancedFilterCount" class="tg-filter-count">{{ advancedFilterCount }}</span></el-button>
          </div>
          <div v-show="filtersOpen" class="tg-filter-grid">
            <el-select v-model="filters.source_id" clearable filterable placeholder="全部来源" aria-label="来源筛选" @change="search"><el-option v-for="source in sources" :key="source.id" :label="source.title || source.username" :value="String(source.id)" /></el-select>
            <el-select v-model="filters.sender" clearable filterable allow-create default-first-option placeholder="发送人" aria-label="发送人筛选" @change="search"><el-option v-for="item in facets.senders || []" :key="item.value" :label="item.label || item.value" :value="item.value" /></el-select>
            <el-select v-model="filters.value_level" clearable placeholder="全部价值" aria-label="价值筛选" @change="search"><el-option v-for="(label, value) in valueLabels" :key="value" :label="label + '价值'" :value="value" /></el-select>
            <el-select v-model="filters.event_type" clearable placeholder="事件类型" aria-label="事件类型筛选" @change="search"><el-option v-for="(label, value) in eventLabels" :key="value" :label="label" :value="value" /></el-select>
            <el-select v-model="filters.has_media" clearable placeholder="附件" aria-label="附件筛选" @change="changeMediaPresence"><el-option label="有附件" value="true" /><el-option label="无附件" value="false" /></el-select>
            <el-select v-model="filters.media_type" clearable placeholder="附件类型" aria-label="附件类型筛选" @change="changeMediaType"><el-option v-for="(label, value) in mediaLabels" :key="value" :label="label" :value="value" /></el-select>
            <el-select v-model="filters.review_status" clearable placeholder="核验状态" aria-label="核验状态筛选" @change="search"><el-option v-for="(label, value) in reviewLabels" :key="value" :label="label" :value="value" /></el-select>
          </div>
          <div v-if="appliedFilters.length" class="tg-applied">
            <el-tag v-for="item in appliedFilters" :key="item.key" closable effect="plain" @close="clearFilter(item.key)">{{ item.label }}</el-tag>
            <button type="button" class="tg-clear" @click="resetFilters">清除筛选</button>
          </div>
        </form>

        <div class="tg-workspace" :class="{ 'has-facets': facetGroups.length }">
          <section v-loading="loading" class="tg-results" aria-label="消息检索结果">
            <div class="tg-results-head">
              <strong>消息</strong>
              <div class="tg-actions">
                <span class="tg-muted">{{ total }} 条</span>
                <el-button :icon="Refresh" :loading="refreshing" aria-label="刷新消息" title="刷新消息" class="tg-refresh" @click="refresh" />
              </div>
            </div>
            <div v-if="messageError" class="tg-error" role="alert">{{ messageError }}<el-button link type="primary" @click="loadMessages">重试</el-button></div>
            <el-empty v-else-if="!loading && !messages.length" :description="sources.length ? '暂无匹配消息' : '尚未添加来源'" :image-size="44" />
            <div class="tg-feed">
              <article v-for="{ message, media, previews } in feedMessages" :key="message.id" v-ocr-visible="message.id" class="tg-card tg-message">
                <header class="tg-message-head">
                  <div class="tg-message-origin">
                    <a :href="'https://t.me/' + message.source_username" :title="message.source_title || message.source_username" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">{{ message.source_title || message.source_username }}</a>
                    <span v-if="distinctSender(message)">{{ distinctSender(message) }}</span>
                  </div>
                  <time class="tg-message-time" :datetime="message.published_at" title="发布时间">{{ timeLabel(message.published_at) }}</time>
                </header>
                <div class="tg-message-tags">
                  <span v-if="message.event_type !== 'other'" class="tg-kind">{{ eventLabels[message.event_type] || '未分类' }}</span>
                  <span v-if="valueLabels[message.value_level]" class="tg-value" :class="'is-' + message.value_level" title="规则价值">{{ valueLabels[message.value_level] }}价值</span>
                  <button v-if="message.search_match === 'ocr'" type="button" class="tg-ocr-match" @click="showOcr(message, $event)">图片文字命中</button>
                  <CountryTags :countries="message.countries || []" />
                  <span v-if="message.review_status && message.review_status !== 'pending'" class="tg-kind" :class="'is-' + message.review_status">{{ reviewLabels[message.review_status] || '待核验' }}</span>
                </div>
                <div class="tg-message-scroll">
                  <div class="tg-message-content">
                    <p v-if="message.text" class="tg-message-text" :class="{ 'tg-clamp': canExpandMessage(message) && !expandedMessages.has(message.id) }">{{ displayMessageText(message) }}</p>
                    <div v-if="previews.length" class="tg-message-media">
                      <button v-for="(url, index) in previews" :key="index" type="button" class="tg-thumbnail" :aria-label="`放大附件预览 ${index + 1}`" @click="openMediaPreview(message, index)">
                        <img :src="url" alt="公开附件预览" loading="lazy" referrerpolicy="no-referrer" @error="previewFailed($event, url)" />
                      </button>
                    </div>
                    <button v-else-if="!message.text && media.length" type="button" class="tg-attachment tg-file-summary" title="查看附件详情" @click="openMessage(message, 'detail')">
                      <el-icon><Paperclip /></el-icon>{{ media.length }} 个附件
                    </button>
                    <span v-else-if="!message.text" class="tg-muted">暂无正文</span>
                  </div>
                  <div v-if="translationView(message).pending || translationView(message).error" class="tg-language-controls">
                    <span v-if="translationView(message).pending" class="tg-translation-status" role="status">翻译中…</span>
                    <template v-else-if="translationView(message).error"><span class="tg-translation-error" role="alert">{{ translationView(message).error }}</span><button v-if="translationView(message).stale" type="button" class="tg-translation-retry" @click="openMessage(message, 'detail')">刷新详情</button><button v-else type="button" class="tg-translation-retry" @click="retryTranslation(message)">重试</button></template>
                  </div>
                  <section v-if="hasOcrImage(message) && (ocrAvailable || message.ocr?.status === 'done')" class="tg-ocr-section" :class="{ 'is-expanded': expandedOcr.has(String(message.id)) }">
                    <div class="tg-ocr-head">
                      <button v-if="message.ocr?.status === 'done' && !translationView(message).stale" type="button" class="tg-ocr-toggle" :aria-expanded="expandedOcr.has(String(message.id))" @click="toggleOcr(message)">图片文字<el-icon :class="{ 'is-expanded': expandedOcr.has(String(message.id)) }"><ArrowDown /></el-icon></button>
                      <span v-else>图片文字</span><span v-if="message.ocr?.status !== 'done' || translationView(message).stale" class="tg-muted" :title="ocrReason(message)">{{ ocrStatusText(message) }}</span>
                      <button v-if="translationView(message).stale" type="button" class="tg-preview-link" @click="openMessage(message, 'detail')">刷新详情</button>
                      <button v-else-if="['pending', 'failed', 'no_text', 'unavailable'].includes(message.ocr?.status) && canIdentifyImage(message)" type="button" class="tg-preview-link" :disabled="ocrRequestDisabled(message)" :title="ocrReason(message)" @click="requestOcr(message)">{{ message.ocr?.status === 'pending' || message.ocr?.status === 'unavailable' ? '识别' : '重新识别' }}</button>
                      <template v-if="ocrErrors[String(message.id)]"><span class="tg-ocr-error" role="alert" :title="ocrErrors[String(message.id)]">状态更新失败</span><button type="button" class="tg-preview-link" @click="refreshOcrMessage(message.id)">刷新</button></template>
                    </div>
                    <div v-if="expandedOcr.has(String(message.id)) && message.ocr?.status === 'done' && !translationView(message).stale" class="tg-ocr-content">
                      <div class="tg-language-controls"><div class="tg-language-switch" role="group" :aria-label="'消息 ' + message.id + ' 图片文字语言'"><button v-for="language in languages" :key="language.value" type="button" :aria-label="'图片文字：' + language.aria" :aria-pressed="ocrTranslationView(message).language === language.value" :aria-busy="ocrTranslationView(message).pending === language.value" :disabled="translationDisabled(ocrSource(message), language.value, ocrTranslations)" @click="ocrTranslations.select(ocrSource(message), language.value)">{{ language.label }}</button></div><span v-if="ocrTranslationView(message).pending" class="tg-translation-status" role="status">翻译中…</span><template v-else-if="ocrTranslationView(message).error"><span class="tg-translation-error" role="alert">{{ ocrTranslationView(message).error }}</span><button v-if="ocrTranslationView(message).stale" type="button" class="tg-translation-retry" @click="refreshOcrMessage(message.id)">刷新文字</button><button v-else type="button" class="tg-translation-retry" @click="retryOcrTranslation(message)">重试</button></template></div>
                      <p class="tg-message-text tg-ocr-text" tabindex="0" aria-label="识别出的图片文字">{{ ocrTranslationView(message).text }}</p>
                    </div>
                  </section>
                </div>
                <footer class="tg-message-actions">
                  <div class="tg-message-labels">
                    <div v-if="message.text" class="tg-language-switch" role="group" :aria-label="'消息 ' + message.id + ' 正文语言'">
                      <button v-for="language in languages" :key="language.value" type="button" :aria-label="language.aria"
                        :aria-pressed="translationView(message).language === language.value"
                        :aria-busy="translationView(message).pending === language.value"
                        :disabled="translationDisabled(message, language.value)"
                        @click="translations.select(message, language.value)">{{ language.label }}</button>
                    </div>
                    <span v-if="media.length && (message.text || previews.length)" class="tg-attachment"><el-icon><Paperclip /></el-icon>{{ media.length }} 个附件</span>
                  </div>
                  <div class="tg-message-tools">
                    <button v-if="canExpandMessage(message)" type="button" :aria-expanded="expandedMessages.has(message.id)" @click="toggleMessage(message)">{{ expandedMessages.has(message.id) ? '收起' : '展开' }}</button>
                    <a v-if="telegramUrl(message.url)" :href="telegramUrl(message.url)" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">原帖</a>
                    <button type="button" class="tg-open" @click="openMessage(message, 'detail')">详情<el-icon><ArrowRight /></el-icon></button>
                  </div>
                </footer>
              </article>
            </div>
            <el-pagination v-if="total > pageSize" v-model:current-page="page" :page-size="pageSize" :total="total" layout="prev, pager, next" @current-change="loadMessages" />
          </section>
          <aside v-if="facetGroups.length" v-loading="loading" class="tg-facets" :class="{ 'is-open': facetsOpen }" aria-label="快速筛选">
            <button type="button" class="tg-facet-toggle" :aria-expanded="facetsOpen" @click="facetsOpen = !facetsOpen">快速筛选<el-icon><ArrowDown /></el-icon></button>
            <div class="tg-facet-heading"><h2>快速筛选</h2></div>
            <div class="tg-facet-groups">
              <section v-for="group in facetGroups" :key="group.key">
                <h3>{{ group.label }}</h3>
                <div class="tg-facet-items">
                  <div v-for="item in group.items" :key="item.value" class="tg-facet-row" :class="{ 'is-included': String(filters[group.key]) === String(item.value), 'is-excluded': group.excludable && String(filters['exclude_' + group.key]) === String(item.value) }">
                    <button type="button" class="tg-facet-name" :title="'筛选：' + (item.label || item.value)" :aria-pressed="String(filters[group.key]) === String(item.value)" @click="setFacet(group.key, item.value, false)"><span>{{ item.label || item.value }}</span><b>{{ item.count }}</b></button>
                    <button v-if="group.excludable" type="button" class="tg-facet-exclude" :aria-label="'排除 ' + (item.label || item.value)" title="排除" @click="setFacet(group.key, item.value, true)">−</button>
                  </div>
                </div>
              </section>
            </div>
          </aside>
        </div>
    </template>
    <template v-else>
        <section class="tg-card tg-source-panel" aria-label="监测来源">
          <header class="tg-heading">
            <div class="tg-heading-title">
              <h2>监测来源</h2>
              <span v-if="overview.collector" class="tg-status"><i :class="{ 'is-active': metrics.enabled_sources > 0 }"></i>{{ collectorLabel }}</span>
              <el-popover v-if="overview.coverage?.message" placement="bottom-start" :width="300" trigger="click">
                <template #reference><button type="button" class="tg-help" aria-label="监测范围"><el-icon><InfoFilled /></el-icon></button></template>
                <p class="tg-help-text">{{ overview.coverage?.message }}</p>
              </el-popover>
            </div>
            <div class="tg-actions">
              <el-button :icon="Refresh" :loading="refreshing" aria-label="刷新来源" title="刷新来源" class="tg-refresh" @click="refresh" />
              <el-button v-if="isAdmin" @click="connectionSettingsOpen = true">连接配置</el-button>
              <el-button v-if="isAdmin" type="primary" :icon="Plus" @click="editSource()">添加来源</el-button>
            </div>
          </header>
          <div v-if="overview.collector?.account && !accountReady" class="tg-account-note">{{ accountMessage }}</div>
          <el-table :data="sources" table-layout="fixed" empty-text="尚未添加来源" class="tg-source-table">
            <el-table-column label="来源" min-width="210">
              <template #default="{ row }">
                <div class="tg-source-identity">
                  <el-avatar :size="36" class="tg-source-avatar" aria-hidden="true">
                    <img v-if="availablePreviewUrl(row.avatar_url)" :src="availablePreviewUrl(row.avatar_url)" alt="" referrerpolicy="no-referrer" @error="previewFailed($event, row.avatar_url)" />
                    <span v-else>{{ Array.from(row.title || row.username)[0]?.toUpperCase() }}</span>
                  </el-avatar>
                  <div class="tg-source-name">
                    <strong :title="row.title || row.username">{{ row.title || row.username }}</strong>
                    <span class="tg-muted" :title="'@' + row.username">@{{ row.username }}</span>
                  </div>
                </div>
              </template>
            </el-table-column>
            <el-table-column label="频道状态" min-width="128">
              <template #default="{ row }">
                <div class="tg-channel-status">
                  <el-tag :type="channelState(row).tone" size="small" effect="light">{{ channelState(row).label }}</el-tag>
                  <time v-if="row.channel_checked_at" class="tg-muted" :datetime="row.channel_checked_at" title="频道验证时间">{{ timeLabel(row.channel_checked_at) }}</time>
                </div>
              </template>
            </el-table-column>
            <el-table-column label="采集计划" min-width="150">
              <template #default="{ row }">
                <div>{{ modeLabels[row.mode] || row.mode }}</div>
                <div class="tg-muted">{{ row.enabled ? `每 ${row.interval_minutes} 分钟 · ${row.max_messages} 条` : '已停用' }}</div>
              </template>
            </el-table-column>
            <el-table-column label="最近采集" min-width="236">
              <template #default="{ row }">
                <div class="tg-source-check">
                  <el-tag :type="runTone(row.last_status)" size="small" effect="light">{{ runLabel(row.last_status) }}</el-tag>
                  <time v-if="row.last_scan_at" class="tg-muted" :datetime="row.last_scan_at">{{ timeLabel(row.last_scan_at) }}</time>
                </div>
                <div v-if="row.last_error" class="tg-source-error" :title="row.last_error">{{ row.last_error }}</div>
                <div v-else-if="row.enabled && row.next_scan_at" class="tg-muted">下次 {{ timeLabel(row.next_scan_at) }}</div>
              </template>
            </el-table-column>
            <el-table-column label="操作" :width="isAdmin ? 248 : 84">
              <template #default="{ row }">
                <div class="tg-actions tg-source-actions" :class="{ 'is-admin': isAdmin }">
                  <template v-if="isAdmin">
                    <el-button link type="primary" :disabled="Boolean(mutating) || !canScan(row)" :title="scanHint(row)" @click="scanSource(row)">立即采集</el-button>
                    <el-button v-if="row.mode === 'telegram'" link type="primary" :disabled="Boolean(mutating) || !canScan(row)" @click="openHistory(row)">补采历史</el-button>
                  </template>
                  <el-button link class="tg-runs-action" @click="showRuns(row.id)">记录</el-button>
                  <el-dropdown v-if="isAdmin" trigger="click" :disabled="Boolean(mutating)" @command="sourceCommand(row, $event)">
                    <el-button link :disabled="Boolean(mutating)">更多<el-icon><ArrowDown /></el-icon></el-button>
                    <template #dropdown>
                      <el-dropdown-menu>
                        <el-dropdown-item command="edit">编辑</el-dropdown-item>
                        <el-dropdown-item command="toggle">{{ row.enabled ? '停用' : '启用' }}</el-dropdown-item>
                        <el-dropdown-item command="delete" divided>删除</el-dropdown-item>
                      </el-dropdown-menu>
                    </template>
                  </el-dropdown>
                </div>
              </template>
            </el-table-column>
          </el-table>
        </section>
        <details ref="runsPanel" class="tg-runs-fold" :open="runsOpen" @toggle="toggleRuns"><summary>采集记录</summary>
        <section class="tg-card tg-source-panel">
          <div class="tg-section-head"><el-select v-model="runSourceId" clearable filterable placeholder="全部来源" aria-label="扫描记录来源" @change="loadRuns"><el-option v-for="source in sources" :key="source.id" :label="source.title || source.username" :value="String(source.id)" /></el-select><el-button :loading="runsLoading" @click="loadRuns">刷新记录</el-button></div>
          <div v-if="runsError" class="tg-error" role="alert">{{ runsError }}</div>
          <el-table v-loading="runsLoading" :data="runs" table-layout="fixed" empty-text="暂无扫描记录">
            <el-table-column label="来源" min-width="150"><template #default="{ row }">{{ row.source_title || row.source_username || sourceLabel(row.source_id) }}</template></el-table-column>
            <el-table-column label="状态" width="120"><template #default="{ row }"><el-tag :type="runTone(row.status)" effect="plain">{{ runLabel(row.status) }}</el-tag></template></el-table-column>
            <el-table-column label="开始 / 完成" width="180"><template #default="{ row }">{{ timeLabel(row.started_at) }}<div class="tg-muted">{{ timeLabel(row.finished_at) }}</div></template></el-table-column>
            <el-table-column label="采集统计" min-width="200">
              <template #default="{ row }">
                <div v-if="row.stats?.history_from" class="tg-muted">历史补采 {{ row.stats.history_from }} — {{ row.stats.history_to }}</div>
                <span v-for="stat in runStats(row.stats)" :key="stat.key" class="tg-run-stat">{{ stat.label }} {{ stat.value }}</span>
                <span v-if="!runStats(row.stats).length" class="tg-muted">尚无统计</span>
                <div v-if="row.stats?.history_from && row.stats.batch_limit_reached" class="tg-muted">已达到 {{ row.stats.history_limit }} 条读取上限</div>
              </template>
            </el-table-column>
            <el-table-column label="异常原因" min-width="240"><template #default="{ row }"><span class="tg-source-error">{{ row.error || '—' }}</span></template></el-table-column>
          </el-table>
        </section>
        </details>
    <el-dialog v-model="historyOpen" title="补采历史消息" class="tg-dialog" width="min(480px, 94vw)" :close-on-click-modal="!mutating" :close-on-press-escape="!mutating" :show-close="!mutating">
      <el-form class="tg-editor-form" label-position="top" :disabled="Boolean(mutating)" @submit.prevent="submitHistory">
        <p v-if="historySource" class="tg-history-source"><strong>{{ historySource.title || historySource.username }}</strong><span class="tg-muted">@{{ historySource.username }}</span></p>
        <el-form-item label="日期范围（北京时间）">
          <el-date-picker v-model="historyDates" type="daterange" value-format="YYYY-MM-DD" range-separator="—" popper-class="tg-date-range-popper"
            start-placeholder="开始日期" end-placeholder="结束日期" aria-label="历史补采日期范围" />
        </el-form-item>
        <el-form-item label="读取上限（条）">
          <el-input-number v-model="historyLimit" :min="1" :max="500" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button :disabled="Boolean(mutating)" @click="historyOpen = false">取消</el-button>
        <el-button type="primary" :loading="Boolean(mutating)" :disabled="historyDates?.length !== 2" @click="submitHistory">开始补采</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="sourceEditorOpen" :title="sourceForm.id ? '编辑公开来源' : '添加公开来源'" class="tg-dialog" width="min(560px, 94vw)" :close-on-click-modal="!savingSource" :close-on-press-escape="!savingSource" :show-close="!savingSource">
      <el-form class="tg-editor-form" label-position="top" :disabled="savingSource" @submit.prevent="saveSource">
        <el-form-item v-if="!sourceForm.id" label="添加方式">
          <el-radio-group v-model="sourceEntryMode">
            <el-radio-button value="link">填写链接</el-radio-button>
            <el-radio-button value="account">从账号选择</el-radio-button>
          </el-radio-group>
        </el-form-item>
        <el-form-item v-if="sourceEntryMode === 'account'" label="公开频道和群组">
          <div class="tg-account-source-picker">
            <template v-if="accountCanCollect">
              <el-select
                v-if="accountSourceList?.items.length"
                v-model="selectedAccountUsernames"
                multiple filterable collapse-tags
                placeholder="按名称或用户名搜索并选择"
                aria-label="选择要监测的公开频道和群组"
                :loading="accountSourcesLoading"
              >
                <el-option
                  v-for="item in accountSourceList.items"
                  :key="item.username"
                  :value="item.username"
                  :label="`${item.title} · @${item.username} · ${item.kind === 'channel' ? '频道' : '群组'}${savedSourceNames.has(item.username) ? ' · 已添加' : ''}`"
                  :disabled="savedSourceNames.has(item.username)"
                />
              </el-select>
              <p v-if="accountSourceList && !accountSourceList.items.length" class="tg-muted">列表中没有可添加的公开频道或群组。</p>
              <p v-if="accountSourceError" class="tg-source-error" role="alert">{{ accountSourceError }}</p>
              <p v-if="accountSourceList?.truncated" class="tg-muted">最近 500 个对话</p>
              <el-button link type="primary" :loading="accountSourcesLoading" @click="loadAccountSources">
                {{ accountSourceList ? '刷新频道列表' : '读取频道列表' }}
              </el-button>
            </template>
            <template v-else>
              <p class="tg-muted">{{ accountMessage }}</p>
              <el-button link type="primary" @click="connectionSettingsOpen = true">连接配置</el-button>
            </template>
          </div>
        </el-form-item>
        <template v-else>
          <el-form-item label="公开链接或用户名"><el-input v-model.trim="sourceForm.username" :disabled="Boolean(sourceForm.id)" placeholder="@channel_name 或 https://t.me/channel_name" maxlength="200" /></el-form-item>
          <div class="tg-form-grid">
            <el-form-item label="显示名称（可选）"><el-input v-model.trim="sourceForm.title" maxlength="120" /></el-form-item>
            <el-form-item label="采集模式"><el-select v-model="sourceForm.mode"><el-option v-for="(label, value) in modeLabels" :key="value" :label="label" :value="value" /></el-select></el-form-item>
          </div>
          <div v-if="sourceForm.mode === 'telegram' && !accountReady" class="tg-account-note"><span>{{ accountMessage }}</span><el-button v-if="isAdmin" link type="primary" @click="connectionSettingsOpen = true">连接配置</el-button></div>
        </template>
        <div class="tg-form-grid"><el-form-item label="扫描间隔（分钟）"><el-input-number v-model="sourceForm.interval_minutes" :min="5" :max="1440" /></el-form-item><el-form-item label="每轮最多消息数"><el-input-number v-model="sourceForm.max_messages" :min="1" :max="500" /></el-form-item></div>
        <div class="tg-form-grid">
          <el-form-item label="关注词"><el-input v-model="sourceForm.include_terms" type="textarea" :rows="3" placeholder="每行一个，留空采集全部" /></el-form-item>
          <el-form-item label="排除词"><el-input v-model="sourceForm.exclude_terms" type="textarea" :rows="3" placeholder="每行一个" /></el-form-item>
        </div>
        <el-form-item label="定时监测"><el-switch v-model="sourceForm.enabled" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button :disabled="savingSource" @click="sourceEditorOpen = false">取消</el-button>
        <el-button type="primary" :loading="savingSource" :disabled="sourceEntryMode === 'account' && (!accountCanCollect || !selectedAccountUsernames.length || accountSourcesLoading)" @click="saveSource">
          {{ sourceEntryMode === 'account' && selectedAccountUsernames.length ? `添加 ${selectedAccountUsernames.length} 个来源` : '保存来源' }}
        </el-button>
      </template>
    </el-dialog>
    <TelegramConnectionSettings v-if="isAdmin" v-model="connectionSettingsOpen" @updated="refreshAccountSettings" />
    </template>

    <el-drawer v-if="!props.manageSources" v-model="messageOpen" title="消息详情" :size="drawerTab === 'context' ? 'min(880px, 96vw)' : 'min(760px, 96vw)'" @closed="closeMessage">
      <div v-loading="detailLoading" class="tg-detail">
        <div v-if="detailError" class="tg-error" role="alert">{{ detailError }}</div>
        <template v-if="selectedMessage">
          <div class="tg-section-head"><div><h2>{{ selectedMessage.source_title || selectedMessage.source_username }}</h2><p class="tg-muted">{{ selectedMessage.sender || '未提供发送人' }} · {{ timeLabel(selectedMessage.published_at) }}</p><p v-if="selectedMessage.first_seen_at" class="tg-muted">收录 {{ timeLabel(selectedMessage.first_seen_at) }}</p></div><a v-if="telegramUrl(selectedMessage.url)" :href="telegramUrl(selectedMessage.url)" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">原帖 ↗</a></div>
          <el-tabs v-model="drawerTab" @tab-change="onDetailTabChange">
            <el-tab-pane label="消息正文" name="detail">
              <div class="tg-tags"><el-tag :type="valueTone(selectedMessage.value_level)">{{ valueLabels[selectedMessage.value_level] || '未标注' }}价值</el-tag><el-tag type="info">{{ eventLabels[selectedMessage.event_type] || selectedMessage.event_type }}</el-tag><el-tag :type="reviewTone(selectedMessage.review_status)">{{ reviewLabels[selectedMessage.review_status] || '待核验' }}</el-tag></div>
              <div class="tg-language-controls tg-detail-language">
                <div class="tg-language-switch" role="group" aria-label="详情正文语言"><button v-for="language in languages" :key="language.value" type="button" :aria-label="language.aria" :aria-pressed="translationView(selectedMessage).language === language.value" :aria-busy="translationView(selectedMessage).pending === language.value" :disabled="translationDisabled(selectedMessage, language.value)" @click="translations.select(selectedMessage, language.value)">{{ language.label }}</button></div>
                <span v-if="translationView(selectedMessage).pending" class="tg-translation-status" role="status">翻译中…</span>
                <template v-else-if="translationView(selectedMessage).error"><span class="tg-translation-error" role="alert">{{ translationView(selectedMessage).error }}</span><button v-if="translationView(selectedMessage).stale" type="button" class="tg-translation-retry" @click="openMessage(selectedMessage, 'detail')">刷新详情</button><button v-else type="button" class="tg-translation-retry" @click="retryTranslation(selectedMessage)">重试</button></template>
              </div>
              <p class="tg-message-text tg-detail-text">{{ translationView(selectedMessage).text || '未取得可展示正文，仅保留消息元数据' }}</p>
              <div v-if="selectedMessage.matched_terms?.length" class="tg-reasons"><span>规则命中</span><el-tag v-for="(term, index) in selectedMessage.matched_terms" :key="index" type="info" size="small">{{ term }}</el-tag></div>
              <div v-if="messagePreviews(selectedMessage).length" class="tg-gallery tg-detail-gallery">
                <button v-for="(url, index) in messagePreviews(selectedMessage)" :key="index" type="button" class="tg-thumbnail" :aria-label="`放大附件预览 ${index + 1}`" @click="openMediaPreview(selectedMessage, index)">
                  <img :src="url" alt="公开附件预览" loading="lazy" referrerpolicy="no-referrer" @error="previewFailed($event, url)" />
                </button>
              </div>
              <ul v-if="messageMedia(selectedMessage).some(media => !mediaPreviewUrl(media))" class="tg-media">
                <li v-for="(media, index) in messageMedia(selectedMessage).filter(media => !mediaPreviewUrl(media))" :key="index">
                  <span>{{ media.file_name || mediaLabel(media.type) }}</span>
                  <small>{{ [media.mime_type, fileSize(media.size)].filter(Boolean).join(' · ') || '暂无预览' }}</small>
                </li>
              </ul>
              <section v-if="hasOcrImage(selectedMessage)" class="tg-ocr-detail">
                <div class="tg-ocr-head"><h3>图片文字</h3><span class="tg-muted">{{ ocrStatusText(selectedMessage) }}</span><button v-if="translationView(selectedMessage).stale" type="button" class="tg-preview-link" @click="openMessage(selectedMessage, 'detail')">刷新详情</button><button v-else-if="canIdentifyImage(selectedMessage)" type="button" class="tg-preview-link" :disabled="ocrRequestDisabled(selectedMessage)" @click="requestOcr(selectedMessage)">{{ selectedMessage.ocr?.status === 'pending' || selectedMessage.ocr?.status === 'unavailable' ? '识别' : '重新识别' }}</button></div>
                <p v-if="ocrReason(selectedMessage)" class="tg-ocr-reason" role="status">{{ ocrReason(selectedMessage) }}</p>
                <template v-if="selectedMessage.ocr?.status === 'done' && !translationView(selectedMessage).stale">
                  <div class="tg-language-controls tg-detail-language"><div class="tg-language-switch" role="group" aria-label="详情图片文字语言"><button v-for="language in languages" :key="language.value" type="button" :aria-label="'图片文字：' + language.aria" :aria-pressed="ocrTranslationView(selectedMessage).language === language.value" :aria-busy="ocrTranslationView(selectedMessage).pending === language.value" :disabled="translationDisabled(ocrSource(selectedMessage), language.value, ocrTranslations)" @click="ocrTranslations.select(ocrSource(selectedMessage), language.value)">{{ language.label }}</button></div><span v-if="ocrTranslationView(selectedMessage).pending" class="tg-translation-status" role="status">翻译中…</span><template v-else-if="ocrTranslationView(selectedMessage).error"><span class="tg-translation-error" role="alert">{{ ocrTranslationView(selectedMessage).error }}</span><button v-if="ocrTranslationView(selectedMessage).stale" type="button" class="tg-translation-retry" @click="refreshOcrMessage(selectedMessage.id)">刷新文字</button><button v-else type="button" class="tg-translation-retry" @click="retryOcrTranslation(selectedMessage)">重试</button></template></div>
                  <p class="tg-message-text tg-detail-text">{{ ocrTranslationView(selectedMessage).text }}</p>
                </template>
              </section>
              <details :key="selectedMessage.id" class="tg-review"><summary>消息标注</summary><el-form label-position="top"><el-form-item label="相关性"><el-radio-group v-model="reviewForm.status" :disabled="reviewing"><el-radio-button v-for="(label, value) in reviewLabels" :key="value" :value="value">{{ label }}</el-radio-button></el-radio-group></el-form-item><el-form-item label="标注备注"><el-input v-model="reviewForm.note" :disabled="reviewing" type="textarea" :rows="4" maxlength="2000" show-word-limit placeholder="记录核验依据" /></el-form-item><el-button type="primary" :loading="reviewing" :disabled="detailLoading || Boolean(detailError) || !reviewVersionReady" @click="saveReview">保存标注</el-button></el-form><p v-if="selectedMessage.reviewed_at" class="tg-muted">{{ selectedMessage.reviewer || '核验人' }} · {{ timeLabel(selectedMessage.reviewed_at) }}</p></details>
            </el-tab-pane>
            <el-tab-pane label="前后文" name="context">
              <div class="tg-section-head">
                <span class="tg-muted">同来源已收录消息 · 前后各 {{ contextWindow }} 条</span>
                <el-button :disabled="relatedLoading || contextWindow >= 50 || !(contextData.has_before || contextData.has_after)" @click="expandContext">扩大范围</el-button>
              </div>
            </el-tab-pane>
          </el-tabs>
          <section v-if="drawerTab === 'context'" ref="relatedRoot" v-loading="relatedLoading" class="tg-related">
            <div v-if="relatedError" class="tg-error" role="alert">{{ relatedError }}<el-button link @click="loadContext">重试</el-button></div>
            <el-empty v-else-if="!relatedLoading && !relatedMessages.length" description="当前范围暂无已存消息" />
            <article v-for="{ item, previews } in relatedMessages" :key="item.id" class="tg-card tg-related-message" :class="{ 'is-anchor': String(item.id) === String(selectedMessage.id) }">
              <header class="tg-related-head">
                <div>
                  <strong>{{ item.source_title || item.source_username }}</strong>
                  <el-tag v-if="String(item.id) === String(selectedMessage.id)" size="small">当前消息</el-tag>
                </div>
                <time class="tg-message-time" :datetime="item.published_at">{{ timeLabel(item.published_at) }}</time>
              </header>
              <p v-if="distinctSender(item)" class="tg-related-sender">{{ distinctSender(item) }}</p>
              <p v-if="item.text" class="tg-message-text tg-related-text">{{ item.text }}</p>
              <div v-if="previews.length" class="tg-gallery tg-related-media">
                <button v-for="(url, index) in previews" :key="index" type="button" class="tg-thumbnail" :aria-label="`放大附件预览 ${index + 1}`" @click="openMediaPreview(item, index)">
                  <img :src="url" alt="公开附件预览" loading="lazy" referrerpolicy="no-referrer" @error="previewFailed($event, url)" />
                </button>
              </div>
              <footer class="tg-related-foot">
                <small v-if="messageMedia(item).length" class="tg-muted">{{ messageMedia(item).length }} 个附件</small>
                <a v-if="telegramUrl(item.url)" :href="telegramUrl(item.url)" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">原帖 ↗</a>
              </footer>
            </article>
          </section>
        </template>
      </div>
    </el-drawer>
    <el-dialog v-if="!props.manageSources" v-model="mediaPreviewOpen" title="附件预览" width="min(1040px, 94vw)" append-to-body class="tg-image-dialog">
      <div class="tg-large-preview"><img v-if="currentPreviewUrl && !failedPreviews.has(currentPreviewUrl)" :src="currentPreviewUrl" alt="公开附件缩略图放大预览" referrerpolicy="no-referrer" @error="previewFailed($event, currentPreviewUrl)" /><div v-else class="tg-preview-unavailable"><el-icon><Paperclip /></el-icon><p>预览暂不可用</p></div></div>
      <template #footer><div class="tg-preview-footer"><span v-if="previewImages.length > 1">{{ previewIndex + 1 }} / {{ previewImages.length }}</span><div v-if="previewImages.length > 1" class="tg-actions"><el-button :disabled="previewIndex === 0" @click="previewIndex--">上一张</el-button><el-button :disabled="previewIndex >= previewImages.length - 1" @click="previewIndex++">下一张</el-button></div><el-button @click="mediaPreviewOpen = false">关闭</el-button></div></template>
    </el-dialog>
  </div>
  </el-config-provider>
</template>

<script setup>
import zhCn from 'element-plus/es/locale/lang/zh-cn'
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Search, Filter, Refresh, Plus, InfoFilled, ArrowDown, ArrowRight, Paperclip } from '@element-plus/icons-vue'
import { getAuthHeaders, isCurrentUserAdmin } from '@/composables/useAuth'
import { requestJson } from '@/composables/requestJson'
import { formatShanghaiDateTime } from '@/composables/useShanghaiTime'
import { useTelegramTranslations } from '@/composables/useTelegramTranslations'
import CountryTags from '@/components/CountryTags.vue'
import TelegramConnectionSettings from '@/components/social/TelegramConnectionSettings.vue'

const props = defineProps({ manageSources: Boolean })
const route = useRoute()
const expandedMessages = ref(new Set())
function displayMessageText(message) { const value = translationView(message).text; return expandedMessages.value.has(message.id) ? value : value.replace(/\n[ \t]*\n+/g, '\n') }
function canExpandMessage(message) {
  const text = translationView(message).text
  return text.length > 220 || text.split('\n').filter(line => line.trim()).length > 3
}
function toggleMessage(message) { if (expandedMessages.value.has(message.id)) expandedMessages.value.delete(message.id); else expandedMessages.value.add(message.id) }
function senderLabel(message) { return message.sender && message.sender.replace(/^@/, '').toLowerCase() !== String(message.source_username || '').toLowerCase() ? message.sender : message.sender ? '频道发布' : '未提供用户名' }
function distinctSender(message) { const sender = senderLabel(message); return ['频道发布', '未提供用户名'].includes(sender) ? '' : sender }
const isAdmin = computed(isCurrentUserAdmin)
const connectionSettingsOpen = ref(false)
const valueLabels = { high: '高', medium: '中', low: '低' }
const eventLabels = { data_leak: '数据泄露', attack: '攻击活动', vulnerability: '漏洞', other: '其他' }
const mediaLabels = { photo: '图片', video: '视频', document: '文件', audio: '音频', voice: '语音', sticker: '贴纸', other: '其他附件' }
const reviewLabels = { pending: '待核验', relevant: '相关线索', false_positive: '误报' }
const modeLabels = { public_preview: '公开网页', telegram: '账号模式' }
const languages = [
  { value: 'original', label: '原文', aria: '显示原文' },
  { value: 'zh-CN', label: '中文', aria: '显示中文译文' },
  { value: 'en', label: '英文', aria: '显示英文译文' },
]
const translations = useTelegramTranslations((url, options) => fetch(url, { ...options, headers: getAuthHeaders(options.headers) }))
const ocrTranslations = useTelegramTranslations((url, options) => fetch(url, { ...options, headers: getAuthHeaders(options.headers) }), 'ocr')
const translationView = translations.view
function translationDisabled(message, language, engine = translations) {
  if (language === 'original') return false
  return !message.text?.trim() || !/^[a-f0-9]{64}$/i.test(message.content_version || '')
    || engine.view(message).stale || engine.view(message).pending === language
}
function retryTranslation(message) { return translations.select(message, translationView(message).retryLanguage) }
function ocrSource(message) {
  const ready = message.ocr?.status === 'done' && !translationView(message).stale
  return { id: message.id, text: ready ? message.ocr.text || '' : '', content_version: ready ? message.ocr.content_version || '' : '' }
}
function ocrTranslationView(message) { return ocrTranslations.view(ocrSource(message)) }
function retryOcrTranslation(message) { return ocrTranslations.select(ocrSource(message), ocrTranslationView(message).retryLanguage) }
function syncMessageTranslations(items) { translations.sync(items); ocrTranslations.sync(items.map(ocrSource)) }
const filtersOpen = ref(false)
const appliedQuery = ref('')
const facetsOpen = ref(false)
const overview = ref({})
const sources = ref([])
const messages = ref([])
const feedMessages = computed(() => messages.value.map(message => ({ message, media: messageMedia(message), previews: messagePreviews(message) })))
const facets = ref({})
const total = ref(0)
const page = ref(1)
const pageSize = 20
const loading = ref(false)
const refreshing = ref(false)
const loadError = ref('')
const messageError = ref('')
const filters = reactive({ q: '', source_id: '', exclude_source_id: '', sender: '', exclude_sender: '', value_level: '', event_type: '', has_media: '', media_type: '', review_status: '' })
const dateRange = ref([])
const advancedFilterCount = computed(() => Object.entries(filters).filter(([key, value]) => key !== 'q' && value != null && value !== '').length)
const appliedFilters = computed(() => {
  const labels = { q: '搜索', source_id: '来源', exclude_source_id: '排除来源', sender: '发送人', exclude_sender: '排除发送人', value_level: '价值', event_type: '事件', has_media: '附件', media_type: '附件类型', review_status: '核验' }
  const items = Object.entries({ ...filters, q: appliedQuery.value }).filter(([, value]) => value != null && value !== '').map(([key, value]) => {
    let text = value
    if (key.endsWith('source_id')) text = sourceLabel(value)
    else if (key === 'value_level') text = valueLabels[value]
    else if (key === 'event_type') text = eventLabels[value]
    else if (key === 'media_type') text = mediaLabels[value]
    else if (key === 'review_status') text = reviewLabels[value]
    else if (key === 'has_media') text = value === 'true' ? '有附件' : '无附件'
    return { key, label: labels[key] + '：' + text }
  })
  if (dateRange.value?.length === 2) items.push({ key: 'date', label: dateRange.value.join(' — ') })
  return items
})
function clearFilter(key) {
  if (key === 'date') dateRange.value = []
  else filters[key] = ''
  search()
}
const runsOpen = ref(false)
const runsPanel = ref(null)
const runs = ref([])
const runSourceId = ref('')
const runsLoading = ref(false)
const runsError = ref('')
const sourceEditorOpen = ref(false)
const savingSource = ref(false)
const sourceEntryMode = ref('link')
const accountSourceList = ref(null)
const accountSourcesLoading = ref(false)
const accountSourceError = ref('')
const selectedAccountUsernames = ref([])
const savedSourceNames = computed(() => new Set(sources.value.map(source => source.username)))
let accountSourceRequest = 0
const mutating = ref('')
const historySource = ref(null)
const historyDates = ref([])
const historyLimit = ref(500)
const historyOpen = computed({
  get: () => Boolean(historySource.value),
  set: open => { if (!open) historySource.value = null },
})
const sourceForm = reactive({ id: '', username: '', title: '', mode: 'public_preview', enabled: true, interval_minutes: 30, max_messages: 100, include_terms: '', exclude_terms: '' })
const messageOpen = ref(false)
const selectedMessage = ref(null)
const drawerTab = ref('detail')
const detailLoading = ref(false)
const detailError = ref('')
const relatedLoading = ref(false)
const relatedRoot = ref(null)
const relatedError = ref('')
const contextWindow = ref(10)
const contextData = ref({ items: [] })
const reviewForm = reactive({ status: 'pending', note: '' })
const reviewing = ref(false)
const reviewVersionReady = computed(() => /^[a-f0-9]{64}$/i.test(selectedMessage.value?.content_version || ''))
const failedPreviews = ref(new Set())
const mediaPreviewOpen = ref(false)
const previewImages = ref([])
const previewIndex = ref(0)
const currentPreviewUrl = computed(() => previewImages.value[previewIndex.value] || '')
const expandedOcr = ref(new Set())
const ocrSubmitting = ref(new Set())
const ocrErrors = reactive({})
const visibleOcrIds = new Set()
const ocrReads = new Map()
let ocrObserver = null
let ocrTimer = null
let ocrPolling = false
const lifecycle = new AbortController()
let messageRequest = 0
let detailRequest = 0
let relatedRequest = 0
let runRequest = 0
let overviewRequest = 0
let contextShownWindow = 0
let timer = null
let disposed = false
let polling = false

const metrics = computed(() => overview.value.metrics || {})
const ocrAvailable = computed(() => Boolean(overview.value.ocr?.available ?? overview.value.features?.ocr))
const ocrRuntimeReason = computed(() => overview.value.ocr?.reason || overview.value.ocr?.error || '识别服务未就绪')
const accountReady = computed(() => Boolean(overview.value.collector?.account?.ready))
const accountCanCollect = computed(() => {
  const account = overview.value.collector?.account || {}
  return Boolean(account.configured && account.session_present && account.dependency_available)
})
const accountMessage = computed(() => {
  const account = overview.value.collector?.account
  if (!account) return '尚未读取账号状态。'
  if (!isAdmin.value) return '等待管理员授权'
  if (!account.dependency_available) return '账号采集依赖未安装'
  if (!account.configured || !account.session_present) return '账号未授权'
  if (account.authorization === 'unauthorized') return '账号会话已失效'
  return '会话待验证'
})
const collectorLabel = computed(() => {
  const collector = overview.value.collector
  if (!collector) return '尚未读取'
  if (collector.stopping) return '正在停止'
  if (collector.current_run) return `采集中 · 排队 ${collector.queued || 0} 项`
  if (metrics.value.enabled_sources === 0) return collector.worker_running ? '无启用来源' : '无启用来源 · 调度未运行'
  return collector.worker_running ? '等待下一轮' : '调度未运行'
})
function labeledFacets(name, labels) {
  const counts = new Map((facets.value[name] || []).map((item) => [item.value, item.count]))
  return Object.entries(labels).map(([value, label]) => ({ value, label, count: counts.get(value) || 0 }))
}
const facetGroups = computed(() => [
  { key: 'value_level', label: '价值', items: labeledFacets('value_levels', { high: '高价值', medium: '中价值', low: '低价值' }) },
  { key: 'media_type', label: '附件类型', items: labeledFacets('media_types', mediaLabels) },
  { key: 'event_type', label: '事件类型', items: labeledFacets('event_types', eventLabels) },
  { key: 'source_id', label: '来源', items: facets.value.sources || [], excludable: true },
  { key: 'sender', label: '发送人', items: facets.value.senders || [], excludable: true },
].map((group) => ({ ...group, items: group.items.filter((item) => Number(item.count) > 0) }))
  .filter(group => group.items.length))
const relatedMessages = computed(() => (contextData.value.items || []).map(item => ({
  item,
  previews: messagePreviews(item),
})))
const timeLabel = (value) => formatShanghaiDateTime(value) || '—'
const sourceLabel = (id) => { const source = sources.value.find((item) => String(item.id) === String(id)); return source?.title || source?.username || String(id) }
const valueTone = (value) => ({ high: 'danger', medium: 'warning', low: 'info' }[value] || 'info')
const reviewTone = (value) => ({ relevant: 'success', false_positive: 'info', pending: 'warning' }[value] || 'info')
const runLabel = (value) => ({ queued: '排队中', running: '执行中', completed: '已完成', completed_limited: '完成 · 覆盖有限', partial: '部分完成', failed: '采集失败', unavailable: '来源不可读', link_invalid: '链接失效', restricted: '访问受限', config_required: '待配置', rate_limited: '访问限流', deferred: '已延期', cancelled: '已取消' }[value] || value || '尚未扫描')
const runTone = (value) => ({ completed: 'success', completed_limited: 'success', failed: 'danger', link_invalid: 'danger', restricted: 'warning', unavailable: 'warning', config_required: 'warning', rate_limited: 'warning', partial: 'warning' }[value] || 'info')
const channelStates = {
  available: { label: '可访问', tone: 'success' },
  account_banned: { label: '采集账号被封禁', tone: 'danger' },
  platform_restricted: { label: '全平台访问受限', tone: 'danger' },
  restricted: { label: '访问受限', tone: 'warning' },
  web_restricted: { label: '网页访问受限', tone: 'warning' },
  web_unavailable: { label: '网页预览不可用', tone: 'warning' },
  link_invalid: { label: '链接失效', tone: 'danger' },
  unavailable: { label: '频道不可用', tone: 'warning' },
  unknown: { label: '待验证', tone: 'info' },
}
const channelState = (source) => channelStates[source.channel_status] || channelStates.unknown
const mediaLabel = (type) => mediaLabels[type] || ({ image: '图片', animation: '视频', video_note: '视频' }[type]) || '附件'
const terms = (text) => [...new Set(String(text || '').split(/\r?\n/).map((item) => item.trim()).filter(Boolean))]
const api = (path, options = {}) => requestJson(`/api/social-monitoring/telegram${path}`, { ...options, signal: lifecycle.signal, headers: getAuthHeaders({ ...(options.body ? { 'Content-Type': 'application/json' } : {}), ...options.headers }) })

function hasOcrImage(message) {
  return Number(message.ocr?.images_total || 0) > 0 || (message.ocr?.status && message.ocr.status !== 'unavailable')
    || (message.media || []).some((item) => ['photo', 'video'].includes(item.type) || safePreviewUrl(item.preview_url))
}
function canIdentifyImage(message) {
  return Number(message.ocr?.images_total || 0) > 0
    || (message.media || []).some((item) => safePreviewUrl(item.preview_url))
}
function ocrRequestDisabled(message) {
  return !ocrAvailable.value || !canIdentifyImage(message) || message.ocr?.status === 'processing' || ocrSubmitting.value.has(String(message.id))
}
function ocrStatusText(message) {
  if (translationView(message).stale) return '内容已更新'
  const status = message.ocr?.status || 'unavailable'
  if (['pending', 'processing'].includes(status) && !ocrAvailable.value) return '识别未就绪'
  const label = { unavailable: '暂无可识别图片', pending: '待识别', processing: '识别中', done: '已识别', no_text: '未识别到文字', failed: '识别失败' }[status] || '状态未知'
  return status === 'processing' && message.ocr?.images_total > 0 ? `${label} ${message.ocr.images_processed || 0}/${message.ocr.images_total}` : label
}
function ocrReason(message) {
  if (translationView(message).stale) return '消息内容已更新，请刷新详情后查看图片文字。'
  return ocrErrors[String(message.id)] || message.ocr?.error
    || (!ocrAvailable.value && ['pending', 'processing', 'unavailable'].includes(message.ocr?.status) ? ocrRuntimeReason.value : '')
}
function toggleOcr(message) {
  const id = String(message.id)
  if (expandedOcr.value.has(id)) expandedOcr.value.delete(id)
  else expandedOcr.value.add(id)
}
async function showOcr(message, event) {
  const card = event.currentTarget.closest('.tg-message')
  expandedOcr.value.add(String(message.id))
  await nextTick()
  card.querySelector('.tg-ocr-text')?.focus()
}
function pendingVisibleOcr() {
  if (props.manageSources || disposed || typeof document === 'undefined' || document.hidden || !ocrAvailable.value) return []
  const candidates = messageOpen.value
    ? (drawerTab.value === 'detail' && selectedMessage.value ? [selectedMessage.value] : [])
    : messages.value.filter((item) => visibleOcrIds.has(String(item.id)))
  return candidates.filter((item) => ['pending', 'processing'].includes(item.ocr?.status) && !translationView(item).stale).slice(0, 6)
}
function stopOcrReads(all = false) {
  for (const [id, entry] of ocrReads) {
    if (all || entry.background) { entry.controller.abort(); ocrReads.delete(id) }
  }
}
function scheduleOcrPoll() {
  if (ocrTimer) clearTimeout(ocrTimer)
  ocrTimer = null
  if (!pendingVisibleOcr().length) { stopOcrReads(); return }
  if (!ocrPolling) ocrTimer = setTimeout(pollOcr, 3000)
}
async function pollOcr() {
  ocrTimer = null
  const targets = pendingVisibleOcr()
  if (!targets.length || ocrPolling) return
  ocrPolling = true
  try { await Promise.all(targets.map((item) => refreshOcrMessage(item.id, true))) }
  finally { ocrPolling = false; scheduleOcrPoll() }
}
const vOcrVisible = {
  mounted(element, binding) {
    const id = String(binding.value)
    element.dataset.ocrMessageId = id
    if (typeof IntersectionObserver === 'undefined') visibleOcrIds.add(id)
    else {
      if (!ocrObserver) ocrObserver = new IntersectionObserver((entries) => {
        for (const entry of entries) {
          const messageId = entry.target.dataset.ocrMessageId
          if (entry.isIntersecting) visibleOcrIds.add(messageId)
          else visibleOcrIds.delete(messageId)
        }
        scheduleOcrPoll()
      })
      ocrObserver.observe(element)
    }
    scheduleOcrPoll()
  },
  unmounted(element) { visibleOcrIds.delete(element.dataset.ocrMessageId); ocrObserver?.unobserve(element); scheduleOcrPoll() },
}
function applyOcrMessage(detail) {
  const id = String(detail.id)
  const index = messages.value.findIndex((item) => String(item.id) === id)
  if (index >= 0) {
    const previous = messages.value[index]
    messages.value[index] = previous.content_version === detail.content_version
      ? { ...previous, ocr: detail.ocr }
      : { ...previous, ...detail, search_match: previous.search_match }
  }
  if (String(selectedMessage.value?.id) === id) {
    if (selectedMessage.value.content_version === detail.content_version) selectedMessage.value = { ...selectedMessage.value, ocr: detail.ocr }
    else detailError.value = '消息正文已更新，请重新打开详情后核验。'
  }
  syncMessageTranslations([detail])
  delete ocrErrors[id]
}
function refreshOcrMessage(messageId, background = false) {
  const id = String(messageId)
  if (disposed) return Promise.resolve()
  if (ocrReads.has(id)) {
    if (!background) ocrReads.get(id).background = false
    return ocrReads.get(id).promise
  }
  const entry = { controller: new AbortController(), promise: null, background }
  ocrReads.set(id, entry)
  entry.promise = (async () => {
    try {
      const response = await fetch(`/api/social-monitoring/telegram/messages/${encodeURIComponent(id)}`, { headers: getAuthHeaders(), signal: entry.controller.signal })
      const detail = await response.json().catch(() => ({}))
      if (disposed || entry.controller.signal.aborted || ocrReads.get(id) !== entry) return
      if (!response.ok || String(detail.id) !== id) throw new Error(typeof detail.detail === 'string' ? detail.detail : '图片文字状态读取失败')
      applyOcrMessage(detail)
    } catch (error) { if (!disposed && !entry.controller.signal.aborted) ocrErrors[id] = error.message }
    finally {
      if (ocrReads.get(id) === entry) ocrReads.delete(id)
      if (!ocrPolling) scheduleOcrPoll()
    }
  })()
  return entry.promise
}
async function requestOcr(message) {
  const id = String(message.id)
  if (ocrRequestDisabled(message)) return
  ocrSubmitting.value.add(id)
  delete ocrErrors[id]
  ocrReads.get(id)?.controller.abort()
  ocrReads.delete(id)
  try {
    const response = await fetch(`/api/social-monitoring/telegram/messages/${encodeURIComponent(id)}/ocr`, { method: 'POST', headers: getAuthHeaders(), signal: lifecycle.signal })
    const payload = await response.json().catch(() => ({}))
    if (disposed) return
    if (response.status === 409) {
      await refreshOcrMessage(id)
      ElMessage.info(typeof payload.detail === 'string' ? payload.detail : '识别任务正在处理，请稍后查看。')
      return
    }
    if (!response.ok || String(payload.id) !== id) throw new Error(typeof payload.detail === 'string' ? payload.detail : '图片文字识别未能启动')
    applyOcrMessage(payload)
    ElMessage.success('图片文字识别任务已提交')
  } catch (error) { if (!disposed) { ocrErrors[id] = error.message; ElMessage.error(error.message) } }
  finally { ocrSubmitting.value.delete(id); scheduleOcrPoll() }
}

function telegramUrl(value) {
  try {
    const url = new URL(value)
    return url.protocol === 'https:' && url.hostname === 't.me' && !url.username && !url.password && !url.port
      && !url.search && !url.hash && /^\/(?:s\/)?[A-Za-z][A-Za-z0-9_]{4,31}(?:\/\d+)?\/?$/.test(url.pathname) ? url.href : ''
  } catch { return '' }
}
function safePreviewUrl(value) {
  if (typeof value !== 'string') return ''
  const prefix = 'data:image/jpeg;base64,'
  if (value.startsWith(prefix)) {
    const encoded = value.slice(prefix.length)
    return encoded.length <= Math.ceil(192 * 1024 / 3) * 4 && /^\/9j\/[A-Za-z0-9+/]*={0,2}$/.test(encoded) ? value : ''
  }
  if (value.length > 4096 || /[\u0000-\u0020\u007f]/.test(value)) return ''
  return /^https:\/\/(?:cdn[1-5]\.cdn-telegram\.org|cdn[14]\.telesco\.pe)\/file\/[A-Za-z0-9_-]+(?:\.[A-Za-z0-9]{1,8})?$/.test(value) ? value : ''
}
function mediaPreviewUrl(media) {
  return availablePreviewUrl(media?.preview_url)
}
function availablePreviewUrl(value) {
  const url = safePreviewUrl(value)
  return url && !failedPreviews.value.has(url) ? url : ''
}
function previewFailed(event, fallback) {
  const url = safePreviewUrl(event?.target?.currentSrc || event?.target?.src || fallback)
  if (url) failedPreviews.value.add(url)
}
function messageMedia(message) {
  return message.album_media?.length ? message.album_media : (message.media || [])
}
function messagePreviews(message) {
  return messageMedia(message).map(mediaPreviewUrl).filter(Boolean)
}
function openMediaPreview(message, index) {
  const urls = messagePreviews(message)
  if (!urls.length) return
  previewImages.value = urls
  previewIndex.value = Math.min(index, urls.length - 1)
  mediaPreviewOpen.value = true
}
function fileSize(value) {
  const size = Number(value)
  if (!Number.isFinite(size) || size <= 0) return ''
  return size < 1024 ? `${size} B` : size < 1024 ** 2 ? `${(size / 1024).toFixed(1)} KB` : `${(size / 1024 ** 2).toFixed(1)} MB`
}
function runStats(stats) {
  const labels = { received: '读取', inserted: '新增', updated: '更新', unchanged: '未变', filtered: '排除', invalid: '无效', errors: '异常', previews_saved: '预览', previews_missing: '缺预览' }
  return Object.entries(stats || {}).filter(([key, value]) => labels[key] && typeof value === 'number').map(([key, value]) => ({ key, label: labels[key], value }))
}
async function loadOverview() {
  const requestId = ++overviewRequest
  const [status, items] = await Promise.all([api('/status'), api('/sources')])
  if (disposed || requestId !== overviewRequest) return
  overview.value = status
  sources.value = items
  loadError.value = ''
  scheduleOcrPoll()
}
async function loadMessages() {
  const requestId = ++messageRequest
  loading.value = true
  messageError.value = ''
  const params = new URLSearchParams({ page: String(page.value), page_size: String(pageSize) })
  Object.entries(filters).forEach(([key, value]) => { if (value != null && value !== '') params.set(key, String(value)) })
  if (dateRange.value?.length === 2) {
    params.set('date_from', new Date(`${dateRange.value[0]}T00:00:00+08:00`).toISOString())
    params.set('date_to', new Date(`${dateRange.value[1]}T23:59:59.999+08:00`).toISOString())
  }
  try {
    const payload = await api(`/messages?${params}`)
    if (disposed || requestId !== messageRequest) return
    messages.value = payload.items || []
    syncMessageTranslations(messages.value)
    appliedQuery.value = params.get('q') || ''
    facets.value = payload.facets || {}
    total.value = payload.total || 0
    page.value = payload.page || 1
    scheduleOcrPoll()
  } catch (error) { if (!disposed && requestId === messageRequest) { messageError.value = error.message; messages.value = []; total.value = 0; facets.value = {} } }
  finally { if (requestId === messageRequest) loading.value = false }
}
function search() { page.value = 1; loadMessages() }
function resetFilters() { Object.keys(filters).forEach((key) => { filters[key] = '' }); dateRange.value = []; search() }
function clearExclusion(key) { filters[key] = ''; search() }
function changeMediaPresence() { if (filters.has_media === 'false') filters.media_type = ''; search() }
function changeMediaType() { if (filters.media_type && filters.has_media === 'false') filters.has_media = ''; search() }
function setFacet(key, value, excluded) {
  const field = excluded ? `exclude_${key}` : key
  const other = excluded ? key : `exclude_${key}`
  filters[field] = String(filters[field]) === String(value) ? '' : String(value)
  if (['source_id', 'sender'].includes(key) && String(filters[other]) === String(value)) filters[other] = ''
  if (key === 'media_type' && filters.media_type && filters.has_media === 'false') filters.has_media = ''
  search()
}
async function refresh() {
  if (refreshing.value) return
  refreshing.value = true
  try {
    await loadOverview()
    if (!props.manageSources) await loadMessages()
    else if (runsOpen.value) await loadRuns()
  }
  catch (error) { if (!disposed) loadError.value = error.message }
  finally { refreshing.value = false }
}
function showRuns(id) { runSourceId.value = String(id); runsOpen.value = true; loadRuns(); nextTick(() => runsPanel.value?.scrollIntoView({ behavior: 'smooth', block: 'start' })) }
function toggleRuns(event) { const opening = event.target.open && !runsOpen.value; runsOpen.value = event.target.open; if (opening) loadRuns() }
async function loadRuns() {
  const requestId = ++runRequest
  runsLoading.value = true
  runsError.value = ''
  try {
    const payload = await api(`/runs${runSourceId.value ? `?source_id=${encodeURIComponent(runSourceId.value)}` : ''}`)
    if (!disposed && requestId === runRequest) runs.value = payload
  } catch (error) { if (!disposed && requestId === runRequest) runsError.value = error.message }
  finally { if (requestId === runRequest) runsLoading.value = false }
}
function resetAccountSourceList() {
  accountSourceRequest += 1
  accountSourceList.value = null
  accountSourcesLoading.value = false
  accountSourceError.value = ''
  selectedAccountUsernames.value = []
}
async function refreshAccountSettings() {
  resetAccountSourceList()
  await refresh()
}
function editSource(source = null) {
  sourceEntryMode.value = 'link'
  resetAccountSourceList()
  Object.assign(sourceForm, { id: source?.id || '', username: source?.username || '', title: source?.title || '', mode: source?.mode || 'public_preview', enabled: source?.enabled ?? true, interval_minutes: source?.interval_minutes || 30, max_messages: source?.max_messages || 100, include_terms: (source?.include_terms || []).join('\n'), exclude_terms: (source?.exclude_terms || []).join('\n') })
  sourceEditorOpen.value = true
}
async function loadAccountSources() {
  if (!accountCanCollect.value || accountSourcesLoading.value) return
  const requestId = ++accountSourceRequest
  accountSourcesLoading.value = true
  accountSourceError.value = ''
  try {
    const result = await api('/account/sources')
    if (disposed || requestId !== accountSourceRequest || !sourceEditorOpen.value) return
    accountSourceList.value = result
    const available = new Set(result.items.map(item => item.username))
    selectedAccountUsernames.value = selectedAccountUsernames.value.filter(username =>
      available.has(username) && !savedSourceNames.value.has(username))
  } catch (error) {
    if (!disposed && requestId === accountSourceRequest && sourceEditorOpen.value) {
      accountSourceError.value = error.message
    }
  } finally {
    if (requestId === accountSourceRequest) accountSourcesLoading.value = false
  }
}
watch([sourceEditorOpen, sourceEntryMode, accountCanCollect], ([open, mode, ready]) => {
  if (open && mode === 'account' && ready && !accountSourceList.value) loadAccountSources()
})
async function saveSource() {
  if (savingSource.value) return
  const fromAccount = sourceEntryMode.value === 'account'
  if (fromAccount && accountSourcesLoading.value) return
  const chosen = fromAccount
    ? (accountSourceList.value?.items || []).filter(item =>
      selectedAccountUsernames.value.includes(item.username) && !savedSourceNames.value.has(item.username))
    : [null]
  if (fromAccount && (!accountCanCollect.value || !chosen.length)) {
    ElMessage.warning('请选择尚未添加的公开频道或群组')
    return
  }
  if (!fromAccount && !sourceForm.username) { ElMessage.warning('请输入公开 username 或 t.me 链接'); return }
  const includeTerms = terms(sourceForm.include_terms)
  const excludeTerms = terms(sourceForm.exclude_terms)
  if ([includeTerms, excludeTerms].some((items) => items.length > 50 || items.some((item) => item.length > 100))) {
    ElMessage.warning('关键词和排除词每组最多 50 个，每个不超过 100 字符'); return
  }
  if (!Number.isInteger(sourceForm.interval_minutes) || sourceForm.interval_minutes < 5 || sourceForm.interval_minutes > 1440
    || !Number.isInteger(sourceForm.max_messages) || sourceForm.max_messages < 1 || sourceForm.max_messages > 500) {
    ElMessage.warning('扫描间隔需为 5–1440 分钟，每轮消息数需为 1–500 的整数'); return
  }
  savingSource.value = true
  let added = 0
  try {
    const { id, ...config } = sourceForm
    const fields = { ...config, include_terms: includeTerms, exclude_terms: excludeTerms }
    for (const item of chosen) {
      const payload = item ? { ...fields, username: item.username, title: item.title, mode: 'telegram' } : fields
      const saved = await api(id ? `/sources/${encodeURIComponent(id)}` : '/sources', {
        method: id ? 'PUT' : 'POST',
        body: JSON.stringify(payload),
      })
      if (disposed) return
      if (item) {
        sources.value.unshift(saved)
        selectedAccountUsernames.value = selectedAccountUsernames.value.filter(username => username !== item.username)
        added += 1
      }
    }
    sourceEditorOpen.value = false
    ElMessage.success(fromAccount ? `已添加 ${added} 个来源` : '来源已保存')
    await loadOverview()
  } catch (error) {
    if (disposed) return
    ElMessage.error(added ? `已添加 ${added} 个来源。${error.message}` : error.message)
    if (fromAccount && sourceEditorOpen.value) {
      try { await loadOverview() } catch { /* Keep the saved entries and allow a retry. */ }
      selectedAccountUsernames.value = selectedAccountUsernames.value.filter(username => !savedSourceNames.value.has(username))
    }
  }
  finally { savingSource.value = false }
}
function canScan(source) { return source.enabled && !['queued', 'running'].includes(source.last_status) && (source.mode !== 'telegram' || accountCanCollect.value) }
function scanHint(source) { return !source.enabled ? '先启用来源' : ['queued', 'running'].includes(source.last_status) ? '该来源已有采集任务' : source.mode === 'telegram' && !accountCanCollect.value ? '请在采集主机完成账号配置与登录' : '立即采集近期公开消息' }
async function mutateSource(source, action, body, method = 'POST') {
  if (mutating.value) return
  mutating.value = String(source.id)
  try {
    await api(`/sources/${encodeURIComponent(source.id)}${action}`, { method, ...(body ? { body: JSON.stringify(body) } : {}) })
    ElMessage.success(method === 'DELETE' ? '来源已删除' : '来源状态已更新')
    await loadOverview()
    if (runsOpen.value) await loadRuns()
  } catch (error) { if (!disposed) ElMessage.error(error.message) }
  finally { mutating.value = '' }
}
function openHistory(source) {
  historyDates.value = []
  historyLimit.value = 500
  historySource.value = source
}
function submitHistory() {
  if (!historySource.value || historyDates.value?.length !== 2) return
  if (!Number.isInteger(historyLimit.value) || historyLimit.value < 1 || historyLimit.value > 500) {
    ElMessage.warning('每次最多读取 1–500 条消息')
    return
  }
  const [date_from, date_to] = historyDates.value
  return scanSource(historySource.value, { date_from, date_to, max_messages: historyLimit.value })
}
async function scanSource(source, history = null) {
  if (mutating.value) return
  mutating.value = String(source.id)
  try {
    const action = history ? 'history' : 'scan'
    const response = await fetch(`/api/social-monitoring/telegram/sources/${encodeURIComponent(source.id)}/${action}`, {
      method: 'POST',
      signal: lifecycle.signal,
      headers: getAuthHeaders(history ? { 'Content-Type': 'application/json' } : {}),
      ...(history ? { body: JSON.stringify(history) } : {}),
    })
    const payload = await response.json().catch(() => ({}))
    if (response.status === 409) {
      let refreshed = false
      try { await loadOverview(); refreshed = true } catch (error) { if (!disposed) loadError.value = error.message }
      await loadRuns()
      const current = refreshed && sources.value.find((item) => String(item.id) === String(source.id))
      if (current && !current.enabled) ElMessage.warning('该来源已停用，请先启用后再采集。')
      else if (current && ['queued', 'running'].includes(current.last_status)) ElMessage.info('该来源已有采集任务，请查看扫描记录。')
      else ElMessage.warning(typeof payload.detail === 'string' ? payload.detail : '本次未启动采集，请查看来源状态和扫描记录。')
      return
    }
    if (!response.ok) throw new Error(typeof payload.detail === 'string' ? payload.detail : `采集请求失败（HTTP ${response.status}）`)
    if (history) {
      historyOpen.value = false
      ElMessage.success('历史补采已排队')
      showRuns(source.id)
    } else {
      ElMessage.success('采集已排队，可在扫描记录查看结果')
    }
    await loadOverview()
    if (!history) await loadRuns()
  } catch (error) { if (!disposed) ElMessage.error(error.message) }
  finally { mutating.value = '' }
}
function toggleSource(source) {
  const config = Object.fromEntries(['username', 'title', 'mode', 'interval_minutes', 'max_messages', 'include_terms', 'exclude_terms'].map((key) => [key, source[key]]))
  return mutateSource(source, '', { ...config, enabled: !source.enabled }, 'PUT')
}
function sourceCommand(source, action) {
  if (action === 'edit') editSource(source)
  if (action === 'toggle') return toggleSource(source)
  if (action === 'delete') return deleteSource(source)
}
async function deleteSource(source) {
  try { await ElMessageBox.confirm(`停止监测并删除“${source.title || source.username}”的来源配置，已采集消息和扫描记录仍会保留。确定继续吗？`, '删除来源', { confirmButtonText: '删除', cancelButtonText: '取消', type: 'warning' }) }
  catch { return }
  await mutateSource(source, '', null, 'DELETE')
}
async function openMessage(message, tab) {
  const requestId = ++detailRequest
  ++relatedRequest
  selectedMessage.value = message
  drawerTab.value = tab
  contextWindow.value = 10
  contextShownWindow = 0
  contextData.value = { items: [] }
  Object.assign(reviewForm, { status: message.review_status || 'pending', note: message.review_note || '' })
  messageOpen.value = true
  detailLoading.value = true
  detailError.value = ''
  try {
    const detail = await api(`/messages/${encodeURIComponent(message.id)}`)
    if (disposed || requestId !== detailRequest) return
    selectedMessage.value = detail
    const listed = messages.value.findIndex((item) => String(item.id) === String(detail.id))
    if (listed >= 0) messages.value[listed] = { ...messages.value[listed], ...detail }
    syncMessageTranslations([detail])
    scheduleOcrPoll()
    Object.assign(reviewForm, { status: detail.review_status || 'pending', note: detail.review_note || '' })
    if (drawerTab.value === 'context') await loadContext()
  } catch (error) { if (!disposed && requestId === detailRequest) detailError.value = error.message }
  finally { if (requestId === detailRequest) detailLoading.value = false }
}
function closeMessage() { ++detailRequest; ++relatedRequest; selectedMessage.value = null; detailLoading.value = false; relatedLoading.value = false; scheduleOcrPoll() }
function onDetailTabChange() { if (!detailLoading.value) loadContext() }
async function loadContext() {
  scheduleOcrPoll()
  if (!selectedMessage.value || drawerTab.value !== 'context') return
  const requestId = ++relatedRequest
  const id = selectedMessage.value.id
  const requestedWindow = contextWindow.value
  relatedLoading.value = true
  relatedError.value = ''
  try {
    const payload = await api(`/messages/${encodeURIComponent(id)}/context?before=${requestedWindow}&after=${requestedWindow}`)
    if (disposed || requestId !== relatedRequest || String(selectedMessage.value?.id) !== String(id)) return
    contextData.value = payload
    await nextTick()
    if (requestId === relatedRequest && drawerTab.value === 'context' && requestedWindow > contextShownWindow) {
      const anchor = relatedRoot.value?.querySelector('.is-anchor')
      const body = relatedRoot.value?.closest('.el-drawer__body')
      if (anchor && body) {
        body.scrollTo({ top: Math.max(0, body.scrollTop + anchor.getBoundingClientRect().top - body.getBoundingClientRect().top - Math.min(180, body.clientHeight / 3)), behavior: 'auto' })
        contextShownWindow = requestedWindow
      }
    }
  } catch (error) { if (!disposed && requestId === relatedRequest) relatedError.value = error.message }
  finally { if (requestId === relatedRequest) relatedLoading.value = false }
}
function expandContext() { contextWindow.value = Math.min(50, contextWindow.value + 10); loadContext() }
async function saveReview() {
  if (reviewing.value || !selectedMessage.value || !reviewVersionReady.value) return
  const id = selectedMessage.value.id, generation = detailRequest
  const isCurrent = () => !disposed && generation === detailRequest && String(selectedMessage.value?.id) === String(id)
  const payload = { ...reviewForm, content_version: selectedMessage.value.content_version }
  reviewing.value = true
  try {
    const response = await fetch(`/api/social-monitoring/telegram/messages/${encodeURIComponent(id)}/review`, { method: 'POST', signal: lifecycle.signal, headers: getAuthHeaders({ 'Content-Type': 'application/json' }), body: JSON.stringify(payload) })
    const updated = await response.json().catch(() => ({}))
    if (response.status === 409) {
      const message = '消息内容已变更，请刷新详情后重新核验。当前备注已保留，未自动提交。'
      if (isCurrent()) detailError.value = message
      ElMessage.warning(message)
      return
    }
    if (!response.ok) throw new Error(typeof updated.detail === 'string' ? updated.detail : `核验保存失败（HTTP ${response.status}）`)
    if (isCurrent() && selectedMessage.value?.content_version === payload.content_version) selectedMessage.value = updated
    ElMessage.success('消息标注已保存')
    await Promise.all([loadMessages(), loadOverview()])
  } catch (error) { if (!disposed) ElMessage.error(error.message) }
  finally { reviewing.value = false }
}
async function poll() {
  if (document.hidden || disposed || polling || refreshing.value) return
  polling = true
  const previous = JSON.stringify(metrics.value)
  try {
    await loadOverview()
    if (props.manageSources && runsOpen.value) await loadRuns()
    else if (!props.manageSources && previous !== JSON.stringify(metrics.value) && !loading.value) await loadMessages()
  } catch (error) { if (!disposed) loadError.value = error.message }
  finally { polling = false }
}
function openLinkedMessage() {
  const id = typeof route.query.message === 'string' ? route.query.message : ''
  if (props.manageSources || disposed || !id || id.length > 100) return
  const tab = route.query.view === 'context' ? 'context' : 'detail'
  if (messageOpen.value && selectedMessage.value?.id === id) {
    if (drawerTab.value !== tab) { drawerTab.value = tab; loadContext() }
    return
  }
  return openMessage({ id }, tab)
}
watch(() => [route.query.message, route.query.view], openLinkedMessage)
onMounted(() => {
  refresh().then(openLinkedMessage)
  timer = window.setInterval(poll, 15_000)
  if (!props.manageSources) document.addEventListener('visibilitychange', scheduleOcrPoll)
})
onBeforeUnmount(() => {
  disposed = true; lifecycle.abort(); translations.dispose(); ocrTranslations.dispose()
  if (timer) window.clearInterval(timer)
  if (ocrTimer) clearTimeout(ocrTimer)
  ocrObserver?.disconnect(); stopOcrReads(true); document.removeEventListener('visibilitychange', scheduleOcrPoll)
})
</script>

<style scoped>
.tg-page {
  color-scheme:light;
  --bg:#f7f8fa; --surface:#fff; --fg:#243247; --muted:#647084; --border:#e2e6ed; --accent:#356d9e; --danger:#bc4554; --warning:#a27238;
  --el-color-primary:#356d9e; --el-color-primary-light-3:#7395b6; --el-color-primary-light-5:#a6bfd6; --el-color-primary-light-7:#cbdcea; --el-color-primary-light-8:#dce8f2; --el-color-primary-light-9:#edf4fa; --el-color-primary-dark-2:#285d89;
  --el-color-info:#647084; --el-color-info-light-9:#f4f5f7; --el-color-info-light-8:#e9ecf1;
  --el-text-color-primary:#243247; --el-text-color-regular:#39485d; --el-text-color-secondary:#647084; --el-text-color-placeholder:#768194;
  --el-bg-color:#fff; --el-bg-color-page:#f7f8fa; --el-bg-color-overlay:#fff;
  --el-fill-color-blank:#fff; --el-fill-color:#edf0f4; --el-fill-color-light:#f3f5f8; --el-fill-color-lighter:#f8f9fb; --el-fill-color-dark:#e4e9ef; --el-fill-color-darker:#dce3eb;
  --el-border-color:#dce2ea; --el-border-color-light:#e2e6ed; --el-border-color-lighter:#e9edf2;
  --el-mask-color:#ffffffc9; --el-mask-color-extra-light:#ffffff99;
  --el-font-size-base:14px; --el-font-size-small:14px; --el-font-size-extra-small:14px;
}
.tg-page { display:grid; grid-template-columns:minmax(0,1fr); min-width:0; color:var(--fg); font:14px/1.5 'Inter','PingFang SC','Microsoft YaHei',system-ui,sans-serif; }
.tg-page h1,.tg-page h2,.tg-page h3 { font-family:inherit; }
.tg-access-heading,.tg-heading,.tg-heading-title,.tg-actions,.tg-section-head,.tg-results-head,.tg-message-head,.tg-message-actions,.tg-related-head { display:flex; align-items:center; gap:12px; }
.tg-access-heading,.tg-heading,.tg-section-head,.tg-results-head { justify-content:space-between; }
.tg-access-heading { flex-wrap:wrap; margin-bottom:12px; }
.tg-access-heading h1 { margin:0; font-size:23px; line-height:1.25; font-weight:650; }
.tg-access-heading a { color:var(--accent); text-decoration:none; }
.tg-access-heading a:hover { text-decoration:underline; }
.tg-heading { padding:2px 0 10px; }
.tg-heading-title { min-width:0; gap:8px; flex-wrap:wrap; }
.tg-heading h2 { margin:0; font-size:16px; font-weight:650; }
.tg-help { display:grid; place-items:center; width:26px; height:26px; border:0; background:transparent; color:var(--muted); font-size:15px; cursor:pointer; }
.tg-help:hover { color:var(--fg); }.tg-help-text { font-size:14px; line-height:1.7; margin:8px 0; }
.tg-status { display:inline-flex; align-items:center; gap:9px; color:var(--muted); font-size:14px; }
.tg-status i { width:6px; height:6px; background:#93a0b3; border-radius:50%; }.tg-status i.is-active { background:#488b70; }
.tg-heading > .tg-actions { gap:8px; }
.tg-actions :deep(.el-button + .el-button) { margin-left:0; }
.tg-page :deep(.el-button) { min-height:34px; font-size:14px; border-radius:6px; }
.tg-page :deep(.el-button--primary:not(.is-link):not(.is-text):not(.is-plain)) { color:#fff; font-weight:500; }
.tg-refresh { padding-inline:10px; }
.tg-muted,.tg-page small { color:var(--muted); font-size:14px; line-height:1.5; }
.tg-card { min-width:0; border:1px solid var(--border); border-radius:8px; background:var(--surface); }
.tg-error { padding:12px 16px; border:1px solid #e8c4ca; border-radius:6px; color:#ad3c4d; font-size:14px; overflow-wrap:anywhere; }
.tg-search { margin-bottom:12px; padding:10px; border:1px solid var(--border); border-radius:8px; background:var(--surface); }
.tg-search-row { display:grid; grid-template-columns:minmax(140px,1fr) 255px auto auto; gap:8px; align-items:center; }
.tg-search :deep(.el-input__wrapper),.tg-search :deep(.el-select__wrapper) { min-height:36px; box-shadow:inset 0 0 0 1px var(--border); background:#fff; border-radius:6px; font-size:14px; }
.tg-search :deep(.el-input__inner) { font-size:15px; }
.tg-search :deep(.el-range-editor.el-input__wrapper) { width:100%; min-width:0; padding-inline:12px; }
.tg-search :deep(.el-range-input),.tg-search :deep(.el-range-separator) { font-size:14px; }
.tg-search-row :deep(.el-button) { height:36px; padding-inline:14px; margin:0; }
.tg-search-row :deep(.el-input__prefix) { margin-right:6px; color:#7e8a9c; }
.tg-search-row .is-selected { color:var(--accent); border-color:#c9d9e8; background:#edf4fa; }
.tg-filter-count { margin-left:6px; color:var(--accent); }
.tg-filter-grid { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:10px; padding-top:12px; }
.tg-applied { display:flex; align-items:center; flex-wrap:wrap; gap:8px; margin-top:10px; }
.tg-applied :deep(.el-tag) { height:28px; max-width:100%; font-size:14px; }.tg-applied :deep(.el-tag__content) { overflow:hidden; text-overflow:ellipsis; }
.tg-clear { padding:4px 2px; color:var(--muted); border:0; background:transparent; font:inherit; cursor:pointer; }.tg-clear:hover { color:var(--fg); }
.tg-workspace { display:grid; grid-template-columns:minmax(0,1fr); align-items:start; gap:12px; }
.tg-workspace.has-facets { grid-template-columns:minmax(0,1fr) 216px; }
.tg-results { min-width:0; min-height:180px; overflow:hidden; }
.tg-results-head { min-height:43px; padding:0 4px 6px; }
.tg-results-head strong { font-size:15px; font-weight:650; }
.tg-results-head .tg-muted { font-variant-numeric:tabular-nums; }
.tg-feed,.tg-related { display:grid; grid-template-columns:minmax(0,1fr); gap:10px; }
.tg-feed:empty { display:none; }
.tg-message { display:grid; grid-template-rows:auto auto minmax(0,1fr) auto; gap:5px; height:184px; box-sizing:border-box; padding:12px 16px; }.tg-message:hover { background:#fcfdff; }
.tg-message-head { min-height:24px; gap:12px; }
.tg-message-origin { display:flex; align-items:center; gap:9px; min-width:0; flex:1; }
.tg-message-origin a { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; color:var(--fg); font-size:16px; font-weight:650; }
.tg-message-tags { display:flex; align-items:center; gap:8px; min-width:0; overflow-x:auto; font-size:13px; }
.tg-message-tags > * { flex:none; white-space:nowrap; }.tg-message-tags :deep(.country-tags) { flex-wrap:nowrap; }
.tg-message-origin button { min-width:0; font-size:16px; font-weight:600; line-height:1.5; text-align:left; color:#263950; background:none; border:0; padding:0; cursor:pointer; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.tg-message-origin button:hover { color:#285f8d; }.tg-message-origin span { max-width:150px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.tg-message-origin span,.tg-message-time { color:var(--muted); font-size:13px; }
.tg-message-time { flex:none; font-variant-numeric:tabular-nums; }
.tg-message-scroll { min-width:0; min-height:0; overflow:auto; }
.tg-message-content { display:flex; align-items:flex-start; gap:12px; }
.tg-message-text { font-family:inherit; font-size:15px; line-height:1.65; white-space:pre-line; overflow-wrap:anywhere; color:#34455c; margin:0; min-width:0; flex:1; }
.tg-clamp { display:-webkit-box; -webkit-line-clamp:2; -webkit-box-orient:vertical; overflow:hidden; }
.tg-message-media { display:flex; gap:6px; min-width:0; max-width:100%; overflow-x:auto; scrollbar-width:thin; }
.tg-message-text + .tg-message-media { max-width:42%; }
.tg-message-media .tg-thumbnail { flex:none; width:82px; height:60px; overflow:hidden; background:#eef2f6; }
.tg-message-media .tg-thumbnail img { width:100%; height:100%; object-fit:cover; }
.tg-message-media .tg-thumbnail:focus-visible { outline-offset:-2px; }
.tg-thumbnail { display:block; width:fit-content; max-width:100%; padding:0; border:0; border-radius:5px; background:transparent; cursor:zoom-in; }
.tg-thumbnail:focus-visible { outline:2px solid var(--accent); outline-offset:2px; }
.tg-thumbnail img { display:block; width:auto; height:auto; max-width:100%; max-height:120px; border-radius:inherit; }
.tg-gallery { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); place-items:start; gap:6px; width:min(100%,720px); }
.tg-gallery .tg-thumbnail img { max-height:180px; }
.tg-gallery .tg-thumbnail:first-child { grid-column:1 / -1; }
.tg-gallery .tg-thumbnail:first-child img { max-height:min(420px,60vh); }
.tg-detail-gallery { margin-top:12px; }
.tg-message-actions { min-height:28px; gap:8px 12px; justify-content:space-between; align-items:flex-end; }
.tg-message-labels,.tg-tags { display:flex; flex-wrap:wrap; align-items:center; gap:10px; font-size:14px; }.tg-tags { margin:12px 0; }
.tg-kind { color:#63748a; }.tg-kind.is-relevant { color:#34705d; }
.tg-value { color:#855d23; border-radius:4px; background:#fff6e8; padding:1px 6px; font-size:13px; }.tg-value.is-high { color:#a23543; background:#fbecf0; }.tg-value.is-low { color:#56647b; background:#f1f3f6; }
.tg-attachment { display:inline-flex; align-items:center; gap:4px; color:var(--muted); font-size:13px; }
.tg-file-summary { gap:7px; padding:7px 10px; border:1px solid var(--border); border-radius:5px; background:#f6f8fb; font-family:inherit; cursor:pointer; }.tg-file-summary:hover { color:var(--accent); border-color:var(--accent); }
.tg-message-tools { display:flex; gap:14px; align-items:center; margin-left:auto; white-space:nowrap; }
.tg-message-tools a,.tg-message-tools button,.tg-preview-link { display:inline-flex; align-items:center; gap:5px; font:inherit; font-size:13px; color:var(--muted); background:transparent; border:0; padding:3px 0; cursor:pointer; }
.tg-message-tools a:hover,.tg-message-tools button:hover,.tg-preview-link:hover { color:var(--accent); }
.tg-message-tools .tg-open { color:var(--accent); font-weight:600; }
.tg-language-controls { display:flex; align-items:center; flex-wrap:wrap; gap:8px; font-size:14px; }
.tg-language-switch { display:inline-flex; padding:2px; border:1px solid #e4e9ef; border-radius:6px; background:#f3f6f9; }
.tg-language-switch button { border:0; border-radius:4px; padding:1px 8px; min-height:23px; background:transparent; color:#65758a; font:inherit; font-size:13px; cursor:pointer; }
.tg-language-switch button[aria-pressed="true"] { color:var(--accent); background:#fff; box-shadow:0 1px 3px #23415d14; }
.tg-language-switch button:hover:not(:disabled) { background:#eef2f7; }.tg-language-switch button:disabled { cursor:default; opacity:.55; }
.tg-language-switch button[aria-busy="true"] { color:#356d9e; opacity:1; }
.tg-translation-status { color:#687b92; }.tg-translation-error { color:#ad3c4d; }.tg-translation-retry { border:0; padding:3px 0; background:none; color:#356d9e; font:inherit; font-size:14px; cursor:pointer; }
.tg-detail-language { margin:12px 0; }
.tg-ocr-match { border:1px solid #d6e2ee; border-radius:4px; padding:1px 6px; color:#356d9e; background:#f3f7fb; font:inherit; font-size:14px; cursor:pointer; }
.tg-ocr-section { margin-top:4px; }.tg-ocr-section.is-expanded { margin-top:8px; padding-top:8px; border-top:1px solid #e7ebf1; }
.tg-ocr-head { display:flex; align-items:center; flex-wrap:wrap; gap:10px; min-height:22px; font-size:14px; color:#53677f; }.tg-ocr-head h3 { margin:0; font-size:18px; color:var(--fg); }
.tg-ocr-toggle { display:inline-flex; align-items:center; gap:6px; border:0; padding:0; background:none; font:inherit; font-size:14px; color:#356d9e; cursor:pointer; }.tg-ocr-toggle .is-expanded { transform:rotate(180deg); }
.tg-ocr-content { margin-top:8px; }.tg-ocr-text { margin-top:10px; padding:12px; max-height:240px; overflow:auto; white-space:pre-wrap; background:#f6f8fb; border-left:2px solid #d6dee9; }
.tg-message-scroll .tg-ocr-text { max-height:none; overflow:visible; }
.tg-ocr-error { color:#ad3c4d; font-size:14px; }.tg-ocr-detail { margin-top:24px; padding-top:18px; border-top:1px solid var(--border); }.tg-ocr-reason { margin:10px 0; color:#647084; font-size:14px; line-height:1.6; overflow-wrap:anywhere; }
.tg-preview-link:disabled { opacity:.55; cursor:default; }
.tg-results > :deep(.el-pagination) { justify-content:flex-end; padding:10px 0 0; }
.tg-facets { position:sticky; top:76px; max-height:calc(100dvh - 110px); overflow-y:auto; min-width:0; padding:10px 12px; border:1px solid var(--border); border-radius:8px; background:#fff; }
.tg-facet-heading { display:flex; align-items:center; min-height:25px; padding-bottom:7px; border-bottom:1px solid var(--border); }
.tg-facet-heading h2 { font-size:14px; font-weight:650; margin:0; }
.tg-facet-toggle { display:none; }
.tg-facet-groups section { margin-top:8px; }.tg-facet-groups section + section { border-top:1px solid #edf0f4; padding-top:8px; }
.tg-facets h3 { margin:0 0 2px; font-size:13px; font-weight:600; color:#42536c; line-height:20px; }
.tg-facet-items { min-width:0; }
.tg-facet-row { position:relative; display:flex; align-items:center; min-height:26px; border-radius:4px; font-size:14px; color:#607086; }
.tg-facet-row button { border:0; cursor:pointer; color:inherit; background:transparent; font:inherit; }
.tg-facet-name { display:grid; grid-template-columns:minmax(0,1fr) 6ch; align-items:center; gap:8px; flex:1; min-width:0; padding:3px 5px; text-align:left; }.tg-facet-name span { overflow:hidden; white-space:nowrap; text-overflow:ellipsis; }.tg-facet-name b { text-align:right; font-weight:500; font-variant-numeric:tabular-nums; }
.tg-facet-row:has(.tg-facet-exclude) .tg-facet-name { column-gap:24px; }
.tg-facet-exclude { position:absolute; inset-block:0; inset-inline-end:calc(6ch + 5px); width:24px; padding:2px; opacity:0; }
.tg-facet-row:hover,.tg-facet-row.is-included { background:#edf4fa; color:#356d9e; }
.tg-facet-row:hover .tg-facet-exclude,.tg-facet-row:focus-within .tg-facet-exclude { opacity:1; }.tg-facet-row.is-excluded { color:#b94a58; }
.tg-reasons { display:flex; align-items:center; flex-wrap:wrap; gap:8px; font-size:14px; color:var(--muted); margin:18px 0; }
.tg-media { display:grid; gap:10px; padding:14px 16px; margin:18px 0; list-style:none; background:#f5f7fa; border-radius:6px; }
.tg-media li { display:flex; align-items:center; flex-wrap:wrap; gap:10px; font-size:14px; overflow-wrap:anywhere; }
.tg-source-panel { padding:8px 12px 12px; min-width:0; overflow:hidden; }
.tg-section-head { margin-bottom:12px; align-items:flex-start; }
.tg-section-head h2 { margin:0 0 5px; font-size:18px; font-weight:650; }
.tg-section-head p { margin:0; }.tg-section-head > .el-select { max-width:240px; }
.tg-source-table { --el-table-header-bg-color:#f5f8fc; }
.tg-source-table :deep(.el-table__cell) { padding:10px 0; }
.tg-source-identity { display:flex; align-items:center; gap:10px; min-width:0; }
.tg-source-avatar { flex:none; color:var(--accent); background:#eaf1f8; font-size:15px; font-weight:650; }
.tg-source-avatar img { width:100%; height:100%; object-fit:cover; }
.tg-source-name { display:grid; min-width:0; }
.tg-source-name > * { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.tg-channel-status { display:grid; justify-items:start; gap:3px; }
.tg-channel-status time { font-size:13px; white-space:nowrap; font-variant-numeric:tabular-nums; }
.tg-source-check { display:grid; grid-template-columns:100px 1fr; align-items:center; gap:8px; margin-bottom:2px; }
.tg-source-check :deep(.el-tag) { justify-self:start; }
.tg-source-check time { font-size:13px; font-variant-numeric:tabular-nums; }
.tg-source-table .tg-source-error { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.tg-source-actions { gap:9px; white-space:nowrap; }
.tg-source-actions.is-admin { display:grid; grid-template-columns:4em 4em 2em auto; justify-items:start; }
.tg-source-actions.is-admin .tg-runs-action { grid-column:3; }
.tg-source-actions :deep(.el-button.is-link) { min-height:30px; font-size:13px; }
.tg-source-error { color:#b54856; font-size:14px; overflow-wrap:anywhere; }.tg-run-stat { display:inline-block; margin-right:12px; font-size:14px; }
.tg-account-note { display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:6px 10px; padding:6px 10px; margin:0 0 10px; border:1px solid #e7dac4; border-radius:6px; background:#fffbf3; font-size:13px; }
.tg-account-source-picker { display:grid; gap:6px; width:100%; }
.tg-account-source-picker p { margin:0; line-height:1.5; }
.tg-account-source-picker > .el-button { justify-self:start; }
.tg-form-grid { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:12px; }
.tg-page :deep(.tg-dialog) { border-radius:10px; }
.tg-editor-form :deep(.el-form-item) { margin-bottom:14px; }
.tg-editor-form :deep(.el-select),.tg-editor-form :deep(.el-input-number),.tg-editor-form :deep(.el-range-editor.el-input__wrapper) { width:100%; max-width:100%; }
.tg-history-source { display:flex; align-items:center; flex-wrap:wrap; gap:5px 10px; padding:8px 10px; margin:0 0 14px; border-radius:6px; background:#f4f7fb; }
.tg-runs-fold { margin-top:12px; border:1px solid var(--border); border-radius:8px; background:var(--surface); }
.tg-runs-fold > summary { padding:10px 12px; color:var(--fg); font-weight:600; cursor:pointer; }
.tg-runs-fold > section { border:0; border-top:1px solid var(--border); border-radius:0 0 8px 8px; }
.tg-detail { min-height:180px; font-size:14px; font-family:'Inter','PingFang SC','Microsoft YaHei',system-ui,sans-serif; }
.tg-detail h2,.tg-detail h3 { font-family:inherit; }.tg-detail a { font-size:14px; color:#356d9e; }.tg-detail-text { padding:20px; background:#f6f8fb; border-radius:6px; white-space:pre-wrap; }
.tg-review { margin-top:28px; padding-top:22px; border-top:1px solid var(--border); }.tg-review > summary { font-size:16px; color:#526d87; cursor:pointer; }
.tg-related { min-height:120px; margin-top:12px; }
.tg-related-message { padding:14px 12px; }
.tg-related-message.is-anchor { border-color:#cad9e9; background:#f2f7fc; }
.tg-related-head { flex-wrap:wrap; justify-content:space-between; gap:4px 12px; }
.tg-related-head > div { display:flex; flex-wrap:wrap; align-items:center; gap:6px 8px; min-width:0; }
.tg-related-head strong { font-size:15px; overflow-wrap:anywhere; }
.tg-related-sender { margin:3px 0 0; color:var(--muted); font-size:13px; }
.tg-related-text,.tg-related-media { margin-top:10px; }
.tg-related-foot { display:flex; gap:12px; align-items:center; margin-top:10px; }
.tg-related-foot a { margin-left:auto; }
.tg-large-preview { display:flex; align-items:center; justify-content:center; }
.tg-large-preview img { display:block; width:auto; height:auto; max-width:100%; max-height:70vh; border-radius:5px; }
.tg-preview-unavailable { padding:36px; color:#647084; text-align:center; font-size:16px; }.tg-preview-unavailable .el-icon { font-size:28px; }
.tg-preview-footer { display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:12px; font-size:14px; color:#647084; }.tg-preview-footer :deep(.el-button) { font-size:14px; }
.tg-preview-footer > .el-button:last-child { margin-left:auto; }
@media (max-width:1100px) {
  .tg-search-row { grid-template-columns:minmax(140px,1fr) 235px auto auto; gap:8px; }
  .tg-filter-grid { grid-template-columns:repeat(3,minmax(0,1fr)); }.tg-message-tools { gap:10px; }.tg-message-origin span { max-width:110px; }
}
@media (max-width:980px) {
  .tg-workspace { display:flex; flex-direction:column; gap:12px; }.tg-results { width:100%; }.tg-facets { order:-1; width:100%; position:static; max-height:none; padding:0; }
  .tg-facet-heading { display:none; }.tg-facet-toggle { display:flex; align-items:center; justify-content:space-between; width:100%; padding:10px 14px; color:var(--fg); background:transparent; border:0; font-size:14px; }
  .tg-facet-groups { display:none; }.tg-facets.is-open .tg-facet-groups { display:grid; grid-template-columns:1fr 1fr; gap:12px 20px; padding:0 14px 14px; }.tg-facet-groups section + section { padding-top:0; border:0; }.tg-facet-exclude { opacity:1; }
}
@media (max-width:760px) {
  .tg-heading { flex-wrap:wrap; gap:8px; }
  .tg-access-heading h1 { font-size:20px; }
  .tg-heading > .tg-actions { flex-wrap:wrap; }
  .tg-search-row { grid-template-columns:minmax(0,1fr) auto auto; }.tg-search-row > :deep(.el-date-editor) { grid-column:1 / -1; grid-row:2; }.tg-search-row :deep(.el-button) { padding-inline:12px; }
  .tg-filter-grid { grid-template-columns:repeat(2,minmax(0,1fr)); }
  .tg-message { height:204px; padding:12px; }.tg-message-head { flex-wrap:wrap; gap:3px 8px; }.tg-message-origin { flex-basis:100%; }
  .tg-message-media .tg-thumbnail { width:64px; height:48px; }
  .tg-thumbnail img { max-height:96px; }.tg-message-content { gap:8px; }.tg-message-actions { gap:6px 8px; }.tg-message-labels { gap:6px; }
  .tg-related-message { padding:12px; }
  .tg-gallery { grid-template-columns:repeat(2,minmax(0,1fr)); gap:6px; }
  .tg-gallery .tg-thumbnail img { max-height:140px; }
  .tg-section-head { flex-direction:column; align-items:stretch; }.tg-form-grid { grid-template-columns:1fr; gap:0; }.tg-source-panel { padding:6px 8px 8px; }
  .tg-page :deep(.el-pagination) { flex-wrap:wrap; }
  :global(.tg-date-range-popper .el-date-range-picker) { width:min(328px,calc(100vw - 24px)); }
  :global(.tg-date-range-popper .el-picker-panel__body) { min-width:0; max-height:calc(50vh - 28px); overflow-y:auto; }
  :global(.tg-date-range-popper .el-date-range-picker__content) { display:block; width:100%; padding:10px 12px; }
  :global(.tg-date-range-popper .el-date-range-picker__content.is-left) { border-right:0; border-bottom:1px solid var(--el-border-color-lighter); }
}
</style>
