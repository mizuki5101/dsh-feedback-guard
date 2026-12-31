/** Client half: guarded Like/Dislike actions, categorized report dialog, and /feedback command. */
window.__ModuleLoader__.load({
  id: '@local/dsh-feedback-guard',
  factory(require) {
    const React = require('react')
    const primitives = require('@deepseek-ai/dsh-client-ui-primitives/client')
    const { Button, Modal, Toast, Tooltip } = primitives
    const {
      IconLikeOutlineRegular, IconLikeFillRegular, IconDislikeOutlineRegular, IconDislikeFillRegular,
    } = primitives
    const h = React.createElement
    const { useCallback, useLayoutEffect, useRef, useState, useSyncExternalStore } = React

    const API = '/api/dsh-feedback-guard'
    const DIALOG_CLASS = 'dsh-feedback-guard-dialog'
    const CONTENT_CLASS = 'dsh-feedback-guard-content'
    const MODAL_CSS = [
      '.dsh-feedback-guard-dialog { width: min(760px, 100%) !important; max-height: 100% !important; }',
      '.dsh-feedback-guard-content { flex: 1 1 auto; min-height: 0; overflow-y: auto; overscroll-behavior: contain; }',
    ].join('\n')
    const CATEGORY_LABELS = [
      ['task-result', '任务结果'],
      ['instruction-following', '指令理解与遵循'],
      ['product-interaction', '产品功能与交互'],
      ['service-stability', '稳定性和速度'],
      ['resource-cost', '资源使用与费用'],
      ['security-privacy-permission', '安全隐私与权限'],
      ['other', '其他'],
    ]
    const FINDING_CATEGORY_LABELS = { credential: '凭据', entropy: '随机串' }
    const FINDING_FILTERS = [['credential', '凭据'], ['entropy', '随机串']]
    const SEVERITY_LABELS = { high: '高风险', medium: '中风险', info: '提示' }
    const CONFIDENCE_LABELS = { high: '高', medium: '中', low: '低' }
    const SEVERITY_COLORS = {
      high: 'var(--dsw-alias-state-error-primary, #b91c1c)',
      medium: 'var(--dsw-alias-state-warning-primary, #b45309)',
      info: 'var(--dsw-alias-label-secondary, #6b7280)',
    }
    const ERROR_COPY = {
      'session-too-large': '会话或本次反馈内容过大，无法完整预检，已阻止提交。',
      'report-overflow': '疑似命中分组过多，无法生成完整报告，已阻止提交。',
      'report-expired': '报告已过期，请重新检查。',
      'report-stale': '会话有新内容，请重新检查。',
      'confirm-required': '请先确认检查结果再提交。',
      'version-conflict': '反馈已被改动，请再确认后提交。',
      'target-not-found': '这条消息不支持反馈。',
      'note-too-large': '备注太长（上限 8 KiB）。',
      'text-too-large': '反馈文字太长。',
      'owner-only': '仅本机所有者可以提交反馈。',
      'session-not-found': '无法打开这个会话。',
      'scan-failed': '预检中止，未提交。',
      'flush-failed': '反馈写入未得到确认，请打开会话检查。',
      'body-too-large': '请求内容过大。',
      'bad-json': '请求格式不正确。',
    }

    function errorText(error) {
      const code = error?.code
      return ERROR_COPY[code] ?? ('操作失败：' + String(error?.message ?? code ?? '未知错误'))
    }

    async function post(path, body) {
      let response
      try {
        response = await fetch(API + path, {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(body),
        })
      } catch (error) {
        return { ok: false, error: { code: 'network', message: String(error?.message ?? error) } }
      }
      let data = null
      try { data = await response.json() } catch {}
      if (!response.ok || data === null || typeof data !== 'object') {
        return { ok: false, error: data?.error ?? { code: 'http-' + response.status, message: response.statusText || '网络请求失败' } }
      }
      return data
    }

    const stores = new Map()
    function getStore(sessionId) {
      let store = stores.get(sessionId)
      if (store === undefined) { store = createStore(sessionId); stores.set(sessionId, store) }
      return store
    }

    function createStore(sessionId) {
      let state = { items: {}, loaded: false, dialog: null, toast: 0, toastText: '' }
      let loading = null
      let dialogCounter = 0
      const listeners = new Set()
      const emit = () => { for (const listener of [...listeners]) listener() }
      const set = patch => { state = { ...state, ...patch }; emit() }
      const updateDialog = patch => { if (state.dialog === null) return; set({ dialog: { ...state.dialog, ...patch } }) }
      const isCurrent = key => state.dialog !== null && state.dialog.key === key

      async function refreshItems() {
        if (loading !== null) return loading
        loading = (async () => {
          const answer = await post('/state', { sessionId })
          if (answer.ok && answer.value) {
            const items = {}
            for (const item of answer.value.items ?? []) items[item.messageId] = item
            set({ items, loaded: true })
          }
        })().catch(() => {}).finally(() => { loading = null })
        return loading
      }

      function openMessage(messageId, rating) {
        const open = () => {
          const item = state.items[messageId]
          set({ dialog: {
            key: ++dialogCounter, kind: 'message', messageId, rating, step: 'form', mode: 'put',
            text: item?.note ?? '', category: item?.category ?? null,
            ifVersion: item?.version ?? null, report: null, expected: null,
            loadingMore: false, busy: false, error: null, notice: null,
          } })
        }
        if (state.loaded) open(); else void refreshItems().then(open)
      }

      function openSession() {
        set({ dialog: {
          key: ++dialogCounter, kind: 'session', step: 'form', mode: 'record', text: '', category: null,
          report: null, expected: null, loadingMore: false, busy: false, error: null, notice: null,
        } })
      }

      function buildPayload(dialog, mode) {
        const text = dialog.text.trim()
        const entry = { ...(text.length === 0 ? {} : { text }), ...(dialog.category === null ? {} : { category: dialog.category }) }
        if (dialog.kind === 'session') return { sessionId, kind: 'session-record', entry }
        if (mode === 'delete') return { sessionId, kind: 'message-delete', messageId: dialog.messageId, ifVersion: dialog.ifVersion }
        return { sessionId, kind: 'message-put', messageId: dialog.messageId, rating: dialog.rating, ifVersion: dialog.ifVersion, entry }
      }

      async function preflight(modeOverride, notice) {
        const dialog = state.dialog
        if (dialog === null || dialog.busy) return
        const key = dialog.key
        const mode = modeOverride ?? dialog.mode
        updateDialog({ busy: true, error: null, notice: null, mode, loadingMore: false })
        const answer = await post('/preflight', buildPayload(dialog, mode))
        if (!isCurrent(key)) return
        if (!answer.ok) { updateDialog({ busy: false, error: errorText(answer.error) }); return }
        updateDialog({
          busy: false, step: 'review', mode,
          report: answer.value.report, expected: answer.value.expected,
          loadingMore: false, error: null, notice: notice ?? null,
        })
      }

      async function loadMore() {
        const dialog = state.dialog
        if (dialog === null || dialog.step !== 'review' || dialog.loadingMore || !dialog.report || dialog.report.nextOffset === null || dialog.report.nextOffset === undefined) return
        const key = dialog.key
        updateDialog({ loadingMore: true, error: null })
        const answer = await post('/report', {
          sessionId, reportId: dialog.report.reportId, offset: dialog.report.nextOffset,
        })
        if (!isCurrent(key)) return
        if (answer.ok && answer.value) {
          const value = answer.value
          const report = state.dialog.report
          updateDialog({
            loadingMore: false, error: null,
            report: {
              ...report,
              groups: [...report.groups, ...(value.groups ?? [])],
              offset: value.offset, total: value.total ?? report.total,
              nextOffset: value.nextOffset ?? null,
            },
          })
          return
        }
        const code = answer.error?.code
        if (code === 'report-stale' || code === 'report-expired') {
          updateDialog({ loadingMore: false, busy: false })
          await preflight(undefined, '报告已过期，已重新检查，请再次确认。')
          return
        }
        updateDialog({ loadingMore: false, error: errorText(answer.error) })
      }

      async function submit() {
        const dialog = state.dialog
        if (dialog === null || dialog.busy || dialog.step !== 'review' || dialog.expected === null || dialog.report === null) return
        const key = dialog.key
        const payload = {
          ...buildPayload(dialog, dialog.mode), expected: dialog.expected, acknowledge: true,
        }
        updateDialog({ busy: true, error: null, notice: null })
        const answer = await post('/submit', payload)
        if (!isCurrent(key)) return
        if (!answer.ok) { updateDialog({ busy: false, error: errorText(answer.error) }); return }
        const value = answer.value
        if (value.submitted === true) {
          set({ dialog: null, toast: state.toast + 1, toastText: value.noChange === true ? '反馈未变化，未新增记录' : '反馈已提交' })
          void refreshItems()
          return
        }
        if (value.changed === true) {
          const notice = value.changeReason === 'session-changed'
            ? '对话有新内容，已重新检查，请再次确认。'
            : value.changeReason === 'report-changed'
              ? '命中报告有变化，已重新检查，请再次确认。'
              : '报告已过期或内容有变，已重新检查，请再次确认。'
          updateDialog({
            busy: false, step: 'review', report: value.report, expected: value.expected,
            loadingMore: false, notice, error: null,
          })
          void refreshItems()
          return
        }
        if (value.conflict === true) {
          updateDialog({
            busy: false, step: 'form', report: null, expected: null,
            loadingMore: false, ifVersion: value.current?.version ?? null,
            error: '反馈已被改动，请再确认后提交。', notice: null,
          })
          void refreshItems()
          return
        }
        updateDialog({ busy: false, error: errorText(value.error ?? { code: 'unknown', message: '提交未完成' }) })
      }

      function backToForm() {
        const dialog = state.dialog
        if (dialog === null || dialog.busy) return
        updateDialog({
          step: 'form', report: null, expected: null, loadingMore: false,
          error: null, notice: null, mode: dialog.kind === 'message' ? 'put' : 'record',
        })
      }

      return {
        subscribe(listener) { listeners.add(listener); return () => { listeners.delete(listener) } },
        getSnapshot() { return state },
        refreshItems, openMessage, openSession, updateDialog, preflight, loadMore, submit, backToForm,
        closeDialog() { set({ dialog: null }) },
        dismissToast(seq) { if (state.toast === seq) set({ toast: 0 }) },
      }
    }

    const actionButtonStyle = active => ({
      background: 'transparent', border: 0, margin: 0, padding: '2px 4px',
      display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
      cursor: 'pointer', color: 'inherit', borderRadius: '4px', opacity: active ? 1 : 0.8,
    })

    function FeedbackActions(props) {
      const { sessionId, messageId } = props
      const store = getStore(sessionId)
      const state = useSyncExternalStore(store.subscribe, store.getSnapshot, store.getSnapshot)
      const rating = state.items[messageId]?.rating
      const ensure = () => { if (!state.loaded) void store.refreshItems() }
      const button = (active, Inactive, Active, label, onClick) => h(Tooltip, { label, side: 'bottom' },
        h('button', {
          type: 'button',
          'aria-label': label,
          'aria-pressed': active,
          onClick, onPointerEnter: ensure, onFocus: ensure,
          style: actionButtonStyle(active),
        }, h(active ? Active : Inactive, null)))
      return h(React.Fragment, null,
        button(rating === 'positive', IconLikeOutlineRegular, IconLikeFillRegular,
          rating === 'positive' ? '已赞（可修改或移除）' : '赞', () => store.openMessage(messageId, 'positive')),
        button(rating === 'negative', IconDislikeOutlineRegular, IconDislikeFillRegular,
          rating === 'negative' ? '已踩（可修改或移除）' : '踩', () => store.openMessage(messageId, 'negative')))
    }

    const chipStyle = active => ({
      height: '28px', padding: '0 12px',
      border: '1px solid ' + (active ? 'var(--dsw-alias-button-primary-fill)' : 'var(--dsw-alias-border-l4)'),
      borderRadius: '6px',
      background: active ? 'var(--dsw-alias-button-primary-fill)' : 'transparent',
      color: active ? 'var(--dsw-alias-label-primary-foreground)' : 'var(--dsw-alias-label-primary)',
      font: 'inherit', fontSize: '13px', lineHeight: '18px', cursor: 'pointer',
    })

    const filterChipStyle = active => ({
      height: '26px', padding: '0 10px',
      border: '1px solid ' + (active ? 'var(--dsw-alias-button-primary-fill)' : 'var(--dsw-alias-border-l4)'),
      borderRadius: '999px',
      background: active ? 'var(--dsw-alias-button-primary-fill)' : 'transparent',
      color: active ? 'var(--dsw-alias-label-primary-foreground)' : 'var(--dsw-alias-label-primary)',
      font: 'inherit', fontSize: '12px', lineHeight: '18px', cursor: 'pointer',
    })

    const textareaStyle = {
      display: 'block', width: '100%', boxSizing: 'border-box', minHeight: '96px', maxHeight: '260px',
      marginTop: '14px', padding: '10px 12px',
      border: '1px solid var(--dsw-alias-border-l4)', borderRadius: 'var(--dsw-radius-lg, 8px)',
      background: 'var(--dsw-alias-bg-layer-1, transparent)', color: 'var(--dsw-alias-label-primary)',
      font: 'inherit', fontSize: '14px', lineHeight: '22px', resize: 'vertical',
    }

    const hintStyle = { marginTop: '10px', fontSize: '12px', lineHeight: '18px', opacity: 0.7 }
    const noticeStyle = { marginBottom: '10px', fontSize: '13px', lineHeight: '20px', color: 'var(--dsw-alias-state-warning-primary, #b45309)' }
    const errorStyle = { marginBottom: '10px', fontSize: '13px', lineHeight: '20px', color: 'var(--dsw-alias-state-error-primary, #b91c1c)' }
    const contextBlockStyle = {
      marginTop: '8px', padding: '8px 10px', border: '1px solid var(--dsw-alias-border-l4)',
      borderRadius: '6px', background: 'var(--dsw-alias-bg-layer-1, transparent)',
      fontSize: '12px', lineHeight: '19px', whiteSpace: 'pre-wrap', wordBreak: 'break-all',
      fontFamily: 'monospace', opacity: 0.92,
    }
    function formatBytes(value) {
      if (value < 1024) return value + ' B'
      if (value < 1024 * 1024) return (value / 1024).toFixed(1) + ' KiB'
      return (value / 1024 / 1024).toFixed(1) + ' MiB'
    }

    function badgeStyle(color) {
      return { display: 'inline-flex', alignItems: 'center', height: '20px', padding: '0 6px', borderRadius: '999px', border: '1px solid currentColor', color, fontSize: '11px', lineHeight: '18px', whiteSpace: 'nowrap' }
    }

    function categoryLabel(category) { return FINDING_CATEGORY_LABELS[category] ?? category }

    function locationLabel(location) {
      const base = location.source === 'header'
        ? '会话头'
        : location.source === 'feedback'
          ? '本次反馈文字'
          : 'seq ' + location.seq + ' · ' + location.type
      return location.count > 1 ? base + ' × ' + location.count : base
    }

    function FindingCard(props) {
      const { group, expanded, onToggle } = props
      const color = SEVERITY_COLORS[group.severity] ?? SEVERITY_COLORS.info
      return h('div', {
        style: {
          marginTop: '8px', border: '1px solid var(--dsw-alias-border-l4)', borderRadius: '8px',
          background: 'var(--dsw-alias-bg-layer-1, transparent)',
        },
      },
      h('button', {
        type: 'button', 'aria-expanded': expanded, onClick: onToggle,
        style: {
          display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap', width: '100%',
          boxSizing: 'border-box', padding: '8px 10px', background: 'transparent', border: 0,
          color: 'inherit', font: 'inherit', textAlign: 'left', cursor: 'pointer',
        },
      },
        h('span', { style: { width: '10px', fontSize: '12px', opacity: 0.7 } }, expanded ? '▾' : '▸'),
        h('span', { style: { fontSize: '13px', fontWeight: 600 } }, group.title),
        h('span', { style: badgeStyle(color) }, SEVERITY_LABELS[group.severity] ?? group.severity),
        h('span', { style: { fontSize: '11px', opacity: 0.6 } }, categoryLabel(group.category)),
        h('span', { style: { marginLeft: 'auto', fontSize: '12px', opacity: 0.75 } }, '×' + group.occurrences)),
      !expanded ? h('div', {
        style: { padding: '0 10px 8px 26px', fontSize: '11px', lineHeight: '17px', opacity: 0.68, fontFamily: 'monospace', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' },
      }, group.preview) : null,
      expanded ? h('div', { style: { padding: '0 10px 10px 26px' } },
        h('div', { style: { fontSize: '13px', lineHeight: '20px' } }, group.reason),
        h('div', { style: contextBlockStyle }, group.context),
        h('div', { style: { fontSize: '11px', lineHeight: '17px', opacity: 0.62, marginTop: '5px' } }, '置信度：' + (CONFIDENCE_LABELS[group.confidence] ?? group.confidence)),
        h('div', { style: { fontSize: '11px', lineHeight: '17px', opacity: 0.62, marginTop: '5px' } }, '上下文已脱敏，不显示完整原值。'),
        h('div', { style: { fontSize: '12px', fontWeight: 600, marginTop: '10px' } }, '出现位置'),
        h('ul', { style: { listStyle: 'none', padding: 0, margin: '4px 0 0' } },
          (group.locations ?? []).map((location, index) => h('li', {
            key: location.source + '|' + String(location.seq) + '|' + location.type + '|' + index,
            style: { fontSize: '12px', lineHeight: '19px', opacity: 0.82, wordBreak: 'break-all' },
          }, locationLabel(location)))),
        group.locationsTruncated ? h('div', { style: { fontSize: '11px', lineHeight: '17px', opacity: 0.65, marginTop: '3px' } },
          '仅列出前 ' + (group.locations?.length ?? 0) + ' 处；该组共出现 ' + group.occurrences + ' 次。') : null) : null)
    }

    function ReportView(props) {
      const { report, loadingMore, store } = props
      const [expanded, setExpanded] = useState({})
      const [filter, setFilter] = useState('all')
      if (report === null || report === undefined) return null
      const summary = report.summary
      const loaded = report.groups ?? []
      const filtered = filter === 'all' ? loaded : loaded.filter(group => group.category === filter)
      const unloaded = Math.max(0, (report.total ?? loaded.length) - loaded.length)
      const toggle = groupId => setExpanded(previous => ({ ...previous, [groupId]: !previous[groupId] }))
      const filters = [
        ['all', '全部', summary.totalGroups],
        ...FINDING_FILTERS.map(([id, label]) => [id, label, summary.byCategory?.[id]?.groups ?? 0]),
      ]
      const logHits = loaded.some(group => (group.locations ?? []).some(location => location.source === 'log'))

      return h('div', null,
        h('div', { style: { display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' } },
          h('div', { style: { fontSize: '14px', fontWeight: 600 } },
            summary.totalGroups === 0
              ? '未发现疑似敏感内容'
              : '发现 ' + summary.totalGroups + ' 组内容'),
          h('span', { style: badgeStyle(SEVERITY_COLORS.info) }, report.scan?.complete === false ? '扫描不完整' : '已完整扫描')),
        h('div', { style: { marginTop: '5px', fontSize: '12px', lineHeight: '18px', opacity: 0.76 } },
          '将上传范围：共 ' + (report.scan?.eventCount ?? 0) + ' 条事件，已扫描约 ' + formatBytes(report.scan?.scannedBytes ?? 0) + '（含会话头、工具输出与本次反馈文字）'),
        report.context?.workspacePath
          ? h('div', { style: { marginTop: '5px', fontSize: '12px', lineHeight: '18px', opacity: 0.76, wordBreak: 'break-all' } },
              '工作区路径上下文：',
              h('span', { style: { fontFamily: 'monospace' } }, report.context.workspacePath),
              '（会话头会随前缀上传，仅作为上下文提示）')
          : null,
        summary.totalGroups > 0
          ? h('div', { style: { display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap', marginTop: '8px' } },
              ['high', 'medium', 'info'].map(severity => {
                const count = summary.bySeverity?.[severity]?.groups ?? 0
                return count > 0
                  ? h('span', { key: severity, style: badgeStyle(SEVERITY_COLORS[severity]) }, SEVERITY_LABELS[severity] + ' ' + count + ' 组')
                  : null
              }),
              h('span', { style: { fontSize: '12px', opacity: 0.65 } }, '共出现 ' + summary.totalOccurrences + ' 次'))
          : null,
        summary.totalGroups > 0
          ? h('div', { style: { display: 'flex', gap: '6px', flexWrap: 'wrap', marginTop: '9px' } },
              filters.map(([id, label, count]) => h('button', {
                key: id, type: 'button', 'aria-pressed': filter === id,
                onClick: () => setFilter(id), style: filterChipStyle(filter === id),
              }, label + ' ' + count)))
          : null,
        summary.totalGroups > loaded.length
          ? h('div', { style: { marginTop: '7px', fontSize: '11px', lineHeight: '17px', opacity: 0.62 } },
              '已加载 ' + loaded.length + ' / ' + report.total + ' 组。' + (filter === 'all' ? '' : '分类筛选只作用于已加载的分组。'))
          : null,
        summary.totalGroups > 0 && filtered.length === 0
          ? h('div', { style: { marginTop: '10px', fontSize: '12px', lineHeight: '18px', opacity: 0.7 } },
              '当前已加载的分组中没有“' + (filter === 'all' ? '全部' : categoryLabel(filter)) + '”。' + (unloaded > 0 ? '还有 ' + unloaded + ' 组未加载。' : ''))
          : null,
        filtered.map(group => h(FindingCard, {
          key: group.id, group,
          expanded: expanded[group.id] === true,
          onToggle: () => toggle(group.id),
        })),
        report.nextOffset !== null && report.nextOffset !== undefined
          ? h('div', { style: { display: 'flex', justifyContent: 'center', alignItems: 'center', gap: '8px', marginTop: '10px', flexWrap: 'wrap' } },
              h(Button, { disabled: loadingMore, onClick: () => { void store.loadMore() } }, loadingMore ? '加载中…' : '加载更多'),
              h('span', { style: { fontSize: '11px', opacity: 0.62 } }, '已加载 ' + loaded.length + ' / ' + report.total + ' 组'))
          : null,
        summary.totalGroups > 0
          ? h('div', { style: { ...hintStyle, marginTop: '10px' } },
              '命中仅作展示；确认后会统一提交。展开只显示脱敏上下文、判定理由和出现位置，不显示完整原值。代码、文档示例和测试夹具中的密钥形态同样会命中。' + (logHits ? '已有会话日志中的命中不能通过返回修改反馈文字移除。' : ''))
          : null)
    }

    function DialogBody(props) {
      const { dialog, store } = props
      return h('div', null,
        dialog.notice !== null ? h('div', { style: noticeStyle }, dialog.notice) : null,
        dialog.error !== null ? h('div', { style: errorStyle, role: 'alert' }, dialog.error) : null,
        dialog.kind === 'message' ? h('div', { style: { fontSize: '13px', opacity: 0.8, marginBottom: '8px' } },
          dialog.mode === 'delete' ? '将移除这条消息已有的反馈' : '评价：' + (dialog.rating === 'positive' ? '赞' : '踩')) : null,
        dialog.step === 'form'
          ? h(React.Fragment, null,
              h('div', { style: { display: 'flex', flexWrap: 'wrap', gap: '8px' } },
                CATEGORY_LABELS.map(([id, label]) => h('button', {
                  key: id, type: 'button', disabled: dialog.busy,
                  'aria-pressed': dialog.category === id,
                  style: chipStyle(dialog.category === id),
                  onClick: () => store.updateDialog({ category: dialog.category === id ? null : id }),
                }, label))),
              h('textarea', {
                value: dialog.text, disabled: dialog.busy,
                placeholder: dialog.kind === 'session' ? '说说这场对话的体验（可选，会随反馈上传）' : '补充说明（可选，会随反馈上传）',
                'aria-label': '反馈文字',
                onChange: event => store.updateDialog({ text: event.target.value }),
                style: textareaStyle,
              }),
              h('div', { style: hintStyle }, '先检查：点击“检查并提交”后，会完整扫描这次反馈将授权上传的会话前缀（包括工具输出与本次反馈文字）。命中会按值与类型分组；查看后统一确认一次即可写入反馈事件。扫描只在本机进行。'))
          : h(ReportView, {
              key: dialog.report?.reportId ?? 'report',
              report: dialog.report, loadingMore: dialog.loadingMore, store,
            }))
    }

    function DialogFooter(props) {
      const { dialog, store } = props
      const busy = dialog.busy
      if (dialog.step === 'form') {
        const buttons = []
        if (dialog.kind === 'message' && dialog.ifVersion !== null) {
          buttons.push(h(Button, { key: 'delete', disabled: busy, onClick: () => { void store.preflight('delete') } }, '移除已有反馈'))
        }
        buttons.push(h(Button, { key: 'check', variant: 'primary', disabled: busy, onClick: () => { void store.preflight() } }, busy ? '检查中…' : '检查并提交'))
        return h('div', { style: { display: 'flex', gap: '8px', justifyContent: 'flex-end' } }, buttons)
      }
      const label = busy ? '提交中…' : (dialog.mode === 'delete' ? '确认移除并提交' : '确认并提交')
      const buttons = [
        h(Button, { key: 'back', disabled: busy, onClick: () => store.backToForm() }, '返回修改'),
        h(Button, { key: 'confirm', variant: 'primary', disabled: busy, onClick: () => { void store.submit() } }, label),
      ]
      return h('div', { style: { display: 'flex', gap: '8px', justifyContent: 'flex-end' } }, buttons)
    }

    function FeedbackDialogOverlay(props) {
      const { sessionId } = props
      const store = getStore(sessionId)
      const state = useSyncExternalStore(store.subscribe, store.getSnapshot, store.getSnapshot)
      const probeRef = useRef(null)
      const [card, setCard] = useState(null)
      useLayoutEffect(() => { setCard(probeRef.current?.closest?.('[data-composer-card]') ?? null) }, [])
      const dialog = state.dialog
      const toastSeq = state.toast
      const onToastDone = useCallback(() => { store.dismissToast(toastSeq) }, [store, toastSeq])
      return h(React.Fragment, null,
        h('style', { key: 'feedback-guard-modal-style', 'data-dsh-feedback-guard': 'modal-style' }, MODAL_CSS),
        h('span', { ref: probeRef, hidden: true }),
        toastSeq > 0 ? h(Toast, { key: toastSeq, text: state.toastText, tone: 'success', anchor: card, onDone: onToastDone }) : null,
        h(Modal, {
          open: dialog !== null,
          title: dialog === null ? '反馈' : (dialog.kind === 'session' ? '会话反馈 · 检查并确认' : '反馈 · 检查并确认'),
          closeLabel: '关闭',
          onClose: () => store.closeDialog(),
          footer: dialog === null ? null : h(DialogFooter, { dialog, store }),
          className: DIALOG_CLASS,
          contentClassName: CONTENT_CLASS,
        }, dialog === null ? null : h(DialogBody, { dialog, store })))
    }

    return {
      inject: ['slots'],
      apply(ctx) {
        ctx.provide('feedbackUi', { openSession: sessionId => { getStore(sessionId).openSession() } })
        ctx.slots.inject('conversation.chat.assistant-actions', () => ctx.slots.register({
          name: 'conversation.chat.assistant-actions', id: 'feedback', order: 10, label: '反馈',
        }, FeedbackActions))
        ctx.slots.inject('conversation.input.overlay', () => ctx.slots.register({
          name: 'conversation.input.overlay', id: 'feedback-guard-dialog', order: 2, label: '反馈预检',
        }, FeedbackDialogOverlay))
        ctx.inject(['commandUi'], (scope) => {
          scope.effect(() => scope.commandUi.decorate({
            name: 'feedback',
            available: () => true,
            ui: { kind: 'action', run: session => { getStore(session.sessionId).openSession() } },
          }), 'feedback-guard: /feedback decoration')
        })
      },
    }
  },
})
