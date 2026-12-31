/** Host-side request handling, report cache, and guarded feedback append. */
import { randomUUID } from 'node:crypto'
import { Buffer } from 'node:buffer'
import { collectEnvSecrets, pageGroups, REPORT_PAGE_SIZE, scanSession } from './scanner.js'

export const MAX_NOTE_BYTES = 8192
export const MAX_SESSION_TEXT_BYTES = 32768
const MAX_BODY_BYTES = 256 * 1024
const REPORT_TTL_MS = 10 * 60 * 1000
const MAX_CACHED_REPORTS = 8
const CATEGORIES = new Set([
  'task-result', 'instruction-following', 'product-interaction', 'service-stability',
  'resource-cost', 'security-privacy-permission', 'other',
])

export class GuardError extends Error {
  constructor(code, message) { super(message); this.code = code }
}

export function parseFeedbackRequest(body) {
  if (!body || typeof body !== 'object') throw new GuardError('bad-request', '请求格式不正确')
  const sessionId = typeof body.sessionId === 'string' ? body.sessionId : ''
  if (!sessionId) throw new GuardError('bad-request', '缺少会话 ID')
  const kind = body.kind
  if (kind !== 'message-put' && kind !== 'message-delete' && kind !== 'session-record') throw new GuardError('bad-request', '未知的反馈类型')
  const entry = body.entry && typeof body.entry === 'object' ? body.entry : {}
  let text = typeof entry.text === 'string' ? entry.text.trim() : undefined
  if (text === '') text = undefined
  let category = entry.category === null || entry.category === undefined ? undefined : entry.category
  if (category !== undefined && !CATEGORIES.has(category)) throw new GuardError('bad-category', '未知的反馈分类')
  const request = { sessionId, kind, text, category }
  if (text !== undefined) {
    const bytes = Buffer.byteLength(text, 'utf8')
    const limit = kind === 'session-record' ? MAX_SESSION_TEXT_BYTES : MAX_NOTE_BYTES
    if (bytes > limit) throw new GuardError(kind === 'session-record' ? 'text-too-large' : 'note-too-large', '反馈文字过长')
  }
  if (kind === 'message-put' || kind === 'message-delete') {
    if (typeof body.messageId !== 'string' || body.messageId.length === 0) throw new GuardError('bad-request', '缺少消息 ID')
    request.messageId = body.messageId
    if (body.ifVersion !== undefined && body.ifVersion !== null && typeof body.ifVersion !== 'string') throw new GuardError('bad-request', 'ifVersion 无效')
    request.ifVersion = typeof body.ifVersion === 'string' ? body.ifVersion : null
    if (kind === 'message-put') {
      if (body.rating !== 'positive' && body.rating !== 'negative') throw new GuardError('bad-request', '评分无效')
      request.rating = body.rating
    }
  }
  return request
}

function expectedOf(session) {
  return { formatVersion: session.header.version, seq: session.seq }
}

async function resolveSession(ctx, sessionId) {
  const sessions = ctx.get('sessions')
  if (sessions === undefined) throw new GuardError('no-sessions', '会话服务不可用')
  const live = sessions.get(sessionId)
  if (live !== undefined) return live
  const controller = ctx.get('sessionController')
  if (controller === undefined || typeof controller.resolveAgent !== 'function') throw new GuardError('session-not-found', '无法打开这个会话')
  let resolved
  try { resolved = await controller.resolveAgent(sessionId) } catch (error) { throw new GuardError('session-not-found', '无法打开这个会话：' + String(error?.message ?? error)) }
  if (resolved !== null && typeof resolved === 'object' && 'error' in resolved) throw new GuardError('session-not-found', '无法打开这个会话：' + String(resolved.error?.message ?? resolved.error?.code ?? '未知错误'))
  const session = resolved?.agent?.session
  if (session === undefined) throw new GuardError('session-not-found', '无法打开这个会话')
  return session
}

function foldFeedback(session) {
  const targets = new Set()
  const items = new Map()
  for (const event of session.snapshotEvents(0)) {
    if (event.type === 'assistant/message') {
      if (event.surfaceOp !== 'append') continue
      const message = event.data?.message
      if (message !== undefined && Array.isArray(message.content) && message.content.length > 0 && typeof message.id === 'string') targets.add(message.id)
    } else if (event.type === 'feedback/message-put') {
      if (event.data?.sessionId !== session.id && String(event.data?.sessionId) !== String(session.id)) continue
      const item = event.data?.item
      if (item !== undefined) items.set(item.messageId, item)
    } else if (event.type === 'feedback/message-delete') {
      if (event.data?.sessionId !== session.id && String(event.data?.sessionId) !== String(session.id)) continue
      items.delete(event.data.messageId)
    }
  }
  return { targets, items }
}

async function appendFeedback(ctx, session, request) {
  const folded = foldFeedback(session)
  if (request.kind === 'session-record') {
    const data = { ...(request.text === undefined ? {} : { text: request.text }), ...(request.category === undefined ? {} : { category: request.category }) }
    session.append('feedback/record', data)
    const flushed = await ctx.get('sessions').flush(session)
    if (!flushed) throw new GuardError('flush-failed', '会话持久化未确认，反馈可能未保存')
    return { submitted: true, noChange: false }
  }
  if (request.kind === 'message-put') {
    if (!folded.targets.has(request.messageId)) throw new GuardError('target-not-found', '这条消息不支持反馈')
    const existing = folded.items.get(request.messageId)
    if (request.ifVersion !== (existing?.version ?? null)) {
      return { submitted: false, conflict: true, error: { code: 'version-conflict', message: '反馈已被改动' }, current: existing ?? null }
    }
    if (existing !== undefined && existing.rating === request.rating && existing.note === request.text && existing.category === request.category) {
      return { submitted: true, noChange: true }
    }
    const now = Date.now()
    const item = {
      messageId: request.messageId,
      rating: request.rating,
      ...(request.text === undefined ? {} : { note: request.text }),
      ...(request.category === undefined ? {} : { category: request.category }),
      version: randomUUID(),
      createdAt: existing?.createdAt ?? now,
      updatedAt: existing === undefined ? now : Math.max(now, existing.updatedAt),
    }
    session.append('feedback/message-put', { sessionId: session.id, item })
    const flushed = await ctx.get('sessions').flush(session)
    if (!flushed) throw new GuardError('flush-failed', '会话持久化未确认，反馈可能未保存')
    return { submitted: true, noChange: false }
  }
  if (request.kind === 'message-delete') {
    const existing = folded.items.get(request.messageId)
    if (existing === undefined) return { submitted: true, noChange: true }
    if (request.ifVersion !== existing.version) {
      return { submitted: false, conflict: true, error: { code: 'version-conflict', message: '反馈已被改动' }, current: existing }
    }
    session.append('feedback/message-delete', { sessionId: session.id, messageId: request.messageId })
    const flushed = await ctx.get('sessions').flush(session)
    if (!flushed) throw new GuardError('flush-failed', '会话持久化未确认，反馈可能未保存')
    return { submitted: true, noChange: false }
  }
  throw new GuardError('bad-request', '未知的反馈类型')
}

export function createFeedbackHost(options = {}) {
  const reportTtlMs = options.reportTtlMs ?? REPORT_TTL_MS
  const maxCachedReports = options.maxCachedReports ?? MAX_CACHED_REPORTS
  const envSecrets = collectEnvSecrets(options.env ?? process.env)
  const reports = new Map()

  function pruneReports(now = Date.now()) {
    for (const [id, entry] of reports) { if (entry.expiresAt <= now) reports.delete(id) }
    while (reports.size >= maxCachedReports) {
      const oldest = reports.keys().next().value
      if (oldest === undefined) break
      reports.delete(oldest)
    }
  }

  function makeClientReport(reportId, entry, offset, limit) {
    const page = pageGroups(entry.report, offset, limit)
    return {
      reportId,
      scan: {
        complete: entry.report.summary.complete,
        formatVersion: entry.report.formatVersion,
        seq: entry.report.seq,
        eventCount: entry.report.eventCount,
        scannedBytes: entry.report.scannedBytes,
      },
      summary: entry.report.summary,
      context: entry.report.context,
      groups: page.groups,
      offset: page.offset,
      pageSize: page.limit,
      total: page.total,
      nextOffset: page.nextOffset,
    }
  }

  function publishReport(report, sessionId) {
    const now = Date.now()
    pruneReports(now)
    const reportId = randomUUID()
    const entry = {
      report, sessionId,
      expected: { formatVersion: report.formatVersion, seq: report.seq },
      expiresAt: now + reportTtlMs,
    }
    reports.set(reportId, entry)
    return makeClientReport(reportId, entry, 0, REPORT_PAGE_SIZE)
  }

  function getReportEntry(reportId) {
    const now = Date.now()
    const entry = reports.get(reportId)
    if (entry === undefined) return null
    if (entry.expiresAt <= now) { reports.delete(reportId); return null }
    return entry
  }

  function invalidateSessionReports(sessionId) {
    for (const [id, entry] of reports) { if (entry.sessionId === sessionId) reports.delete(id) }
  }

  async function handleState(ctx, body) {
    const sessionId = typeof body?.sessionId === 'string' ? body.sessionId : ''
    if (!sessionId) throw new GuardError('bad-request', '缺少会话 ID')
    const session = await resolveSession(ctx, sessionId)
    const folded = foldFeedback(session)
    return { items: [...folded.items.values()], expected: expectedOf(session) }
  }

  async function handlePreflight(ctx, body) {
    const request = parseFeedbackRequest(body)
    const session = await resolveSession(ctx, request.sessionId)
    const report = scanSession(session, request, { envSecrets })
    const clientReport = publishReport(report, String(session.id))
    return { report: clientReport, expected: expectedOf(session) }
  }

  async function handleReportPage(ctx, body) {
    const sessionId = typeof body?.sessionId === 'string' ? body.sessionId : ''
    const reportId = typeof body?.reportId === 'string' ? body.reportId : ''
    if (!sessionId) throw new GuardError('bad-request', '缺少会话 ID')
    if (!reportId) throw new GuardError('bad-request', '缺少报告 ID')
    const session = await resolveSession(ctx, sessionId)
    const entry = getReportEntry(reportId)
    if (entry === null || entry.sessionId !== String(session.id)) throw new GuardError('report-expired', '报告已过期，请重新检查。')
    if (entry.expected.formatVersion !== session.header.version || entry.expected.seq !== session.seq) {
      reports.delete(reportId)
      throw new GuardError('report-stale', '会话有新内容，请重新检查。')
    }
    const page = pageGroups(entry.report, body.offset, body.limit)
    return { groups: page.groups, offset: page.offset, limit: page.limit, total: page.total, nextOffset: page.nextOffset }
  }

  async function handleSubmit(ctx, body) {
    const request = parseFeedbackRequest(body)
    const session = await resolveSession(ctx, request.sessionId)
    const expected = body?.expected
    const sessionChanged = expected === null || typeof expected !== 'object'
      || expected.formatVersion !== session.header.version || expected.seq !== session.seq
    if (sessionChanged) {
      const report = scanSession(session, request, { envSecrets })
      return { submitted: false, changed: true, changeReason: 'session-changed', report: publishReport(report, String(session.id)), expected: expectedOf(session) }
    }
    if (body?.acknowledge !== true) {
      return { submitted: false, changed: false, error: { code: 'confirm-required', message: '请先确认检查结果再提交' } }
    }
    const result = await appendFeedback(ctx, session, request)
    invalidateSessionReports(String(session.id))
    return result
  }

  return { handleState, handlePreflight, handleReportPage, handleSubmit }
}
