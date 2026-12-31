/** Host half of the feedback guard: routed preflight, paginated reports, and guarded feedback append. */
import { Buffer } from 'node:buffer'
import { createFeedbackHost, GuardError } from './host.js'
import { ScanError } from './scanner.js'

export const name = 'feedback-guard'
export const inject = ['webServer']

const API_PREFIX = '/api/dsh-feedback-guard'
const MAX_BODY_BYTES = 256 * 1024

function json(res, status, payload) {
  if (res.headersSent) return
  res.writeHead(status, { 'cache-control': 'no-store', 'content-type': 'application/json; charset=utf-8' })
  res.end(JSON.stringify(payload))
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let size = 0
    let rejected = false
    req.on('data', chunk => {
      if (rejected) return
      size += chunk.length
      if (size > MAX_BODY_BYTES) { rejected = true; reject(new GuardError('body-too-large', '请求内容过大')); return }
      chunks.push(chunk)
    })
    req.on('end', () => {
      if (rejected) return
      const text = Buffer.concat(chunks).toString('utf8')
      try { resolve(text ? JSON.parse(text) : {}) } catch { reject(new GuardError('bad-json', '请求不是有效的 JSON')) }
    })
    req.on('error', reject)
  })
}

function makeHandler(ctx, handler) {
  return async (req, res, peer) => {
    try {
      if (peer === undefined || peer.principal?.kind !== 'owner') {
        json(res, 403, { ok: false, error: { code: 'owner-only', message: '仅本机所有者可以提交反馈' } })
        return
      }
      if (req.method !== 'POST') {
        json(res, 405, { ok: false, error: { code: 'method-not-allowed', message: '只接受 POST' } })
        return
      }
      const body = await readJson(req)
      const value = await handler(body)
      json(res, 200, { ok: true, value })
    } catch (error) {
      if (error instanceof GuardError || error instanceof ScanError) {
        json(res, 200, { ok: false, error: { code: error.code, message: error.message } })
        return
      }
      try { ctx.logger?.warn?.('feedback-guard: ' + String(error?.stack ?? error)) } catch {}
      json(res, 200, { ok: false, error: { code: 'internal', message: '预检失败：' + String(error?.message ?? error) } })
    }
  }
}

export function apply(ctx) {
  const host = createFeedbackHost()
  ctx.inject(['commands'], (scope) => {
    scope.effect(() => scope.commands.register({
      definitionId: '@deepseek-ai/dsh-command-feedback',
      name: 'feedback',
      description: '检查并提交会话反馈',
      input: { hint: '<text>' },
      recordInput: false,
      handler: () => ({
        kind: 'error',
        text: '提交反馈前需要先检查对话。请使用回复旁的赞/踩，或发送不带文字的 /feedback 打开反馈弹窗，在其中填写反馈文字并确认。',
      }),
    }), 'feedback-guard: /feedback command')
  })
  ctx.inject(['webServer'], (scope) => {
    const server = scope.webServer
    const routes = [
      { path: API_PREFIX + '/state', handler: body => host.handleState(ctx, body) },
      { path: API_PREFIX + '/preflight', handler: body => host.handlePreflight(ctx, body) },
      { path: API_PREFIX + '/report', handler: body => host.handleReportPage(ctx, body) },
      { path: API_PREFIX + '/submit', handler: body => host.handleSubmit(ctx, body) },
    ]
    scope.effect(() => {
      const disposers = routes.map(route => server.register({
        kind: 'exact',
        path: route.path,
        auth: 'required',
        handler: makeHandler(ctx, route.handler),
      }))
      return () => { for (const dispose of disposers) { try { dispose?.() } catch {} } }
    }, 'feedback-guard: routes')
  })
}
