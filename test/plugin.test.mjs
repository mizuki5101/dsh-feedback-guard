import test from 'node:test'
import assert from 'node:assert/strict'
import { Readable } from 'node:stream'
import { apply, inject, name } from '../index.js'

function makeSession() {
  const session = {
    id: 's1',
    header: { version: 3, id: 's1', createdAt: 1, cwd: 'D:\\AI_work_space\\plugin' },
    seq: 1,
    inheritedEventCount: 0,
    events: [{ seq: 0, type: 'tool/result', data: { output: 'api_key="sk-PLUGIN0000000000000000000001"' } }],
  }
  session.snapshotEvents = from => session.events.slice(from)
  session.append = (type, data) => { session.events.push({ seq: session.seq, type, data }); session.seq += 1 }
  return session
}

function makeCtx(session) {
  const routes = new Map()
  let command = null
  const sessions = { get(id) { return id === session.id ? session : undefined }, flush: async () => true }
  const ctx = {
    logger: { warn() {} },
    get(name) { return name === 'sessions' ? sessions : undefined },
    inject(names, callback) {
      if (names.includes('commands')) {
        callback({
          effect(run) { run(); return () => {} },
          commands: { register(definition) { command = definition; return () => {} } },
        })
      }
      if (names.includes('webServer')) {
        callback({
          effect(run) { run(); return () => {} },
          webServer: { register(route) { routes.set(route.path, route); return () => {} } },
        })
      }
    },
  }
  return { ctx, routes, getCommand: () => command }
}

function call(route, body, peer = { principal: { kind: 'owner' } }) {
  return new Promise((resolve, reject) => {
    const req = Readable.from([Buffer.from(JSON.stringify(body))])
    req.method = 'POST'
    req.headers = { 'content-type': 'application/json' }
    const res = {
      headersSent: false, status: 0,
      writeHead(status) { this.status = status; this.headersSent = true },
      end(text) {
        let parsed = null
        try { parsed = text ? JSON.parse(text) : null } catch {}
        resolve({ status: this.status, body: parsed })
      },
    }
    Promise.resolve(route.handler(req, res, peer)).catch(reject)
  })
}

test('plugin registers guarded routes and the /feedback command', async () => {
  assert.equal(name, 'feedback-guard')
  assert.deepEqual(inject, ['webServer'])
  const session = makeSession()
  const { ctx, routes, getCommand } = makeCtx(session)
  apply(ctx)
  assert.deepEqual([...routes.keys()].sort(), [
    '/api/dsh-feedback-guard/preflight',
    '/api/dsh-feedback-guard/report',
    '/api/dsh-feedback-guard/state',
    '/api/dsh-feedback-guard/submit',
  ])
  const command = getCommand()
  assert.equal(command.name, 'feedback')
  assert.equal(command.handler().kind, 'error')

  const denied = await call(routes.get('/api/dsh-feedback-guard/state'), { sessionId: 's1' }, { principal: { kind: 'guest' } })
  assert.equal(denied.status, 403)
  const state = await call(routes.get('/api/dsh-feedback-guard/state'), { sessionId: 's1' })
  assert.equal(state.status, 200)
  assert.equal(state.body.ok, true)
  assert.deepEqual(state.body.value.items, [])

  const body = { sessionId: 's1', kind: 'session-record', entry: { text: 'note' } }
  const preflight = await call(routes.get('/api/dsh-feedback-guard/preflight'), body)
  assert.equal(preflight.status, 200)
  assert.equal(preflight.body.ok, true)
  assert.equal(preflight.body.value.report.scan.complete, true)
  assert.ok(preflight.body.value.report.groups.length >= 1)
  const page = await call(routes.get('/api/dsh-feedback-guard/report'), {
    sessionId: 's1', reportId: preflight.body.value.report.reportId, offset: 0,
  })
  assert.equal(page.body.ok, true)
  assert.equal(page.body.value.groups.length, preflight.body.value.report.groups.length)

  const refused = await call(routes.get('/api/dsh-feedback-guard/submit'), {
    ...body, expected: preflight.body.value.expected,
  })
  assert.equal(refused.body.ok, true)
  assert.equal(refused.body.value.submitted, false)
  assert.equal(refused.body.value.error.code, 'confirm-required')
  assert.equal(session.events.some(event => event.type === 'feedback/record'), false)

  const confirmed = await call(routes.get('/api/dsh-feedback-guard/submit'), {
    ...body, expected: preflight.body.value.expected, acknowledge: true,
  })
  assert.equal(confirmed.body.ok, true)
  assert.equal(confirmed.body.value.submitted, true)
  assert.equal(session.events.filter(event => event.type === 'feedback/record').length, 1)
})
