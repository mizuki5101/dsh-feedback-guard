import test from 'node:test'
import assert from 'node:assert/strict'
import { createFeedbackHost, GuardError } from '../host.js'

const CWD = 'D:\\AI_work_space\\plugin-lab\\project'

function makeSession(events = []) {
  const session = {
    id: 's1',
    header: { version: 3, id: 's1', createdAt: 1, cwd: CWD },
    seq: events.length,
    inheritedEventCount: 0,
    events: events.map((event, index) => ({ seq: index, ...event })),
  }
  session.snapshotEvents = from => session.events.slice(from)
  session.append = (type, data) => {
    const event = { seq: session.seq, type, data }
    session.events.push(event)
    session.seq += 1
    return event
  }
  return session
}

function makeCtx(session) {
  const sessions = {
    get(id) { return id === session.id ? session : undefined },
    flush: async () => true,
  }
  return { get(name) { return name === 'sessions' ? sessions : undefined } }
}

function requestBody(entry, extra = {}) {
  return { sessionId: 's1', kind: 'session-record', entry, ...extra }
}

function feedbackRecords(session) {
  return session.events.filter(event => event.type === 'feedback/record')
}

test('preflight plus one final confirmation submits the official event', async () => {
  const secret = 'sk-LOCALTEST0123456789ABCDEFGHIJ'
  const session = makeSession([{ type: 'tool/result', data: { output: 'api_key="' + secret + '"' } }])
  const ctx = makeCtx(session)
  const host = createFeedbackHost({ env: {} })
  const body = requestBody({ text: 'feedback note' })
  const before = await host.handlePreflight(ctx, body)
  const report = before.report
  assert.equal(report.scan.complete, true)
  assert.equal(report.scan.eventCount, 1)
  assert.ok(report.groups.length >= 1)
  assert.equal(JSON.stringify(report).includes(secret), false)

  const unconfirmed = await host.handleSubmit(ctx, { ...body, expected: before.expected })
  assert.equal(unconfirmed.submitted, false)
  assert.equal(unconfirmed.changed, false)
  assert.equal(unconfirmed.error.code, 'confirm-required')
  assert.equal(feedbackRecords(session).length, 0)
  assert.equal(session.seq, 1)

  const submitted = await host.handleSubmit(ctx, { ...body, expected: before.expected, acknowledge: true })
  assert.equal(submitted.submitted, true)
  assert.equal(feedbackRecords(session).length, 1)
  assert.equal(feedbackRecords(session)[0].data.text, 'feedback note')
  assert.equal(session.seq, 2)
})

test('session changes invalidate confirmation without appending feedback', async () => {
  const session = makeSession([{ type: 'tool/result', data: { output: 'api_key="sk-LOCALTEST0123456789ABCDEFGHIJ"' } }])
  const ctx = makeCtx(session)
  const host = createFeedbackHost({ env: {} })
  const body = requestBody({ text: 'first' })
  const before = await host.handlePreflight(ctx, body)
  session.append('tool/result', { output: 'a new event after review' })
  const result = await host.handleSubmit(ctx, { ...body, expected: before.expected, acknowledge: true })
  assert.equal(result.submitted, false)
  assert.equal(result.changed, true)
  assert.equal(result.changeReason, 'session-changed')
  assert.equal(result.report.scan.seq, session.seq)
  assert.equal(result.expected.seq, session.seq)
  assert.equal(feedbackRecords(session).length, 0)
})

test('reports paginate across all groups and reject a stale page', async () => {
  const events = []
  for (let index = 0; index < 25; index += 1) {
    events.push({ type: 'tool/result', data: { output: 'sk-PAGE' + String(index).padStart(4, '0') + 'AbCdEfGhIjKlMnOp' } })
  }
  const session = makeSession(events)
  const ctx = makeCtx(session)
  const host = createFeedbackHost({ env: {} })
  const before = await host.handlePreflight(ctx, requestBody({ text: 'page test' }))
  assert.equal(before.report.summary.totalGroups, 25)
  assert.equal(before.report.groups.length, 20)
  assert.equal(before.report.nextOffset, 20)
  const page = await host.handleReportPage(ctx, {
    sessionId: 's1', reportId: before.report.reportId, offset: before.report.nextOffset,
  })
  assert.equal(page.groups.length, 5)
  assert.equal(page.nextOffset, null)
  const ids = [...before.report.groups, ...page.groups].map(group => group.id)
  assert.equal(new Set(ids).size, 25)
  session.append('tool/result', { output: 'newer' })
  await assert.rejects(
    host.handleReportPage(ctx, { sessionId: 's1', reportId: before.report.reportId, offset: 0 }),
    error => error instanceof GuardError && error.code === 'report-stale',
  )
})

test('expired report cache blocks paging but does not remove the simple final confirmation', async () => {
  const session = makeSession([{ type: 'user/message', data: { text: 'hello' } }])
  const ctx = makeCtx(session)
  const host = createFeedbackHost({ env: {}, reportTtlMs: 0 })
  const body = requestBody({ text: 'fine' })
  const before = await host.handlePreflight(ctx, body)
  await assert.rejects(
    host.handleReportPage(ctx, { sessionId: 's1', reportId: before.report.reportId, offset: 0 }),
    error => error instanceof GuardError && error.code === 'report-expired',
  )
  const result = await host.handleSubmit(ctx, { ...body, expected: before.expected, acknowledge: true })
  assert.equal(result.submitted, true)
  assert.equal(feedbackRecords(session).length, 1)
})

test('message-put and message-delete still use official feedback events', async () => {
  const session = makeSession([{
    type: 'assistant/message',
    surfaceOp: 'append',
    data: { message: { id: 'm1', content: [{ type: 'text', text: 'hello' }] } },
  }])
  const ctx = makeCtx(session)
  const host = createFeedbackHost({ env: {} })
  const body = {
    sessionId: 's1', kind: 'message-put', messageId: 'm1', rating: 'positive', ifVersion: null,
    entry: { text: 'good answer' },
  }
  const checked = await host.handlePreflight(ctx, body)
  const result = await host.handleSubmit(ctx, { ...body, expected: checked.expected, acknowledge: true })
  assert.equal(result.submitted, true)
  const put = session.events.find(event => event.type === 'feedback/message-put')
  assert.ok(put)
  assert.equal(put.data.item.rating, 'positive')
  assert.equal(put.data.item.note, 'good answer')
  assert.equal(session.events.some(event => event.type === 'feedback/record'), false)

  const version = put.data.item.version
  const deleteBody = {
    sessionId: 's1', kind: 'message-delete', messageId: 'm1', ifVersion: version,
  }
  const deleteChecked = await host.handlePreflight(ctx, deleteBody)
  const deleted = await host.handleSubmit(ctx, { ...deleteBody, expected: deleteChecked.expected, acknowledge: true })
  assert.equal(deleted.submitted, true)
  assert.ok(session.events.some(event => event.type === 'feedback/message-delete'))
})
