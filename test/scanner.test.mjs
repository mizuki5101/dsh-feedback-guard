import test from 'node:test'
import assert from 'node:assert/strict'
import { ScanError, collectEnvSecrets, pageGroups, scanSession } from '../scanner.js'

function makeSession(events, cwd = 'D:\\AI_work_space\\MyProject2026\\src') {
  return {
    id: 'session-1',
    header: { version: 3, id: 'session-1', createdAt: 1, cwd },
    seq: events.length,
    inheritedEventCount: 0,
    snapshotEvents(from = 0) { return events.slice(from) },
  }
}

function keyFor(index) {
  return 'sk-COMPLETE' + String(index).padStart(4, '0') + 'AbCdEfGhIjKlMnOp'
}

test('workspace paths, hashes, UUIDs, data URIs and placeholders do not create findings', () => {
  const cwd = 'D:\\AI_work_space\\MyProject2026\\src\\GeneratedLongFile1234567890ABCDEF.ts'
  const envSecrets = collectEnvSecrets({
    DEPLOY_TOKEN: 'env-secret-AbCdEf123',
    OTHER_PASSWORD: 'development',
    EMPTY_TOKEN: '12345678',
    SECRET_PATH: 'D:\\secret\\file.txt',
  })
  assert.deepEqual(envSecrets.map(entry => entry.name), ['DEPLOY_TOKEN'])
  const events = [
    { seq: 0, type: 'user/message', data: { text: 'cwd=' + cwd + ' and /home/alice/MyProject2026/GeneratedLongFile1234567890ABCDEF.ts' } },
    { seq: 1, type: 'tool/result', data: { output: 'sha512-abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789 550e8400-e29b-41d4-a716-446655440000 data:image/png;base64,AbCdEfGhIjKlMnOpQrStUvWxYz0123456789==' } },
    { seq: 2, type: 'tool/result', data: { output: 'api_key="${API_KEY}" password=<your_password> token=$TOKEN; docs: https://user:password@host and scheme://user:pass@host; const x = dialog.token = ++dialogCounter; api_key = getKeyFromStore(123); -----BEGIN RSA PRIVATE KEY-----' } },
  ]
  const report = scanSession(makeSession(events, cwd), { kind: 'session-record' }, { envSecrets })
  assert.equal(report.summary.complete, true)
  assert.equal(report.summary.totalGroups, 0)
  assert.equal(report.context.workspacePath, cwd)
})

test('complete PEM blocks and real-looking credential URLs are still detected', () => {
  const body = 'MIIEowIBAAKCAQEA' + 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789'.repeat(2)
  const pem = '-----BEGIN RSA PRIVATE KEY-----\n' + body + '\n-----END RSA PRIVATE KEY-----'
  const events = [
    { seq: 0, type: 'tool/result', data: { output: pem } },
    { seq: 1, type: 'tool/result', data: { output: 'database https://deploy-user:S3cretPass9876@db.example.com/app' } },
  ]
  const report = scanSession(makeSession(events), { kind: 'session-record' })
  assert.ok(report.groups.some(group => group.rule === 'private-key' && group.severity === 'high'))
  assert.ok(report.groups.some(group => group.rule === 'url-credential' && group.severity === 'high'))
  const serialized = JSON.stringify(report.groups)
  assert.equal(serialized.includes('S3cretPass9876'), false)
  assert.equal(serialized.includes('MIIEowIBAAKCAQEA'), false)
})

test('real findings are grouped by value with severity, sources and masked context', () => {
  const apiKey = 'sk-TESTKEY0123456789ABCDEFGHIJ'
  const envSecret = 'env-secret-AbCdEf123'
  const feedbackKey = 'sk-FEEDBACK0123456789ABCDEFGHIJK'
  const random = 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789'
  const events = [
    { seq: 0, type: 'tool/result', data: { output: 'api_key="' + apiKey + '"' } },
    { seq: 1, type: 'tool/result', data: { output: 'again ' + apiKey + ' and ' + envSecret + ' and ' + random } },
    { seq: 2, type: 'tool/result', data: { message: 'password="RealPass9876" Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefgh12345' } },
  ]
  const envSecrets = collectEnvSecrets({ DEPLOY_TOKEN: envSecret })
  const request = { kind: 'session-record', text: 'feedback key ' + feedbackKey, category: 'other' }
  const report = scanSession(makeSession(events, 'D:\\AI_work_space\\plugin'), request, { envSecrets })
  const firstApi = report.groups.find(group => group.rule === 'api-key' && group.locations.some(location => location.seq === 0))
  assert.ok(firstApi)
  assert.equal(firstApi.category, 'credential')
  assert.equal(firstApi.severity, 'high')
  assert.equal(firstApi.occurrences, 2)
  assert.deepEqual(firstApi.locations.map(location => location.seq), [0, 1])
  const envGroup = report.groups.find(group => group.rule === 'local-env')
  assert.ok(envGroup)
  assert.match(envGroup.title, /DEPLOY_TOKEN/)
  const feedbackGroup = report.groups.find(group => group.locations.some(location => location.source === 'feedback'))
  assert.ok(feedbackGroup)
  assert.equal(feedbackGroup.locations[0].seq, 3)
  const passwordGroup = report.groups.find(group => group.rule === 'assignment' && group.locations.some(location => location.seq === 2))
  assert.ok(passwordGroup)
  assert.equal(passwordGroup.severity, 'medium')
  const entropyGroup = report.groups.find(group => group.rule === 'high-entropy')
  assert.ok(entropyGroup)
  assert.equal(entropyGroup.severity, 'info')
  const serialized = JSON.stringify(report.groups)
  for (const raw of [apiKey, envSecret, feedbackKey, 'RealPass9876', 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789']) {
    assert.equal(serialized.includes(raw), false, 'raw value leaked: ' + raw)
  }
  const again = scanSession(makeSession(events, 'D:\\AI_work_space\\plugin'), request, { envSecrets })
  assert.deepEqual(again.groups.map(group => group.id), report.groups.map(group => group.id))
})

test('scanning completes beyond the old 80-finding limit and pages cover every group once', () => {
  const events = []
  for (let index = 0; index < 120; index += 1) {
    events.push({ seq: index, type: 'tool/result', data: { output: keyFor(index) } })
  }
  const report = scanSession(makeSession(events), { kind: 'session-record' })
  assert.equal(report.summary.complete, true)
  assert.equal(report.summary.totalGroups, 120)
  assert.ok(report.groups.some(group => group.locations.some(location => location.seq === 119)))
  const seen = []
  let offset = 0
  let pages = 0
  while (offset !== null) {
    const page = pageGroups(report, offset, 20)
    assert.ok(page.groups.length <= 20)
    seen.push(...page.groups.map(group => group.id))
    offset = page.nextOffset
    pages += 1
  }
  assert.equal(pages, 6)
  assert.equal(new Set(seen).size, 120)
  assert.deepEqual(seen, report.groups.map(group => group.id))
})

test('report overflow and scan size overflow fail closed', () => {
  const events = [
    { seq: 0, type: 'tool/result', data: { output: keyFor(1) + ' ' + keyFor(2) + ' ' + keyFor(3) } },
  ]
  assert.throws(
    () => scanSession(makeSession(events), { kind: 'session-record' }, { maxGroups: 2 }),
    error => error instanceof ScanError && error.code === 'report-overflow',
  )
  assert.throws(
    () => scanSession(makeSession(events), { kind: 'session-record' }, { maxScanBytes: 40 }),
    error => error instanceof ScanError && error.code === 'session-too-large',
  )
})
