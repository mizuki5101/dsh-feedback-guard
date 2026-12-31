/** Pure local scanner for feedback-guard. No HTTP, no DSH service dependencies. */
import { Buffer } from 'node:buffer'
import { createHmac, randomBytes } from 'node:crypto'

export const MAX_SCAN_BYTES = 48 * 1024 * 1024
export const MAX_REPORT_GROUPS = 2000
export const REPORT_PAGE_SIZE = 20
export const MAX_REPORT_PAGE_SIZE = 50
export const MAX_LOCATIONS_PER_GROUP = 20

const GROUP_HMAC_KEY = randomBytes(32)

export class ScanError extends Error {
  constructor(code, message) { super(message); this.code = code }
}

const RULE_DEFS = {
  'private-key': {
    priority: 10, category: 'credential', severity: 'high', confidence: 'high',
    title: 'PEM 私钥块',
    reason: '同时匹配到 BEGIN/END，内容像一块完整的 PEM 私钥。',
  },
  'api-key': {
    priority: 20, category: 'credential', severity: 'high', confidence: 'high',
    title: '疑似 API 密钥',
    reason: '值带有常见服务商密钥前缀且长度足够，是明确的密钥形态。',
  },
  'jwt': {
    priority: 30, category: 'credential', severity: 'high', confidence: 'high',
    title: 'JWT 令牌',
    reason: '三段式 JWT，可能携带可复用的登录或授权凭据。',
  },
  'url-credential': {
    priority: 40, category: 'credential', severity: 'high', confidence: 'high',
    title: '带密码的 URL',
    reason: 'URL 中直接包含非占位符的用户名和密码，复制日志即可复现凭据。',
  },
  'local-env': {
    priority: 50, category: 'credential', severity: 'high', confidence: 'high',
    title: '本机环境变量值',
    reason: '日志中出现了当前进程某个敏感环境变量的完整值。',
  },
  'bearer': {
    priority: 60, category: 'credential', severity: 'high', confidence: 'high',
    title: 'Bearer 令牌',
    reason: 'Authorization 风格的 Bearer 令牌，通常可直接调用受保护接口。',
  },
  'assignment': {
    priority: 70, category: 'credential', severity: 'medium', confidence: 'medium',
    title: '疑似凭据赋值',
    reason: '凭据类字段被赋予了看起来像真实内容的值（已排除占位符、路径、代码表达式和常见示例）。',
  },
  'high-entropy': {
    priority: 80, category: 'entropy', severity: 'info', confidence: 'low',
    title: '随机字符串（低置信度）',
    reason: '长度和字符分布像随机 token，但缺少已知密钥格式或字段上下文；可能只是哈希、标识符或 Base64。',
  },
}

const RULES = [
  { id: 'private-key', re: /-----BEGIN ((?:[A-Z0-9]+ )?)PRIVATE KEY-----[\s\S]{32,8192}?-----END \1PRIVATE KEY-----/g, value: 'all' },
  { id: 'api-key', re: /\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}|glpat-[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{20,}|pplx-[A-Za-z0-9]{20,})\b/g, value: 'all' },
  { id: 'jwt', re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, value: 'all' },
  { id: 'url-credential', re: /[a-z][a-z0-9+.-]*:\/\/[^\s\/@:"'\x60<>]+:[^\s\/@:"'\x60<>]+@[^\s"'\x60<>]+/gi, value: 'all', trimTrailing: /[),.;\]}]+$/ },
  { id: 'bearer', re: /\bBearer\s+([A-Za-z0-9._~+/=-]{16,})/gd, value: 1, trimTrailing: /\.+$/ },
]

const ASSIGNMENT_KEY = String.raw`(?:[A-Za-z0-9]+[_-])*(?:api[_-]?key|client[_-]?secret|secret[_-]?key|access[_-]?key|private[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|id[_-]?token|secret|token|password|passwd|pwd)`
const ASSIGNMENT_RE = new RegExp(String.raw`(?<![A-Za-z0-9_-])(?:"(${ASSIGNMENT_KEY})"|(${ASSIGNMENT_KEY}))\s*[:=]\s*(?:"([^"\n]{8,})"|'([^'\n]{8,})'|\x60([^\x60\n]{8,})\x60|([^\s"'\x60,;)\]}]{8,}))`, 'gid')
const ENV_NAME_RE = /(SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY)/i
const GUIDED_VALUE_RE = /^(?:(?:\*{3,}|x{3,}|\.{3,}|…)|<[^>]+>|\[[^\]]+\]|\{\{[^}]+\}\}|\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|process\.env\.[A-Za-z0-9_]+|env\.[A-Za-z0-9_]+|(?:your|example|sample|placeholder|replace|dummy)[_-].*|changeme.*|redacted.*|(?:none|null|undefined|true|false|todo|tbd|n\/a|not[_-]?set|anonymous|disabled|enabled|required))$/i
const COMMON_NON_SECRETS = new Set([
  'password', 'secret', 'token', 'changeme', 'change-me', 'example', 'example123',
  'your-secret-here', 'your_secret_here', 'not-a-secret', 'test', 'testing',
  'development', 'production', 'staging', 'localhost', 'placeholder', 'redacted',
])

function isPathOrUrl(value) {
  return /^(?:[A-Za-z]:[\\/]|\\\\|\/|~[\\/]|\.{1,2}[\\/])/.test(value)
    || /^[a-z][a-z0-9+.-]*:\/\//i.test(value)
}

function isPlaceholderValue(value) {
  return GUIDED_VALUE_RE.test(value) || COMMON_NON_SECRETS.has(value.toLowerCase()) || isPathOrUrl(value)
}

function isPlaceholderCredentialPart(value) {
  if (/^(?:x{3,}|\*{3,}|\.{3,}|…|<[^>]+>|\$\{[^}]+\})$/.test(value)) return true
  return /^(?:user|username|usr|login|admin|demo|example|test|foo|bar|baz|name|account|password|passwd|pass|pwd|secret|token|changeme|placeholder)$/i.test(value)
}

function isPlaceholderUrlCredential(value) {
  const match = /^[a-z][a-z0-9+.-]*:\/\/([^:@/]+):([^@/]+)@/i.exec(value)
  return match !== null && isPlaceholderCredentialPart(match[1]) && isPlaceholderCredentialPart(match[2])
}

function isCodeExpressionValue(value) {
  return /^(?:\+\+|--|[!(){}\[\].])/.test(value)
    || /^[A-Za-z_$][A-Za-z0-9_$]*\.[A-Za-z_$]/.test(value)
    || /^[A-Za-z_$][A-Za-z0-9_$]*\(/.test(value)
}

export function collectEnvSecrets(env = process.env) {
  const byValue = new Map()
  for (const [name, value] of Object.entries(env)) {
    if (typeof value !== 'string') continue
    if (!ENV_NAME_RE.test(name)) continue
    if (value.length < 8 || value.length > 512) continue
    if (isPlaceholderValue(value)) continue
    if (/^(?:true|false|undefined|null|none|\d+)$/i.test(value)) continue
    if (!byValue.has(value)) byValue.set(value, name)
  }
  return [...byValue.entries()]
    .map(([value, name]) => ({ name, value }))
    .sort((a, b) => b.value.length - a.value.length)
}

function shannon(text) {
  const counts = new Map()
  for (const ch of text) counts.set(ch, (counts.get(ch) ?? 0) + 1)
  let value = 0
  for (const count of counts.values()) { const p = count / text.length; value -= p * Math.log2(p) }
  return value
}

function maskValue(value) {
  const clean = String(value).replace(/\s+/g, ' ')
  if (clean.length <= 6) return '•'.repeat(Math.max(1, clean.length))
  return clean.slice(0, 3) + '…' + clean.slice(-2)
}

function snippetAround(text, candidate, radius, masks) {
  let from = Math.max(0, candidate.start - radius)
  let to = Math.min(text.length, candidate.end + radius)
  const relevant = new Set()
  let changed = true
  while (changed) {
    changed = false
    for (const mask of masks) {
      if (mask.valueStart < to && mask.valueEnd > from && !relevant.has(mask)) {
        relevant.add(mask)
        const nextFrom = Math.min(from, mask.valueStart)
        const nextTo = Math.max(to, mask.valueEnd)
        if (nextFrom !== from || nextTo !== to) { from = nextFrom; to = nextTo; changed = true }
      }
    }
  }
  const replacementFor = mask => {
    const raw = text.slice(mask.valueStart, mask.valueEnd)
    const isPrimary = mask.valueStart === candidate.valueStart && mask.valueEnd === candidate.valueEnd
    return isPrimary && candidate.replacement !== undefined ? candidate.replacement : maskValue(raw)
  }
  const ordered = [...relevant].sort((a, b) => a.valueStart - b.valueStart || b.valueEnd - a.valueEnd)
  const clusters = []
  for (const mask of ordered) {
    const replacement = replacementFor(mask)
    const last = clusters[clusters.length - 1]
    if (last === undefined || mask.valueStart > last.end) {
      clusters.push({ start: mask.valueStart, end: mask.valueEnd, replacement, primary: mask === candidate })
    } else {
      last.end = Math.max(last.end, mask.valueEnd)
      if (mask === candidate) { last.replacement = replacement; last.primary = true }
    }
  }
  const pieces = []
  let cursor = from
  for (const cluster of clusters) {
    if (cluster.start > cursor) pieces.push(text.slice(cursor, cluster.start))
    pieces.push(cluster.replacement)
    cursor = Math.max(cursor, cluster.end)
  }
  if (cursor < to) pieces.push(text.slice(cursor, to))
  return (from > 0 ? '…' : '') + pieces.join('').replace(/\s+/g, ' ') + (to < text.length ? '…' : '')
}

function groupIdFor(value) {
  return createHmac('sha256', GROUP_HMAC_KEY).update(value).digest('base64url').slice(0, 24)
}

function trimMatch(text, start, end, trailing) {
  if (!trailing) return [start, end]
  let next = end
  while (next > start && trailing.test(text.slice(start, next))) { trailing.lastIndex = 0; next -= 1 }
  return [start, next]
}

function detectRuleMatches(text, out) {
  for (const rule of RULES) {
    rule.re.lastIndex = 0
    let match
    while ((match = rule.re.exec(text)) !== null) {
      const fullStart = match.index
      const fullEnd = fullStart + match[0].length
      let valueStart, valueEnd
      if (rule.value === 'all') { valueStart = fullStart; valueEnd = fullEnd }
      else { valueStart = match.indices[rule.value][0]; valueEnd = match.indices[rule.value][1] }
      if (rule.trimTrailing) [valueStart, valueEnd] = trimMatch(text, valueStart, valueEnd, rule.trimTrailing)
      if (valueEnd <= valueStart) continue
      const value = text.slice(valueStart, valueEnd)
      if (rule.id === 'url-credential' && isPlaceholderUrlCredential(value)) continue
      out.push({
        rule: rule.id, value,
        start: fullStart, end: fullEnd, valueStart, valueEnd, text,
      })
    }
  }
}

function detectAssignmentMatches(text, out) {
  ASSIGNMENT_RE.lastIndex = 0
  let match
  while ((match = ASSIGNMENT_RE.exec(text)) !== null) {
    const keyGroup = match.indices[1] ?? match.indices[2]
    let valueGroup = null
    for (const group of [3, 4, 5, 6]) { if (match.indices[group]) { valueGroup = group; break } }
    if (!keyGroup || !valueGroup) continue
    let [valueStart, valueEnd] = match.indices[valueGroup]
    while (valueStart < valueEnd && /\s/.test(text[valueStart])) valueStart += 1
    while (valueEnd > valueStart && /\s/.test(text[valueEnd - 1])) valueEnd -= 1
    if (valueEnd - valueStart < 8) continue
    const value = text.slice(valueStart, valueEnd)
    if (isPlaceholderValue(value) || isCodeExpressionValue(value)) continue
    out.push({
      rule: 'assignment', value, start: keyGroup[0], end: valueEnd,
      valueStart, valueEnd, text,
    })
  }
}

function detectEnvMatches(text, envSecrets, out) {
  for (const secret of envSecrets) {
    let from = 0
    let index
    while ((index = text.indexOf(secret.value, from)) !== -1) {
      out.push({
        rule: 'local-env', value: secret.value, start: index, end: index + secret.value.length,
        valueStart: index, valueEnd: index + secret.value.length, text,
        title: '本机环境变量 ' + secret.name + ' 的值',
        reason: '日志中出现了本机环境变量 ' + secret.name + ' 的完整值。',
        replacement: '[已隐藏:' + secret.name + ']',
      })
      from = index + Math.max(1, secret.value.length)
    }
  }
}

function looksLikePathOrHash(text, token, start, end) {
  if (/^[0-9a-fA-F]{32,}$/.test(token)) return true
  if (/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(token)) return true
  if (token.includes('/') || token.includes('+') || token.endsWith('=')) return true
  const prev = text[start - 1] ?? ''
  const next = text[end] ?? ''
  if (prev === '\\' || prev === '/' || next === '\\' || next === '/') return true
  if (prev === ':' && /[A-Za-z]/.test(text[start - 2] ?? '')) return true
  const before = text.slice(Math.max(0, start - 32), start).toLowerCase()
  if (/(?:sha(?:1|224|256|384|512)|md5|integrity)[-_=:\s"']*$/.test(before)) return true
  if (/(?:base64|;base64)[,:]?\s*$/.test(before)) return true
  if (next === '.' && /^(?:js|ts|tsx|jsx|json|lock|log|txt|md|yaml|yml|toml|zip|png|jpg|jpeg|pdf|docx|xlsx|exe|dll|so|dylib|py|go|rs|java|class|map|bin|dat|csv)\b/i.test(text.slice(end + 1))) return true
  return false
}

function detectEntropyMatches(text, out) {
  const re = /[A-Za-z0-9+/=_-]{32,}/g
  let match
  while ((match = re.exec(text)) !== null) {
    const token = match[0]
    const start = match.index
    const end = start + token.length
    if (!/[a-z]/.test(token) || !/[A-Z]/.test(token) || !/[0-9]/.test(token)) continue
    if (shannon(token) < 4.2) continue
    if (looksLikePathOrHash(text, token, start, end)) continue
    out.push({ rule: 'high-entropy', value: token, start, end, valueStart: start, valueEnd: end, text })
  }
}

function addCandidate(state, candidate, meta, masks) {
  const def = RULE_DEFS[candidate.rule]
  let group = state.groups.get(candidate.value)
  if (group === undefined) {
    if (state.groups.size >= state.maxGroups) {
      throw new ScanError('report-overflow', '疑似命中分组超过 ' + state.maxGroups + ' 组，无法生成完整报告，已阻止提交')
    }
    group = {
      id: groupIdFor(candidate.value),
      category: def.category, severity: def.severity, confidence: def.confidence,
      rule: candidate.rule,
      title: candidate.title ?? def.title,
      reason: candidate.reason ?? def.reason,
      preview: snippetAround(candidate.text, candidate, 28, masks),
      context: snippetAround(candidate.text, candidate, 72, masks),
      occurrences: 0,
      locations: [],
      locationsTruncated: false,
    }
    state.groups.set(candidate.value, group)
  } else if (def.priority < RULE_DEFS[group.rule].priority) {
    group.category = def.category
    group.severity = def.severity
    group.confidence = def.confidence
    group.rule = candidate.rule
    group.title = candidate.title ?? def.title
    group.reason = candidate.reason ?? def.reason
    group.preview = snippetAround(candidate.text, candidate, 28, masks)
    group.context = snippetAround(candidate.text, candidate, 72, masks)
  }
  group.occurrences += 1
  const existing = group.locations.find(loc => loc.seq === meta.seq && loc.type === meta.type && loc.source === meta.source)
  if (existing !== undefined) existing.count += 1
  else if (group.locations.length < MAX_LOCATIONS_PER_GROUP) group.locations.push({ seq: meta.seq, type: meta.type, source: meta.source, count: 1 })
  else group.locationsTruncated = true
}

function scanText(text, meta, state) {
  if (typeof text !== 'string' || text.length === 0) return
  const bytes = Buffer.byteLength(text, 'utf8')
  if (state.bytes + bytes > state.maxBytes) {
    throw new ScanError('session-too-large', '本次反馈会授权上传的内容超过 ' + Math.round(state.maxBytes / 1024 / 1024) + ' MB，无法完整预检，已阻止提交')
  }
  state.bytes += bytes
  const candidates = []
  detectRuleMatches(text, candidates)
  detectAssignmentMatches(text, candidates)
  detectEnvMatches(text, state.envSecrets, candidates)
  detectEntropyMatches(text, candidates)
  candidates.sort((a, b) => RULE_DEFS[a.rule].priority - RULE_DEFS[b.rule].priority)
  const seen = new Set()
  const accepted = []
  for (const candidate of candidates) {
    const key = candidate.value + '\u0000' + candidate.valueStart + '\u0000' + candidate.valueEnd
    if (seen.has(key)) continue
    seen.add(key)
    accepted.push(candidate)
  }
  for (const candidate of accepted) addCandidate(state, candidate, meta, accepted)
}

function normalizeSerialized(value) {
  return JSON.stringify(value).replace(/\\"/g, '"')
}

export function pendingEntry(request) {
  if (request.kind === 'message-delete') return undefined
  if (request.text === undefined && request.category === undefined) return undefined
  return { ...(request.text === undefined ? {} : { text: request.text }), ...(request.category === undefined ? {} : { category: request.category }) }
}

function severityRank(severity) { return severity === 'high' ? 0 : severity === 'medium' ? 1 : 2 }

function scrubDetectedValues(groups, values) {
  const needles = [...new Set(values)].filter(value => typeof value === 'string' && value.length >= 4).sort((a, b) => b.length - a.length)
  const scrub = text => {
    let result = text
    for (const value of needles) {
      if (result.includes(value)) result = result.split(value).join('[已隐藏]')
    }
    return result
  }
  for (const group of groups) {
    group.preview = scrub(group.preview)
    group.context = scrub(group.context)
  }
  return scrub
}

function buildSummary(groups) {
  const byCategory = {
    credential: { groups: 0, occurrences: 0 },
    entropy: { groups: 0, occurrences: 0 },
  }
  const bySeverity = { high: { groups: 0, occurrences: 0 }, medium: { groups: 0, occurrences: 0 }, info: { groups: 0, occurrences: 0 } }
  let totalOccurrences = 0
  for (const group of groups) {
    totalOccurrences += group.occurrences
    const cat = byCategory[group.category] ?? (byCategory[group.category] = { groups: 0, occurrences: 0 })
    cat.groups += 1; cat.occurrences += group.occurrences
    const sev = bySeverity[group.severity] ?? (bySeverity[group.severity] = { groups: 0, occurrences: 0 })
    sev.groups += 1; sev.occurrences += group.occurrences
  }
  return { complete: true, totalGroups: groups.length, totalOccurrences, byCategory, bySeverity }
}

export function scanSession(session, request, options = {}) {
  const envSecrets = options.envSecrets ?? []
  const state = {
    bytes: 0, groups: new Map(),
    maxBytes: options.maxScanBytes ?? MAX_SCAN_BYTES,
    maxGroups: options.maxGroups ?? MAX_REPORT_GROUPS,
    envSecrets,
  }
  const header = session.header
  const headerFacts = {
    version: header.version, id: String(header.id), createdAt: header.createdAt,
    ...(header.cwd === undefined ? {} : { cwd: header.cwd }),
    ...(header.parentSession === undefined ? {} : { parentSession: String(header.parentSession) }),
    ...(header.isSeeded ? { isSeeded: true, inheritedEventCount: Number(session.inheritedEventCount) } : {}),
    ...(header.origin === undefined ? {} : { origin: header.origin }),
    ...(header.delegationDepth === undefined ? {} : { delegationDepth: header.delegationDepth }),
    ...(header.agentPreset === undefined ? {} : { agentPreset: header.agentPreset }),
  }
  scanText(normalizeSerialized(headerFacts), { seq: null, type: 'session/header', source: 'header' }, state)
  const events = session.snapshotEvents(0)
  for (const event of events) {
    let text
    try { text = normalizeSerialized(event.data) } catch {
      throw new ScanError('scan-failed', '事件 seq ' + String(event.seq) + ' 无法序列化，预检中止，已阻止提交')
    }
    scanText(text, { seq: Number(event.seq), type: String(event.type), source: 'log' }, state)
  }
  const pending = pendingEntry(request)
  if (pending !== undefined) {
    scanText(normalizeSerialized(pending), { seq: session.seq, type: '本次反馈内容', source: 'feedback' }, state)
  }
  const rawValues = [...state.groups.keys()]
  const groups = [...state.groups.values()]
  const scrub = scrubDetectedValues(groups, rawValues)
  groups.sort((a, b) => {
    const bySeverity = severityRank(a.severity) - severityRank(b.severity)
    if (bySeverity !== 0) return bySeverity
    if (a.occurrences !== b.occurrences) return b.occurrences - a.occurrences
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0
  })
  return {
    formatVersion: header.version,
    seq: session.seq,
    eventCount: events.length,
    scannedBytes: state.bytes,
    summary: buildSummary(groups),
    context: { ...(typeof header.cwd === 'string' && header.cwd.length > 0 ? { workspacePath: scrub(header.cwd) } : {}) },
    groups,
  }
}

export function pageGroups(report, offset = 0, limit = REPORT_PAGE_SIZE) {
  const start = Number.isInteger(offset) && offset >= 0 ? offset : 0
  const size = Math.min(MAX_REPORT_PAGE_SIZE, Math.max(1, Number.isInteger(limit) ? limit : REPORT_PAGE_SIZE))
  const groups = report.groups.slice(start, start + size)
  const nextOffset = start + groups.length < report.groups.length ? start + groups.length : null
  return { groups, offset: start, limit: size, total: report.groups.length, nextOffset }
}
