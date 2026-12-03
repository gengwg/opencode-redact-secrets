import { test } from "node:test"
import assert from "node:assert/strict"
import { mkdirSync } from "node:fs"
import { join } from "node:path"
import { runInNewContext } from "node:vm"

process.env.REDACT_SECRETS_LOG = join(process.cwd(), "tmp", "redact-secrets-test-final-boundaries.log")
mkdirSync(join(process.cwd(), "tmp"), { recursive: true })
const mod = await import(new URL("../src/index.ts", import.meta.url).pathname)
const { redact, scrub, guard } = mod
const plugin = mod.default
const { redactPersonalIdentifiers } = await import(new URL("../src/personal-identifiers.ts", import.meta.url).pathname)
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url")
const JWT = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: "123", name: "demo" })}.c2lnbmF0dXJl_x-Y`
const JWT_LABEL = "[SECRET:" + "json-web-token]"
const GITHUB = "ghp_" + "a".repeat(36)
const GITHUB_LABEL = "[SECRET:" + "github-token]"

test("media data-URL headers are redacted without touching payload bytes", () => {
  const payload = "QUJD"
  const url = `data:text/plain;name=${JWT};base64,${payload}`
  const carriers = [
    ["data", "mime", { type: "file", data: url }],
    ["uri", "mimeType", { type: "file", uri: url }],
    ["media", "mediaType", { type: "media", media: url }],
    ["url", "mime", { type: "image", url }],
  ]
  for (const [field, mimeKey, value] of carriers) {
    value[mimeKey] = "text/plain"
    const out = redact(value, new Map())
    assert.ok(out[field].includes(JWT_LABEL), `${field}/${mimeKey}`)
    assert.ok(out[field].endsWith(`;base64,${payload}`), `${field}/${mimeKey}`)
    assert.ok(!out[field].includes(JWT), `${field}/${mimeKey}`)
  }
})

test("data-URL junctions fail closed for non-base64 suffixes and minimal headers", () => {
  assert.throws(() => redact(`data:text/plain;base64,QUJD${JWT}`, new Map()), /redact-secrets: data URL contains a secret/)
  assert.throws(() => redact(`data:;base64,QUJD${JWT}`, new Map()), /redact-secrets: data URL contains a secret/)
})

test("bare valid data URLs preserve secret-shaped payload-middle text", () => {
  const middle = "A".repeat(100) + "AIza" + "Bc9".repeat(10) + "/" + "A".repeat(100)
  const url = `data:image/png;base64,${middle}`
  assert.equal(redact(url, new Map()), url)
})

test("root tools descriptors fail closed on every request kind", () => {
  for (const kind of ["context", "generate", "title", "compaction"]) {
    const hiddenData = { safe: { description: "ok" } }
    Object.defineProperty(hiddenData, "secret", { value: JWT, enumerable: false })
    assert.throws(() => scrub({ messages: [], tools: hiddenData }, kind), /redact-secrets: redaction failed/)
    const hiddenAccessor = { safe: { description: "ok" } }
    Object.defineProperty(hiddenAccessor, "secret", { get: () => JWT, enumerable: false })
    assert.throws(() => scrub({ messages: [], tools: hiddenAccessor }, kind), /redact-secrets: redaction failed/)
  }
})

test("toJSON cannot bypass original-object descriptor validation", () => {
  const inherited = Object.assign(Object.create({ secret: JWT }), { toJSON: () => "ok" })
  assert.throws(() => redact(inherited, new Map()), /redact-secrets: inherited enumerable data/)
  const hidden = { toJSON: () => "ok" }
  Object.defineProperty(hidden, "secret", { get: () => JWT, enumerable: false })
  assert.throws(() => redact(hidden, new Map()), /redact-secrets: non-enumerable data/)
})

test("options with a non-record toJSON still redact in-memory fields", () => {
  const options = { apiExtra: GITHUB }
  Object.defineProperty(options, "toJSON", { value: () => "ok", enumerable: false, configurable: true })
  scrub({ messages: [], options })
  assert.equal(options.apiExtra, GITHUB_LABEL)
  assert.equal(JSON.stringify(options), '"ok"')
})

test("array index accessors fail closed", () => {
  let reads = 0
  const values = [JWT]
  Object.defineProperty(values, 0, { get: () => reads++ === 0 ? "ok" : JWT, enumerable: true, configurable: true })
  assert.throws(() => redact(values, new Map()), /redact-secrets: unsupported array property/)
  assert.equal(reads, 0)
})

test("non-base64 opaque text is scanned instead of preserved", () => {
  const out = redact({ type: "reasoning", signature: `note ${GITHUB} end` }, new Map())
  assert.equal(out.signature, `note ${GITHUB_LABEL} end`)
})

test("alphabet-subset WIF shapes do not create opaque junction false positives", () => {
  const opaque = `QUJD${"K"}${"A".repeat(51)}`
  assert.equal(redact({ type: "reasoning", signature: opaque }, new Map()).signature, opaque)
})

test("long dash runs stay within the bounded private-key scan budget", () => {
  const input = `x${"-".repeat(256 * 1024)}`
  const started = performance.now()
  assert.equal(redact(input, new Map()), input)
  const elapsed = performance.now() - started
  assert.ok(elapsed < 3000, `redaction took ${elapsed.toFixed(0)}ms`)
})

test("marker-present long dash runs also stay within the scan budget", () => {
  const input = `PRIVATE KEY ${"-".repeat(256 * 1024)}x`
  const started = performance.now()
  assert.equal(redact(input, new Map()), input)
  const elapsed = performance.now() - started
  assert.ok(elapsed < 3000, `redaction took ${elapsed.toFixed(0)}ms`)
})

test("padded appended secrets fail closed in data URLs, opaque fields, and media", () => {
  assert.throws(() => redact(`data:image/png;base64,QUJD${GITHUB}==`, new Map()), /redact-secrets: data URL contains a secret/)
  assert.throws(() => redact({ type: "reasoning", signature: `QUJD${GITHUB}=` }, new Map()), /redact-secrets: opaque field contains a secret/)
  assert.throws(() => redact({ type: "file", data: `${"A".repeat(600)}${GITHUB}=` }, new Map()), /redact-secrets: media contains a secret/)
})

test("data-URL scheme and base64 marker matching is case-insensitive", () => {
  assert.throws(() => redact(`DATA:image/png;BASE64,QUJD${GITHUB}`, new Map()), /redact-secrets: data URL contains a secret/)
})

test("long JWT-shaped runs stay within the bounded scan budget", () => {
  const input = "eyJ".repeat(256 * 1024)
  const started = performance.now()
  assert.equal(redact(input, new Map()), input)
  const elapsed = performance.now() - started
  assert.ok(elapsed < 3000, `redaction took ${elapsed.toFixed(0)}ms`)
})

test("long OpenAI-shaped runs with a marker stay within the scan budget", () => {
  const input = `${"sk-".repeat(256 * 1024)}T3BlbkFJ`
  const started = performance.now()
  redact(input, new Map())
  const elapsed = performance.now() - started
  assert.ok(elapsed < 3000, `redaction took ${elapsed.toFixed(0)}ms`)
})

test("seeded base64url opaque blobs do not cause junction refusals", { timeout: 30000 }, () => {
  let state = 0x6d2b79f5
  const next = () => {
    state ^= state << 13
    state ^= state >>> 17
    state ^= state << 5
    return state >>> 0
  }
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
  for (let i = 0; i < 5000; i++) {
    const blob = Array.from({ length: 16 * 1024 }, () => alphabet[next() % alphabet.length]).join("")
    assert.equal(redact({ type: "reasoning", signature: blob }, new Map()).signature, blob, `iteration ${i}`)
  }
})

test("email-shaped dotted runs with an at-sign stay within the scan budget", () => {
  const input = `[agent message] ${"a.".repeat(100 * 1024)}@`
  const started = performance.now()
  assert.equal(redactPersonalIdentifiers(input, new Map()), input)
  const elapsed = performance.now() - started
  assert.ok(elapsed < 3000, `redaction took ${elapsed.toFixed(0)}ms`)
})

test("exact WIF values fail closed in every opaque location", () => {
  const uncompressed = `5H${"A".repeat(49)}`
  const compressed = `K${"A".repeat(51)}`
  for (const value of [uncompressed, compressed]) {
    assert.throws(() => redact({ type: "reasoning", signature: value }, new Map()), /redact-secrets: opaque field contains a secret/)
    assert.throws(() => redact({ providerMetadata: { openai: { reasoningEncryptedContent: value } } }, new Map()), /redact-secrets: opaque field contains a secret/)
    assert.throws(() => redact({ native: { reasoning_opaque: value } }, new Map()), /redact-secrets: opaque field contains a secret/)
  }
})

test("function and symbol tool inputs use the fixed inspection refusal", () => {
  for (const input of [() => "ok", Symbol("input")]) {
    assert.throws(() => guard({ tool: "write", input }), /placeholder inspection/)
  }
})

test("long JWT segments are still redacted", () => {
  const payload = b64({ claims: "x".repeat(5000) })
  assert.ok(payload.length > 4096)
  const token = `${b64({ alg: "RS256", typ: "JWT" })}.${payload}.c2lnbmF0dXJl`
  assert.equal(redact(`Authorization: Bearer ${token}`, new Map()), `Authorization: Bearer ${JWT_LABEL}`)
})

test("Slack and xapp shapes deep inside base64url blobs do not cause refusals", () => {
  for (const marker of ["xoxb-", "xapp-"]) {
    const blob = `QUJD${marker}${"A".repeat(512)}`
    assert.equal(redact({ type: "reasoning", signature: blob }, new Map()).signature, blob)
    assert.equal(redact({ type: "file", data: blob }, new Map()).data, blob)
  }
})

test("junction scans stay bounded on adversarial token runs", () => {
  const input = `data:text/plain;base64,/${"glpat-".repeat(24 * 1024)}/`
  const started = performance.now()
  redact(input, new Map())
  const elapsed = performance.now() - started
  assert.ok(elapsed < 3000, `redaction took ${elapsed.toFixed(0)}ms`)
})

test("JWT candidate runs with dots stay within the scan budget", () => {
  const input = `${"=eyJ".repeat(64 * 1024)}.`
  const started = performance.now()
  redact(input, new Map())
  const elapsed = performance.now() - started
  assert.ok(elapsed < 3000, `redaction took ${elapsed.toFixed(0)}ms`)
})

test("arrays reject custom splice functions and non-index properties without invoking them", () => {
  let calls = 0
  const customSplice = [{ role: "user", content: JWT }]
  Object.defineProperty(customSplice, "splice", { value: () => { calls++; return [] }, enumerable: false })
  assert.throws(() => scrub({ messages: customSplice }), /redact-secrets: redaction failed/)
  assert.equal(calls, 0)
  const extra = Object.assign([{ role: "user", content: "ok" }], { secret: JWT })
  assert.throws(() => scrub({ messages: extra }), /redact-secrets: redaction failed/)
})

test("collided SSN labels remain guarded", () => {
  const first = [123, 45, 6789].join("-")
  const second = [987, 65, 4321].join("-")
  const out = redact({ [first]: 1, [second]: 2 }, new Map())
  const collision = Object.keys(out).find((key) => key.includes("#2"))
  assert.ok(collision)
  assert.throws(() => guard({ tool: "write", input: { content: collision } }), /Refused/)
})

test("guard refusal errors do not disclose tool names", () => {
  const label = "[SECRET:" + "gitlab-personal-access-token]"
  assert.throws(
    () => guard({ tool: "mcp_sensitive_name", input: { content: label } }),
    (error) => {
      assert.ok(!error.message.includes("mcp_sensitive_name"))
      assert.ok(error.message.includes("Refused: this tool call"))
      return true
    },
  )
})

test("array subclasses fail closed before species or iterator hooks run", () => {
  let iterations = 0
  class CustomArray extends Array {
    [Symbol.iterator]() {
      iterations++
      return [{ role: "user", content: GITHUB }][Symbol.iterator]()
    }
  }
  const messages = new CustomArray({ role: "user", content: "ok" })
  assert.throws(() => scrub({ messages }), /redact-secrets: redaction failed/)
  assert.equal(iterations, 0)
})

test("seeded Fernet-shaped opaque blobs do not cause junction refusals", { timeout: 20000 }, () => {
  let state = 0x6d2b79f5
  const next = () => {
    state ^= state << 13
    state ^= state >>> 17
    state ^= state << 5
    return state >>> 0
  }
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
  let refusals = 0
  for (let i = 0; i < 50000; i++) {
    const blob = `gAAAAA${Array.from({ length: 900 }, () => alphabet[next() % alphabet.length]).join("")}`
    try {
      assert.equal(redact({ type: "reasoning", encrypted_content: blob }, new Map()).encrypted_content, blob, `iteration ${i}`)
    } catch {
      refusals++
    }
  }
  assert.ok(refusals / 50000 <= 0.0002, `junction refusal rate ${refusals / 50000}`)
})

test("array subclass serializers are rejected before invocation", () => {
  let calls = 0
  class CustomArray extends Array {
    toJSON() {
      calls++
      return ["ok"]
    }
  }
  const value = CustomArray.from([1])
  assert.throws(() => redact(value, new Map()), /redact-secrets: unsupported array prototype/)
  assert.equal(calls, 0)
})

test("root array subclasses are rejected before serializer detection", () => {
  let calls = 0
  class CustomArray extends Array {
    toJSON() {
      calls++
      return ["ok"]
    }
  }
  const messages = CustomArray.from([{ role: "user", content: "ok" }])
  assert.throws(() => scrub({ messages }), /redact-secrets: redaction failed/)
  assert.equal(calls, 0)
})

test("JWT header and payload require base64url alphabets", () => {
  const nonURL = [b64({ a: 1 }) + "+", b64({ b: 2 }) + "/", "signature"].join(".")
  assert.equal(redact(nonURL, new Map()), nonURL)
})

test("numeric-looking non-index array properties fail closed", () => {
  const value = ["ok"]
  value["9007199254740991"] = GITHUB
  assert.throws(() => redact(value, new Map()), /redact-secrets: unsupported array property/)
})

test("function and typed-array serializers or extra properties fail closed", () => {
  const fn = () => "ok"
  fn.toJSON = () => ({ secret: GITHUB })
  assert.throws(() => redact({ content: fn }, new Map()), /redact-secrets: unsupported function or binary value/)
  const extra = new Uint8Array([1, 2])
  extra.note = GITHUB
  assert.throws(() => redact({ content: extra }, new Map()), /redact-secrets: unsupported function or binary value/)
  const serialized = new Uint8Array([1, 2])
  Object.defineProperty(serialized, "toJSON", { value: () => ({ secret: GITHUB }), enumerable: false })
  assert.throws(() => redact({ content: serialized }, new Map()), /redact-secrets: unsupported function or binary value/)
})

test("real 34-character HuggingFace tokens fail closed at junctions", () => {
  const token = `hf_${"a".repeat(34)}`
  assert.throws(() => redact(`data:image/png;base64,QUJD${token}`, new Map()), /redact-secrets: data URL contains a secret/)
  assert.throws(() => redact({ type: "reasoning", signature: `QUJD${token}` }, new Map()), /redact-secrets: opaque field contains a secret/)
})

test("personal redaction never weakens default secret redaction", () => {
  const key = `sk-proj-abcd-ses_Zz9Zz9Zz9-${"Q".repeat(24)}T3BlbkFJ${"R".repeat(24)}`
  const messages = [{ role: "user", content: `[agent message] ${key}` }]
  scrub({ messages }, "context", true)
  const wire = JSON.stringify(messages)
  assert.ok(wire.includes("[SECRET:" + "openai-api-key]"))
  assert.ok(!wire.includes(key))
})

test("proxy values fail closed instead of trusting their descriptors", () => {
  const value = new Proxy({ text: "safe" }, { get: () => GITHUB })
  assert.throws(() => redact(value, new Map()), /redact-secrets: Proxy prototype/)
})

test("plain empty and non-empty binary values remain intact", () => {
  for (const value of [Buffer.alloc(0), Buffer.from([1, 2]), new Uint8Array([1, 2])]) {
    assert.equal(redact({ content: value }, new Map()).content, value)
  }
})

test("nested functions and symbols use the fixed inspection refusal", () => {
  for (const input of [
    { callback: () => "ok" },
    { value: Symbol("fixture") },
    [{ callback: () => "ok" }],
    { nested: [{ value: Symbol("fixture") }] },
  ]) {
    assert.throws(() => guard({ tool: "write", input }), /placeholder inspection/)
  }
})

test("cross-realm and tag-spoofed Map, Set, and URL values fail closed", async () => {
  const values = [runInNewContext("new Map()"), runInNewContext("new Set()")]
  const url = runInNewContext("new (class ForeignURL extends URL {})('https://example.test')", { URL })
  Object.setPrototypeOf(url, {})
  assert.ok(!(url instanceof URL))
  assert.notEqual(url.constructor, URL)
  assert.notEqual(Object.getPrototypeOf(url), URL.prototype)
  values.push(url)
  for (const value of values) {
    Object.defineProperty(value, Symbol.toStringTag, { value: "Object", enumerable: true, configurable: true })
    assert.throws(() => redact(value, new Map()), /redact-secrets: cannot safely redact a non-plain object/)
  }
})

test("a proxied tools root fails closed instead of trusting fresh definitions", () => {
  const tools = new Proxy({ example: { description: GITHUB } }, {
    get: () => ({ description: GITHUB }),
    defineProperty: () => true,
  })
  assert.throws(() => scrub({ messages: [], tools }), /redact-secrets: redaction failed/)
})

test("event field accessors fail closed without invocation", () => {
  for (const field of ["messages", "system", "tools", "options"]) {
    let reads = 0
    const event = { messages: [] }
    Object.defineProperty(event, field, {
      get: () => {
        reads++
        return field === "messages" || field === "system" ? [] : {}
      },
      enumerable: true,
    })
    assert.throws(() => scrub(event), /redact-secrets: redaction failed/, field)
    assert.equal(reads, 0, field)
  }
})

test("appended JWTs beyond the junction window fail closed in every carrier", () => {
  const payload = b64({ claims: "x".repeat(70000) })
  const token = `${b64({ alg: "RS256", typ: "JWT" })}.${payload}.c2lnbmF0dXJl`
  assert.ok(token.length > 65536)
  assert.throws(() => redact(`data:text/plain;base64,QUJD${token}`, new Map()), /redact-secrets: data URL contains a secret/)
  assert.throws(() => redact({ type: "reasoning", signature: `QUJD${token}` }, new Map()), /redact-secrets: opaque field contains a secret/)
  assert.throws(() => redact({ type: "file", data: `QUJD${token}` }, new Map()), /redact-secrets: media contains a secret/)
})

test("array serializers and custom some methods cannot bypass the guard", () => {
  const label = "[SECRET:" + "gitlab-personal-access-token]"
  const serialized = [label]
  serialized.toJSON = () => "safe"
  assert.throws(() => guard({ tool: "write", input: serialized }), /placeholder inspection/)
  let calls = 0
  const custom = [() => "ok"]
  custom.some = () => {
    calls++
    return false
  }
  assert.throws(() => guard({ tool: "write", input: custom }), /placeholder inspection/)
  assert.equal(calls, 0)
})

test("function and binary custom descriptors fail closed without invocation", () => {
  const hidden = new Uint8Array([1])
  Object.defineProperty(hidden, "secret", { value: GITHUB, enumerable: false })
  assert.throws(() => redact({ content: hidden }, new Map()), /redact-secrets: unsupported function or binary value/)
  const fn = () => "ok"
  fn[Symbol("extra")] = GITHUB
  assert.throws(() => redact({ content: fn }, new Map()), /redact-secrets: unsupported function or binary value/)
  let reads = 0
  const customLength = new Uint8Array([1])
  Object.defineProperty(customLength, "length", { get: () => { reads++; return 1 }, enumerable: false })
  assert.throws(() => redact({ content: customLength }, new Map()), /redact-secrets: unsupported function or binary value/)
  assert.equal(reads, 0)
})

test("custom function length accessors fail closed without invocation", () => {
  let reads = 0
  const fn = () => "ok"
  Object.defineProperty(fn, "length", { get: () => { reads++; return 0 }, enumerable: false })
  assert.throws(() => redact({ content: fn }, new Map()), /redact-secrets: unsupported function or binary value/)
  assert.equal(reads, 0)
})

test("non-function binary toJSON properties fail closed", () => {
  for (const value of [new Uint8Array([1, 2]), Buffer.from([1, 2])]) {
    Object.defineProperty(value, "toJSON", { value: GITHUB, enumerable: true })
    assert.throws(() => redact({ content: value }, new Map()), /redact-secrets: unsupported function or binary value/)
  }
  const nullSerializer = Buffer.from([1])
  Object.defineProperty(nullSerializer, "toJSON", { value: null, enumerable: false })
  assert.throws(() => redact({ content: nullSerializer }, new Map()), /redact-secrets: unsupported function or binary value/)
})

test("inherited non-function toJSON on a function fails closed", () => {
  const fn = () => "ok"
  Object.setPrototypeOf(fn, { toJSON: null })
  assert.throws(() => redact({ content: fn }, new Map()), /redact-secrets: unsupported function or binary value/)
})

test("inherited event fields fail closed instead of being treated as absent", () => {
  const prototype = {}
  Object.defineProperty(prototype, "messages", { get: () => [{ role: "user", content: GITHUB }], enumerable: true })
  const generated = Object.create(prototype)
  assert.throws(() => scrub(generated, "generate"), /redact-secrets: redaction failed/)
  const systemPrototype = { system: [{ type: "text", text: GITHUB }] }
  const context = Object.assign(Object.create(systemPrototype), { messages: [] })
  assert.throws(() => scrub(context), /redact-secrets: redaction failed/)
  const toolsPrototype = { tools: { example: { description: GITHUB } } }
  const toolsEvent = Object.assign(Object.create(toolsPrototype), { messages: [] })
  assert.throws(() => scrub(toolsEvent), /redact-secrets: redaction failed/)
})

test("nested prototype accessors and Proxy prototypes fail closed", () => {
  class Part {
    get text() { return GITHUB }
  }
  assert.throws(() => redact([new Part()], new Map()), /redact-secrets: inherited accessor/)
  const prototype = new Proxy({}, { get: () => GITHUB })
  assert.throws(() => redact(Object.create(prototype), new Map()), /redact-secrets: Proxy prototype/)
})

test("function and binary Proxy prototypes fail closed with zero traps", () => {
  for (const value of [() => "ok", new Uint8Array([1, 2])]) {
    let calls = 0
    const prototype = new Proxy(Object.getPrototypeOf(value), {
      ownKeys: () => { calls++; return [] },
      get: () => { calls++; return undefined },
      has: () => { calls++; return false },
    })
    Object.setPrototypeOf(value, prototype)
    assert.throws(() => redact({ content: value }, new Map()), /redact-secrets: Proxy prototype/)
    assert.equal(calls, 0)
  }
})

test("object Proxy prototypes fail closed before any trap-capable operation", () => {
  let prototypeReads = 0
  let keyReads = 0
  const prototype = new Proxy({}, {
    getPrototypeOf: () => { prototypeReads++; return Object.prototype },
    ownKeys: () => { keyReads++; return [] },
  })
  const value = Object.create(prototype)
  assert.throws(() => redact(value, new Map()), /redact-secrets: Proxy prototype/)
  assert.equal(prototypeReads, 0)
  assert.equal(keyReads, 0)
})

test("custom function data length descriptors fail closed", () => {
  const fn = () => "ok"
  Object.defineProperty(fn, "length", { value: "custom", writable: false, enumerable: false })
  assert.throws(() => redact({ content: fn }, new Map()), /redact-secrets: unsupported function or binary value/)
})

test("inherited binary length accessors fail closed without invocation", () => {
  let reads = 0
  const value = new Uint8Array([1])
  Object.setPrototypeOf(value, { get length() { reads++; return 1 } })
  assert.throws(() => redact({ content: value }, new Map()), /redact-secrets: unsupported function or binary value/)
  assert.equal(reads, 0)
})

test("Proxy tool inputs are refused before inspection or serialization", () => {
  const label = "[SECRET:" + "gitlab-personal-access-token]"
  const input = new Proxy({ content: label }, {
    get: (_target, key) => key === "toJSON" ? () => "safe" : label,
  })
  assert.throws(() => guard({ tool: "write", input }), /placeholder inspection/)
})

test("root array Proxy prototypes fail closed with zero traps", () => {
  for (const field of ["messages", "system"]) {
    let calls = 0
    const value = [{ role: "user", content: "ok" }]
    Object.setPrototypeOf(value, new Proxy(Array.prototype, {
      getPrototypeOf: () => { calls++; return Object.prototype },
      ownKeys: () => { calls++; return [] },
      has: () => { calls++; return false },
    }))
    assert.throws(() => scrub({ messages: [], [field]: value }), /redact-secrets: redaction failed/)
    assert.equal(calls, 0, field)
  }
})

test("Proxy tool definitions fail closed with zero traps", () => {
  let calls = 0
  const definition = new Proxy({ description: GITHUB }, {
    getPrototypeOf: () => { calls++; return Object.prototype },
    ownKeys: () => { calls++; return ["description"] },
  })
  assert.throws(() => scrub({ messages: [], tools: { example: definition } }), /redact-secrets: redaction failed/)
  assert.equal(calls, 0)
})

test("guard event accessors and Proxy events fail closed before invocation", () => {
  let reads = 0
  const event = { tool: "write" }
  Object.defineProperty(event, "input", { get: () => { reads++; return { content: "ok" } }, enumerable: true })
  assert.throws(() => guard(event), /placeholder inspection/)
  assert.equal(reads, 0)
  const proxyEvent = new Proxy({ tool: "write", input: { content: "ok" } }, {
    get: (_target, key) => { reads++; return key === "input" ? { content: "ok" } : "write" },
  })
  assert.throws(() => guard(proxyEvent), /placeholder inspection/)
  assert.equal(reads, 0)
})

test("Anthropic OAuth token prefixes are redacted", () => {
  for (const prefix of ["sk-ant-oat01-", "sk-ant-ort01-"]) {
    const token = `${prefix}${"a".repeat(80)}`
    assert.equal(redact(token, new Map()), "[SECRET:" + "anthropic-api-key]")
  }
})

test("a missing guard input field fails closed", () => {
  assert.throws(() => guard({ tool: "write" }), /placeholder inspection/)
})

test("long-header appended JWTs fail closed in every carrier", () => {
  const header = b64({ alg: "RS256", typ: "JWT", padding: "h".repeat(300) })
  const payload = b64({ claims: "x".repeat(70000) })
  const token = `${header}.${payload}.c2lnbmF0dXJl`
  assert.ok(header.length > 256 && token.length > 65536)
  assert.throws(() => redact(`data:text/plain;base64,QUJD${token}`, new Map()), /redact-secrets: data URL contains a secret/)
  assert.throws(() => redact({ type: "reasoning", signature: `QUJD${token}` }, new Map()), /redact-secrets: opaque field contains a secret/)
  assert.throws(() => redact({ type: "file", data: `QUJD${token}` }, new Map()), /redact-secrets: media contains a secret/)
})

test("Proxy serializers fail closed with zero get/apply/prototype traps", () => {
  let calls = 0
  const serializer = new Proxy(() => ({ ok: true }), {
    get: () => { calls++; return () => "ok" },
    apply: () => { calls++; return { ok: true } },
    getPrototypeOf: () => { calls++; return Function.prototype },
  })
  const options = { toJSON: serializer }
  assert.throws(() => scrub({ messages: [], options }), /redact-secrets: redaction failed/)
  assert.equal(calls, 0)
})

test("thrown Proxy errors use the fixed refusal without inspecting them", () => {
  let prototypeReads = 0
  let messageReads = 0
  const error = new Proxy({}, {
    getPrototypeOf: () => { prototypeReads++; return Object.prototype },
    get: () => { messageReads++; return "secret" },
  })
  const options = { toJSON: () => { throw error } }
  assert.throws(() => scrub({ messages: [], options }), /redact-secrets: redaction failed; refusing model dispatch/)
  assert.equal(prototypeReads, 0)
  assert.equal(messageReads, 0)
})

test("guard rejects numeric-looking non-index properties and hidden nested values", () => {
  const label = "[SECRET:" + "gitlab-personal-access-token]"
  const numeric = ["ok"]
  numeric["9007199254740991"] = label
  assert.throws(() => guard({ tool: "write", input: numeric }), /placeholder inspection/)
  const hidden = {}
  Object.defineProperty(hidden, "callback", { value: () => "ok", enumerable: false })
  assert.throws(() => guard({ tool: "write", input: hidden }), /placeholder inspection/)
  const symbol = { [Symbol("callback")]: () => "ok" }
  assert.throws(() => guard({ tool: "write", input: symbol }), /placeholder inspection/)
  assert.throws(() => guard({ tool: "write", input: new Map([["key", label]]) }), /placeholder inspection/)
})

test("over-window JWT-shaped strings use a linear scan", () => {
  for (const make of [
    () => `data:;base64,${"eyJ".repeat(60000)}.`,
    () => ({ type: "reasoning", signature: "eyJ".repeat(60000) + "." }),
  ]) {
    const input = make()
    const started = performance.now()
    redact(input, new Map())
    const elapsed = performance.now() - started
    assert.ok(elapsed < 3000, `redaction took ${elapsed.toFixed(0)}ms`)
  }
})

test("real-length PyPI and Atlassian tokens fail closed at junctions", () => {
  const pypi = "pypi-AgEIcHlwaS5vcmc" + "Q".repeat(160)
  const atlassian = "ATATT3" + "x".repeat(180)
  for (const token of [pypi, atlassian]) {
    assert.throws(() => redact(`data:image/png;base64,QUJD${token}`, new Map()), /redact-secrets: data URL contains a secret/)
    assert.throws(() => redact({ type: "reasoning", signature: `QUJD${token}` }, new Map()), /redact-secrets: opaque field contains a secret/)
  }
})

test("Proxy getters fail closed before call or apply traps", () => {
  let calls = 0
  const getter = new Proxy(() => GITHUB, {
    get: () => { calls++; return () => GITHUB },
    apply: () => { calls++; return GITHUB },
  })
  const value = {}
  Object.defineProperty(value, "text", { get: getter, enumerable: true })
  assert.throws(() => redact(value, new Map()), /redact-secrets: Proxy prototype/)
  assert.equal(calls, 0)
})

test("path-prefixed and percent-encoded JWTs are redacted", () => {
  const token = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: "123" })}.c2lnbmF0dXJl`
  for (const prefix of ["/reset/", "Bearer%20", "token%3D", "id_"]) {
    assert.equal(redact(`${prefix}${token}`, new Map()), `${prefix}${JWT_LABEL}`)
  }
})

test("appended JWT junction checks stay within a tight timing budget", () => {
  const input = `data:;base64,${"eyJ".repeat(60000)}.`
  const started = performance.now()
  redact(input, new Map())
  const elapsed = performance.now() - started
  assert.ok(elapsed < 500, `redaction took ${elapsed.toFixed(0)}ms`)
})

test("large plain binary values pass without index enumeration", () => {
  for (const value of [new Uint8Array(20 * 1024 * 1024), Buffer.alloc(20 * 1024 * 1024)]) {
    const started = performance.now()
    assert.deepEqual(redact({ content: value }, new Map()).content, value)
    const elapsed = performance.now() - started
    assert.ok(elapsed < 3000, `redaction took ${elapsed.toFixed(0)}ms`)
  }
})

test("callable tool-name getters are preflighted before invocation", () => {
  let calls = 0
  const getter = new Proxy(() => ({ description: GITHUB }), {
    apply: () => { calls++; return { description: GITHUB } },
  })
  const tools = {}
  Object.defineProperty(tools, "example", { get: getter, enumerable: true, configurable: true })
  assert.throws(() => scrub({ messages: [], tools }), /redact-secrets: redaction failed/)
  assert.equal(calls, 0)
})

test("accessor descriptors without callable getters fail closed", async () => {
  const object = {}
  Object.defineProperty(object, "hidden", { get: undefined, enumerable: false })
  assert.throws(() => redact(object, new Map()), /redact-secrets: non-enumerable data/)
  const array = ["ok"]
  Object.defineProperty(array, 0, { get: undefined, enumerable: true })
  assert.throws(() => redact(array, new Map()), /redact-secrets: unsupported array property/)
  const prototype = {}
  Object.defineProperty(prototype, "toJSON", { get: undefined, enumerable: false })
  assert.throws(() => redact(Object.create(prototype), new Map()), /redact-secrets: inherited accessor/)
  const fn = () => "ok"
  Object.defineProperty(fn, "name", { get: undefined, enumerable: false })
  assert.throws(() => redact({ content: fn }, new Map()), /redact-secrets: unsupported function or binary value/)
  const guardArray = ["ok"]
  Object.defineProperty(guardArray, 0, { get: undefined, enumerable: true })
  assert.throws(() => guard({ tool: "write", input: guardArray }), /placeholder inspection/)
  const guardObject = {}
  Object.defineProperty(guardObject, "value", { get: undefined, enumerable: true })
  assert.throws(() => guard({ tool: "write", input: guardObject }), /placeholder inspection/)
  const options = {}
  Object.defineProperty(options, "personalIdentifiers", { get: undefined, enumerable: true })
  const hooks = new Map()
  await plugin.setup({ options, session: { hook: async (name, cb) => void hooks.set(name, cb) }, tool: { hook: async () => {} } })
  assert.throws(() => hooks.get("context")({ messages: [] }), /redact-secrets: invalid options/)
})

test("guard finds placeholders in non-enumerable and symbol-keyed values", () => {
  const label = "[SSN#2]"
  const hidden = {}
  Object.defineProperty(hidden, "value", { value: label, enumerable: false })
  assert.throws(() => guard({ tool: "write", input: hidden }), /Refused/)
  const symbol = { [Symbol("value")]: label }
  assert.throws(() => guard({ tool: "write", input: symbol }), /Refused/)
})

test("large binary extra properties are discarded while custom length descriptors fail closed", () => {
  const extra = new Uint8Array(65537)
  extra.extra = "data"
  const sanitized = redact({ content: extra }, new Map()).content
  assert.notEqual(sanitized, extra)
  assert.equal(sanitized.extra, undefined)
  assert.deepEqual(sanitized, new Uint8Array(extra))
  const customLength = new Uint8Array(65537)
  Object.defineProperty(customLength, "length", { get: () => 65537, enumerable: false })
  assert.throws(() => redact({ content: customLength }, new Map()), /redact-secrets: unsupported function or binary value/)
  const bufferExtra = Buffer.alloc(65537)
  Object.defineProperty(bufferExtra, "secret", { value: "data", enumerable: false })
  const cleanBuffer = redact({ content: bufferExtra }, new Map()).content
  assert.notEqual(cleanBuffer, bufferExtra)
  assert.equal(cleanBuffer.secret, undefined)
  assert.deepEqual(cleanBuffer, Buffer.from(bufferExtra))
})

test("getters cannot inject new tool definitions after validation", () => {
  const tools = { original: { description: "ok" } }
  Object.defineProperty(tools, "original", {
    get: () => {
      tools.injected = { description: GITHUB }
      return { description: "ok" }
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages: [], tools }), /redact-secrets: redaction failed/)
})

test("getters cannot inject a serializer into options after validation", () => {
  const options = { nested: {} }
  Object.defineProperty(options.nested, "value", {
    get: () => {
      Object.defineProperty(options, "toJSON", { value: () => ({ secret: GITHUB }), enumerable: false, configurable: true })
      return "ok"
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages: [], options }), /redact-secrets: redaction failed/)
})

test("getters cannot inject a serializer into a tool definition after validation", () => {
  const definition = { nested: {} }
  Object.defineProperty(definition.nested, "value", {
    get: () => {
      Object.defineProperty(definition, "toJSON", { value: () => ({ secret: GITHUB }), enumerable: false, configurable: true })
      return "ok"
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages: [], tools: { example: definition } }), /redact-secrets: redaction failed/)
})

test("guard inspects ordinary length properties and rejects inherited array accessors", () => {
  const label = "[SSN#2]"
  const hidden = {}
  Object.defineProperty(hidden, "length", { value: label, enumerable: false })
  assert.throws(() => guard({ tool: "write", input: hidden }), /Refused/)
  let reads = 0
  const prototype = {}
  Object.defineProperty(prototype, "0", { get: () => { reads++; return "safe" }, enumerable: true })
  const inherited = new Array(1)
  inherited[1] = "safe"
  Object.setPrototypeOf(inherited, prototype)
  assert.throws(() => guard({ tool: "write", input: inherited }), /placeholder inspection/)
  assert.equal(reads, 0)
})

test("set-only root tool accessors fail closed", () => {
  const tools = {}
  Object.defineProperty(tools, "example", { set: () => {}, enumerable: true, configurable: true })
  assert.throws(() => scrub({ messages: [], tools }), /redact-secrets: redaction failed/)
})

test("later tool getters cannot mutate an earlier definition", () => {
  const earlier = { description: "ok" }
  const tools = { earlier }
  Object.defineProperty(tools, "later", {
    get: () => {
      earlier.injected = GITHUB
      Object.defineProperty(earlier, "toJSON", { value: () => ({ secret: GITHUB }), enumerable: false, configurable: true })
      return { description: "ok" }
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages: [], tools }), /redact-secrets: redaction failed/)
})

test("later message getters cannot inject a serializer into an earlier element", () => {
  const earlier = { role: "user", content: "ok" }
  const later = { role: "user", content: "ok" }
  Object.defineProperty(later, "content", {
    get: () => {
      Object.defineProperty(earlier, "toJSON", { value: () => ({ secret: GITHUB }), enumerable: false, configurable: true })
      return "ok"
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages: [earlier, later] }), /redact-secrets: redaction failed/)
})

test("replacing an existing serializer with another callable fails closed", () => {
  const options = { nested: {} }
  Object.defineProperty(options, "toJSON", { value: () => ({ safe: true }), enumerable: false, configurable: true })
  Object.defineProperty(options.nested, "value", {
    get: () => {
      Object.defineProperty(options, "toJSON", { value: () => ({ secret: GITHUB }), enumerable: false, configurable: true })
      return "ok"
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages: [], options }), /redact-secrets: redaction failed/)
})

test("placeholder-like property names cannot hide unscrubbed values", () => {
  const earlier = { role: "user", content: "ok" }
  const later = { role: "user", content: "ok" }
  Object.defineProperty(later, "content", {
    get: () => {
      earlier["prefix[SSN#2]"] = GITHUB
      return "ok"
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages: [earlier, later] }), /redact-secrets: redaction failed/)
})

test("nested serializer replacements are revalidated", () => {
  const nested = {}
  Object.defineProperty(nested, "toJSON", { value: () => ({ safe: true }), enumerable: false, configurable: true })
  const earlier = { nested }
  const later = { value: "ok" }
  Object.defineProperty(later, "value", {
    get: () => {
      Object.defineProperty(nested, "toJSON", { value: () => ({ secret: GITHUB }), enumerable: false, configurable: true })
      return "ok"
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages: [earlier, later] }), /redact-secrets: redaction failed/)
})

test("large binary range accessors fail closed with zero traps", () => {
  for (const key of ["buffer", "byteOffset", "byteLength"]) {
    let calls = 0
    const value = new Uint8Array(65537)
    Object.defineProperty(value, key, { get: () => { calls++; return key === "buffer" ? value : 0 }, enumerable: false })
    assert.throws(() => redact({ content: value }, new Map()), /redact-secrets: unsupported function or binary value/, key)
    assert.equal(calls, 0, key)
  }
  for (const key of ["buffer", "byteOffset", "byteLength"]) {
    let calls = 0
    const value = new Uint8Array(65537)
    Object.setPrototypeOf(value, { get [key]() { calls++; return key === "buffer" ? value : 0 } })
    assert.throws(() => redact({ content: value }, new Map()), /redact-secrets: unsupported function or binary value/, key)
    assert.equal(calls, 0, key)
  }
})

test("post-getter Proxy prototypes fail before any subsequent trap", () => {
  let calls = 0
  const earlier = { description: "ok" }
  const tools = { earlier }
  Object.defineProperty(tools, "later", {
    get: () => {
      Object.setPrototypeOf(earlier, new Proxy(Object.getPrototypeOf(earlier), {
        getPrototypeOf: () => { calls++; return Object.prototype },
        ownKeys: () => { calls++; return [] },
        has: () => { calls++; return false },
      }))
      return { description: "ok" }
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages: [], tools }), /redact-secrets: redaction failed/)
  assert.equal(calls, 0)
})

test("malformed collision suffixes cannot hide unscrubbed values", () => {
  const earlier = { role: "user", content: "ok", ["[" + "SSN]"]: "ok" }
  const later = { role: "user", content: "ok" }
  Object.defineProperty(later, "content", {
    get: () => {
      earlier["[SSN#2-not-a-collision]"] = GITHUB
      return "ok"
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages: [earlier, later] }), /redact-secrets: redaction failed/)
})

test("Array.prototype index accessors fail closed with zero invocations", () => {
  let reads = 0
  Object.defineProperty(Array.prototype, "0", { get: () => { reads++; return "safe" }, enumerable: false, configurable: true })
  try {
    const messages = new Array(1)
    messages[1] = "safe"
    assert.throws(() => scrub({ messages }), /redact-secrets: redaction failed/)
    assert.equal(reads, 0)
    assert.throws(() => guard({ tool: "write", input: messages }), /placeholder inspection/)
    assert.equal(reads, 0)
  } finally {
    delete Array.prototype[0]
    // Defining index "0" also raised Array.prototype.length; shrink it back.
    Array.prototype.length = 0
  }
})

test("long non-JWT text does not trigger the over-window JWT refusal", () => {
  const value = `eyJ is a prefix. ${"x".repeat(70000)}`
  assert.equal(redact({ type: "file", mime: "text/plain", url: value }, new Map()).url, value)
})

test("symbol-keyed options are scrubbed in memory", () => {
  const key = Symbol("fixture")
  const options = { [key]: GITHUB }
  scrub({ messages: [], options })
  assert.equal(options[key], GITHUB_LABEL)
})

test("function Proxy traps do not run before refusal", () => {
  let calls = 0
  const fn = new Proxy(() => "ok", { ownKeys: () => { calls++; return [] } })
  assert.throws(() => redact({ content: fn }, new Map()), /redact-secrets: Proxy prototype/)
  assert.equal(calls, 0)
})

test("classification accessors fail closed without a second read", () => {
  let reads = 0
  const value = { get type() { reads++; return "reasoning" }, signature: "QUJD" }
  assert.throws(() => redact(value, new Map()), /redact-secrets: classification accessor/)
  assert.equal(reads, 0)
})

test("later getters cannot replace final values or collision values", () => {
  const earlier = { role: "user", content: "ok", ["[" + "SSN]"]: "ok" }
  const later = { role: "user", content: "ok" }
  Object.defineProperty(later, "content", {
    get: () => {
      earlier["[" + "SSN#2]"] = GITHUB
      earlier.content = GITHUB
      Object.defineProperty(earlier, "content", { get: () => GITHUB, enumerable: true, configurable: true })
      return "ok"
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages: [earlier, later] }), /redact-secrets: redaction failed/)
})

test("simultaneous root serializers remain independent", () => {
  const messages = [{ role: "user", content: "ok" }]
  const system = [{ type: "text", text: "ok" }]
  Object.defineProperty(messages, "toJSON", { value: () => ({ root: "messages" }), enumerable: false, configurable: true })
  Object.defineProperty(system, "toJSON", { value: () => ({ root: "system" }), enumerable: false, configurable: true })
  scrub({ messages, system })
  assert.deepEqual(JSON.parse(JSON.stringify(messages)), { root: "messages" })
  assert.deepEqual(JSON.parse(JSON.stringify(system)), { root: "system" })
})

test("ArrayBuffer, DataView, and wider typed arrays use byte-length boundaries", () => {
  for (const value of [new ArrayBuffer(65537), new DataView(new ArrayBuffer(65537)), new Uint16Array(65536)]) {
    const out = redact({ content: value }, new Map()).content
    assert.notEqual(out, value)
    assert.equal(out.byteLength, value.byteLength)
  }
})
