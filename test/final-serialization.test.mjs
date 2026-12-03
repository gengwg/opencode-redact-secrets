import { test } from "node:test"
import assert from "node:assert/strict"
import { mkdirSync } from "node:fs"
import { join } from "node:path"

process.env.REDACT_SECRETS_LOG = join(process.cwd(), "tmp", "redact-secrets-test-final-serialization.log")
mkdirSync(join(process.cwd(), "tmp"), { recursive: true })
const mod = await import(new URL("../src/index.ts", import.meta.url).pathname)
const { redact, scrub } = mod
const plugin = mod.default
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url")
const JWT = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: "123", name: "demo" })}.c2lnbmF0dXJl_x-Y`
const JWT_LABEL = "[SECRET:" + "json-web-token]"
const SESSION = "ses_abc12345"
const SESSION_LABEL = "[PRIVATE:" + "session-id]"

const assertSafeSerialization = (value) => {
  const wire = JSON.stringify(value)
  assert.ok(wire.includes(JWT_LABEL), wire)
  assert.ok(!wire.includes(JWT), wire)
}

test("root options toJSON returns only the redacted serialization", () => {
  const options = {}
  Object.defineProperty(options, "toJSON", { value: () => ({ token: JWT }), enumerable: false, configurable: true })
  scrub({ messages: [], options })
  assertSafeSerialization(options)
})

test("message and system array toJSON cannot bypass element scrubbing", () => {
  const messages = [{ role: "user", content: JWT }]
  const system = [{ type: "text", text: JWT }]
  Object.defineProperty(messages, "toJSON", { value: () => ({ token: JWT }), enumerable: false, configurable: true })
  Object.defineProperty(system, "toJSON", { value: () => [{ type: "text", text: JWT }], enumerable: false, configurable: true })
  scrub({ messages, system })
  assertSafeSerialization(messages)
  assertSafeSerialization(system)
  assert.equal(messages[0].content, JWT_LABEL)
  assert.equal(system[0].text, JWT_LABEL)
})

test("tools container toJSON returns only the redacted serialization", () => {
  const tools = { safe: { description: "ok" } }
  Object.defineProperty(tools, "toJSON", { value: () => ({ token: JWT }), enumerable: false, configurable: true })
  scrub({ messages: [], tools })
  assertSafeSerialization(tools)
})

test("non-enumerable definition toJSON cannot survive synchronization", () => {
  const definition = { description: "ok" }
  Object.defineProperty(definition, "toJSON", { value: () => ({ description: JWT }), enumerable: false, configurable: true })
  const tools = { example: definition }
  scrub({ messages: [], tools })
  assert.equal(tools.example, definition)
  assertSafeSerialization(tools.example)
})

test("directly concatenated SSNs fail closed in opaque and media values", () => {
  const suffix = [123, 45, 6789].join("-")
  assert.throws(
    () => redact({ type: "reasoning", signature: `QUJD${suffix}` }, new Map()),
    /redact-secrets: opaque field contains a secret/,
  )
  assert.throws(
    () => redact({ type: "file", data: `${"A".repeat(512)}${suffix}` }, new Map()),
    /redact-secrets: media contains a secret/,
  )
})

const marked = `[agent message · from worker] ${SESSION}`

test("only message metadata is exempt from personal redaction", async () => {
  const hooks = new Map()
  await plugin.setup({
    options: { personalIdentifiers: true },
    session: { hook: async (name, cb) => void hooks.set(name, cb) },
    tool: { hook: async () => {} },
  })
  const messages = [{ role: "user", content: marked, metadata: { text: marked } }]
  const system = [{ type: "text", metadata: { text: marked } }]
  const tools = { example: { metadata: { text: marked } } }
  const options = { metadata: { text: marked } }
  await hooks.get("context")({ messages, system, tools, options })
  assert.equal(messages[0].metadata.text, marked)
  assert.equal(system[0].metadata.text, `[agent message · from worker] ${SESSION_LABEL}`)
  assert.equal(tools.example.metadata.text, `[agent message · from worker] ${SESSION_LABEL}`)
  assert.equal(options.metadata.text, `[agent message · from worker] ${SESSION_LABEL}`)
})

test("unknown non-enumerable and symbol option keys fail closed", async () => {
  const hidden = {}
  Object.defineProperty(hidden, "personalIdentifer", { value: true, enumerable: false, configurable: true })
  const symbol = { [Symbol("personalIdentifer")]: true }
  for (const options of [hidden, symbol]) {
    const hooks = new Map()
    await plugin.setup({ options, session: { hook: async (name, cb) => void hooks.set(name, cb) }, tool: { hook: async () => {} } })
    assert.equal(hooks.size, 4)
    assert.throws(() => hooks.get("title")({ messages: [] }), /redact-secrets: invalid options/)
  }
})
