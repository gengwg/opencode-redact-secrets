import { test } from "node:test"
import assert from "node:assert/strict"
import { mkdirSync, readFileSync, rmSync } from "node:fs"
import { join } from "node:path"

const LOG = join(process.cwd(), "tmp", "redact-secrets-test-strict-mode.log")
mkdirSync(join(process.cwd(), "tmp"), { recursive: true })
rmSync(LOG, { force: true })
process.env.REDACT_SECRETS_LOG = LOG
const mod = await import(new URL("../src/index.ts", import.meta.url).pathname)
const { redact, scrub, guard } = mod
const plugin = mod.default
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url")
const JWT = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: "123", name: "demo" })}.c2lnbmF0dXJl_x-Y`

const hooks = async () => {
  const registered = new Map()
  await plugin.setup({
    session: { hook: async (name, cb) => void registered.set(name, cb) },
    tool: { hook: async () => {} },
  })
  return registered
}

test("an unexpected context shape fails closed without sensitive details", () => {
  assert.throws(
    () => scrub({ sessionID: "ses_shape", system: [{ type: "text", text: JWT }] }),
    (err) => {
      assert.match(err.message, /redact-secrets: context event has no messages array/)
      assert.ok(!err.message.includes(JWT))
      assert.ok(!err.message.includes("ses_shape"))
      return true
    },
  )
})

test("invalid personalIdentifiers options register dispatch-refusing hooks", async () => {
  const hooks = new Map()
  await plugin.setup({
    options: { personalIdentifiers: "yes" },
    session: { hook: async (name, cb) => void hooks.set(name, cb) },
    tool: { hook: async () => {} },
  })
  assert.equal(hooks.size, 4)
  assert.throws(() => hooks.get("context")({ messages: [] }), /redact-secrets: invalid options/)
})

test("a synchronization error cannot continue partially scrubbed", () => {
  const options = Object.freeze({ stop: [JWT] })
  assert.throws(
    () => scrub({ sessionID: "ses_frozen", messages: [], system: [], options }),
    /redact-secrets: redaction failed/,
  )
})

test("logs contain classes and counts but no session, path, or payload identifiers", () => {
  scrub({ sessionID: "ses_private_log", messages: [{ role: "user", content: JWT }], system: [] })
  const raw = readFileSync(LOG, "utf8")
  assert.ok(raw.includes("json-web-token"))
  assert.ok(!raw.includes("sessionID"))
  assert.ok(!raw.includes("ses_"))
  assert.ok(!raw.includes("/home/"))
  assert.ok(!raw.includes(JWT))
})

test("logging I/O failure does not break a valid request", async () => {
  process.env.REDACT_SECRETS_LOG = join(process.cwd(), "tmp")
  try {
    // .href keeps the ?logging-io query so the import is a fresh module instance
    // whose log path points at a directory, forcing appendFileSync to fail.
    const isolated = await import(new URL("../src/index.ts?logging-io", import.meta.url).href)
    assert.doesNotThrow(() => isolated.scrub({ messages: [{ role: "user", content: JWT }], system: [] }))
  } finally {
    process.env.REDACT_SECRETS_LOG = LOG
  }
})

test("other request kinds retain their documented optional message shape", async () => {
  const registered = await hooks()
  assert.doesNotThrow(() => registered.get("title")({ sessionID: "ses_title", system: [] }))
})

test("redaction keeps the original stored object untouched", () => {
  const original = { role: "user", content: JWT }
  const out = redact(original, new Map())
  assert.equal(original.content, JWT)
  assert.notEqual(out.content, JWT)
})
