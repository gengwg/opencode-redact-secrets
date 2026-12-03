import { test } from "node:test"
import assert from "node:assert/strict"
import { mkdirSync, readFileSync, rmSync } from "node:fs"
import { join } from "node:path"

const LOG = join(process.cwd(), "tmp", "redact-secrets-test-final-sanitizers.log")
mkdirSync(join(process.cwd(), "tmp"), { recursive: true })
rmSync(LOG, { force: true })
process.env.REDACT_SECRETS_LOG = LOG
const mod = await import(new URL("../src/index.ts", import.meta.url).pathname)
const { scrub, log } = mod
const plugin = mod.default
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url")
const JWT = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: "123", name: "demo" })}.c2lnbmF0dXJl_x-Y`
const SSN_LABEL = "[" + "SSN]"

test("non-record plugin options fail closed", async () => {
  for (const options of [new Map(), new Set(), new Date()]) {
    const hooks = new Map()
    await plugin.setup({ options, session: { hook: async (name, cb) => void hooks.set(name, cb) }, tool: { hook: async () => {} } })
    assert.equal(hooks.size, 4)
    assert.throws(() => hooks.get("context")({ messages: [] }), /redact-secrets: invalid options/)
  }
})

test("non-record tool containers fail closed on every request kind", () => {
  for (const kind of ["context", "generate", "title", "compaction"]) {
    assert.throws(() => scrub({ messages: [], tools: new Map() }, kind), /redact-secrets: redaction failed/)
  }
})

test("arrays reject inherited and non-enumerable data on every request kind", () => {
  for (const kind of ["context", "generate", "title", "compaction"]) {
    const inherited = Object.assign(Object.create({ secret: JWT }), [{ role: "user", content: "ok" }])
    assert.throws(() => scrub({ messages: inherited }, kind), /redact-secrets: redaction failed/)
    const hidden = [{ role: "user", content: "ok" }]
    Object.defineProperty(hidden, "secret", { value: JWT, enumerable: false })
    assert.throws(() => scrub({ messages: hidden }, kind), /redact-secrets: redaction failed/)
  }
})

test("non-enumerable undefined data also fails closed", () => {
  const value = {}
  Object.defineProperty(value, "hidden", { value: undefined, enumerable: false })
  const { redact } = mod
  assert.throws(() => redact(value, new Map()), /redact-secrets: non-enumerable data/)
})

test("log labels reject prefixes, suffixes, and newline payloads", () => {
  log({ label: `${SSN_LABEL} arbitrary payload` })
  log({ label: `prefix ${SSN_LABEL}` })
  log({ label: `${SSN_LABEL}\nleak` })
  log({ label: SSN_LABEL })
  const raw = readFileSync(LOG, "utf8")
  assert.ok(!raw.includes("arbitrary payload"))
  assert.ok(!raw.includes("prefix"))
  assert.ok(!raw.includes("leak"))
  assert.ok(raw.includes(SSN_LABEL))
})
