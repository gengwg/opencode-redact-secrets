import { test } from "node:test"
import assert from "node:assert/strict"
import { mkdirSync, readFileSync, rmSync } from "node:fs"
import { join } from "node:path"

const LOG = join(process.cwd(), "tmp", "redact-secrets-test-strict-additional.log")
mkdirSync(join(process.cwd(), "tmp"), { recursive: true })
rmSync(LOG, { force: true })
process.env.REDACT_SECRETS_LOG = LOG
const mod = await import(new URL("../src/index.ts", import.meta.url).pathname)
const { redact, scrub, guard, log } = mod
const plugin = mod.default
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url")
const JWT = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: "123", name: "demo" })}.c2lnbmF0dXJl_x-Y`
const PAT = "glpat-" + "a1B2c3D4e5F6g7H8i9J0"
const PAT_LABEL = "[SECRET:" + "gitlab-personal-access-token]"
const JWT_LABEL = "[SECRET:" + "json-web-token]"

test("a failed context hook registration fails setup", async () => {
  await assert.rejects(
    plugin.setup({
      session: { hook: async (name) => { if (name === "context") throw new Error("registration failed") } },
      tool: { hook: async () => {} },
    }),
    /registration failed/,
  )
})

test("a cyclic tool schema fails closed instead of continuing", () => {
  const cyclic = { description: JWT }
  cyclic.self = cyclic
  assert.throws(() => scrub({ messages: [], system: [], tools: { cyclic } }), /redact-secrets: redaction failed/)
})

test("a tool error is not logged with its raw value", () => {
  const tools = { proxy: new Proxy({ description: PAT }, { ownKeys() { throw new Error(`leak ${PAT}`) } }) }
  assert.throws(() => scrub({ messages: [], system: [], tools }), /redact-secrets: redaction failed/)
  const raw = readFileSync(LOG, "utf8")
  assert.ok(!raw.includes(PAT))
})

test("data URL prefixes do not exempt embedded secrets", () => {
  const aws = "AKIA" + "IOSFODNN7EXAMPLE"
  assert.throws(() => redact(`data:text/plain;base64,QUJD/${aws}`, new Map()), /redact-secrets: data URL contains a secret/)
})

test("enumerable getters are redacted without changing the stored getter", () => {
  const original = { get text() { return PAT } }
  const out = redact(original, new Map())
  assert.equal(out.text, PAT_LABEL)
  assert.equal(original.text, PAT)
})

test("unserializable tool input fails placeholder inspection closed", () => {
  const input = {}
  input.self = input
  assert.throws(() => guard({ tool: "write", input }), /placeholder inspection/)
})

test("malformed known event fields fail closed", () => {
  assert.throws(() => scrub({ messages: [], system: "not-an-array" }), /redact-secrets: redaction failed/)
  assert.throws(() => scrub({ messages: [], tools: "not-a-record" }), /redact-secrets: redaction failed/)
  assert.throws(() => scrub({ messages: [], options: "not-a-record" }), /redact-secrets: redaction failed/)
})

test("present malformed messages fail closed on every request kind", () => {
  for (const kind of ["context", "generate", "title", "compaction"]) {
    assert.throws(() => scrub({ messages: "not-an-array" }, kind), /redact-secrets: redaction failed/)
  }
})

test("log schema drops arbitrary fields and payload values", () => {
  log({ sessionID: "ses_sensitive", tool: "secret-tool", path: "/home/alice/project", payload: JWT, hits: { "json-web-token": 1 } })
  const raw = readFileSync(LOG, "utf8")
  assert.ok(!raw.includes("ses_sensitive"))
  assert.ok(!raw.includes("secret-tool"))
  assert.ok(!raw.includes("/home/alice/project"))
  assert.ok(!raw.includes(JWT))
})

test("allowed log fields reject arbitrary values while preserving class counts", () => {
  log({
    error: "custom error containing " + JWT,
    warning: "custom warning containing " + JWT,
    registered: "/home/alice/project",
    label: "custom-label",
    hook: "custom-hook",
    hits: { [JWT]: 1, "json-web-token": 2, "session-id": "3" },
  })
  const raw = readFileSync(LOG, "utf8")
  assert.ok(!raw.includes(JWT))
  assert.ok(!raw.includes("custom error"))
  assert.ok(!raw.includes("custom warning"))
  assert.ok(!raw.includes("custom-label"))
  assert.ok(!raw.includes("custom-hook"))
  assert.ok(!raw.includes("session-id"))
  assert.ok(raw.includes("json-web-token"))
})

test("non-plain objects and toJSON values fail closed", () => {
  const map = new Map([["token", JWT]])
  const set = new Set([JWT])
  const url = new URL(`https://example.test/?token=${JWT}`)
  assert.throws(() => redact(map), /redact-secrets/)
  assert.throws(() => redact(set), /redact-secrets/)
  assert.throws(() => redact(url), /redact-secrets/)
  assert.equal(redact({ toJSON() { return JWT } }, new Map()), JWT_LABEL)
  assert.throws(() => redact({ toJSON() { return this } }, new Map()), /redact-secrets: cannot safely redact a toJSON value/)
})

test("inherited enumerable data and non-enumerable string data fail closed", () => {
  const inherited = Object.create({ text: JWT })
  const error = new Error(`token ${JWT}`)
  assert.throws(() => redact(inherited), /redact-secrets: inherited enumerable data/)
  assert.throws(() => redact(error), /redact-secrets: non-enumerable data/)
})

test("opaque fields with an appended secret fail closed instead of being rewritten", () => {
  const opaque = "QUJD" + JWT
  assert.throws(() => redact({ type: "reasoning", signature: opaque }, new Map()), /redact-secrets: opaque field contains a secret/)
})

test("opaque fields with a prepended secret fail closed in every provider location", () => {
  const opaque = JWT + "QUJD"
  assert.throws(() => redact({ type: "reasoning", signature: opaque }, new Map()), /redact-secrets: opaque field contains a secret/)
  assert.throws(() => redact({ providerMetadata: { openai: { reasoningEncryptedContent: opaque } } }, new Map()), /redact-secrets: opaque field contains a secret/)
  assert.throws(() => redact({ native: { reasoning_opaque: opaque } }, new Map()), /redact-secrets: opaque field contains a secret/)
})

test("registered log IDs are restricted to the plugin identifier", () => {
  log({ registered: "alice.home.project" })
  log({ registered: "gengwg.redact-secrets" })
  const raw = readFileSync(LOG, "utf8")
  assert.ok(!raw.includes("alice.home.project"))
  assert.ok(raw.includes("gengwg.redact-secrets"))
})

test("media blobs with a prepended secret fail closed", () => {
  const blob = JWT + "!".repeat(512)
  assert.throws(() => redact({ type: "file", data: blob }, new Map()), /redact-secrets: media contains a secret/)
})

test("unknown and non-object options fail closed", async () => {
  for (const options of ["true", { personalIdentifer: true }]) {
    const hooks = new Map()
    await plugin.setup({ options, session: { hook: async (name, cb) => void hooks.set(name, cb) }, tool: { hook: async () => {} } })
    assert.equal(hooks.size, 4)
    assert.throws(() => hooks.get("generate")({ messages: [] }), /redact-secrets: invalid options/)
  }
})

test("data-URL parameters are redacted and SSN junctions fail closed", () => {
  const aws = "AKIA" + "IOSFODNN7EXAMPLE"
  const awsLabel = "[SECRET:" + "aws-access-key-id]"
  assert.equal(redact(`data:text/plain;name=${aws};base64,QUJD`, new Map()), `data:text/plain;name=${awsLabel};base64,QUJD`)
  assert.throws(() => redact("data:text/plain;base64,QUJD/" + [123, 45, 6789].join("-"), new Map()), /redact-secrets: data URL contains a secret/)
})

test("media blobs with an appended secret fail closed", () => {
  const blob = "A".repeat(512) + JWT
  assert.throws(() => redact({ type: "file", data: blob }, new Map()), /redact-secrets: media contains a secret/)
})

test("opaque and media junctions fail closed even without delimiter boundaries", () => {
  const aws = "AKIA" + "IOSFODNN7EXAMPLE"
  const ethereum = "0x" + "a".repeat(64)
  assert.throws(() => redact({ type: "reasoning", signature: `QUJD${aws}` }, new Map()), /redact-secrets: opaque field contains a secret/)
  assert.throws(() => redact({ type: "file", data: `${ethereum}QUJD` }, new Map()), /redact-secrets: media contains a secret/)
})

test("hit logs include the hook kind", () => {
  scrub({ messages: [{ role: "user", content: JWT }], system: [] })
  const entries = readFileSync(LOG, "utf8").trim().split("\n").map((line) => JSON.parse(line))
  assert.ok(entries.some((entry) => entry.hook === "context" && entry.hits?.["json-web-token"] === 1))
})

test("unchanged accessors become data properties rather than live getters", () => {
  let reads = 0
  const original = { get token() { return reads++ === 0 ? "ok" : JWT } }
  const out = redact(original, new Map())
  assert.equal(out.token, "ok")
  assert.equal(out.token, "ok")
})

const clean = (value) => redact(value, new Map())
const TOKENS = {
  "github-token": "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
  "aws-access-key-id": "AKIA" + "ABCDEFGHIJKLMNOP",
  "npm-access-token": "npm_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
  "telegram-bot-token": "123456789:AA" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6",
  "digitalocean-token": "dop_v1_" + "0123456789abcdef".repeat(4),
}

test("a token right after an escape is redacted", () => {
  const before = ["\\n", "\\t", "\\r", "\\u001b[32m", "\u001b[1;32m", "\\x1b[0m", "%3D", "%20", "\u001b[?25h", "\\x1b", "\\e[0m", "%253D", "=3D", "\u001b[38:5:1m"]
  for (const [id, token] of Object.entries(TOKENS))
    for (const prefix of before) {
      const out = clean(`line${prefix}${token}`)
      assert.ok(!JSON.stringify(out).includes(token), `${id} after ${JSON.stringify(prefix)}`)
    }
})

test("every Slack, Atlassian and Linear token form is redacted", () => {
  for (const token of ["xoxc-", "xoxd-", "xoxe-"].map((p) => p + "1234567890-abcdefXYZ").concat("xoxd-ab%2Fcd%2Bef%3D%3Dgh12", "xoxd-ab/cd+ef12345==", "ATCTT3" + "x".repeat(60), "lin_oauth_" + "a1B2".repeat(12)))
    assert.ok(!JSON.stringify(clean(`key=${token};`)).includes(token), token)
})

test("many END lines without a BEGIN converge", () => {
  const text = Array.from({ length: 40 }, (_, i) => `k${i}.pem:-----END ` + "PRIVATE KEY-----").join("\n")
  assert.ok(!clean(`${text}\nafter`).includes("k0.pem"))
})

test("a large image is not scanned byte by byte", () => {
  const url = "data:image/png;base64," + "iVBORw0KGgoAAAANSUhEUg".repeat(200_000)
  const started = performance.now()
  clean({ type: "image", url })
  assert.ok(performance.now() - started < 1000, `${Math.round(performance.now() - started)} ms`)
})

test("repeated key headers do not stall redaction", () => {
  const text = ("-----BEGIN " + "PRIVATE KEY----- ").repeat(10_000)
  const started = performance.now()
  clean(text)
  assert.ok(performance.now() - started < 3000, `${Math.round(performance.now() - started)} ms`)
})
