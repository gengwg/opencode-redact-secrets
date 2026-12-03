import { test } from "node:test"
import assert from "node:assert/strict"
import { mkdirSync, readFileSync, rmSync } from "node:fs"
import { join } from "node:path"

const LOG = join(process.cwd(), "tmp", "redact-secrets-test-personal-identifiers.log")
mkdirSync(join(process.cwd(), "tmp"), { recursive: true })
rmSync(LOG, { force: true })
process.env.REDACT_SECRETS_LOG = LOG
const personal = await import(new URL("../src/personal-identifiers.ts", import.meta.url).pathname)
const { redactPersonalIdentifiers } = personal
const mod = await import(new URL("../src/index.ts", import.meta.url).pathname)
const plugin = mod.default
const { guard } = mod

const SESSION = "ses_abc12345"
const HOME = "/home/alice/project"
const MAC_HOME = "/Users/alice/project"
const EMAIL = "alice@example.test"
const SESSION_LABEL = "[PRIVATE:" + "session-id]"
const HOME_LABEL = "[PRIVATE:" + "absolute-home-path]"
const EMAIL_LABEL = "[PRIVATE:" + "email]"
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url")
const JWT = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: "123", name: "demo" })}.c2lnbmF0dXJl_x-Y`
const JWT_LABEL = "[SECRET:" + "json-web-token]"

const setup = async (options) => {
  const hooks = new Map()
  await plugin.setup({
    options,
    session: { hook: async (name, cb) => void hooks.set(name, cb) },
    tool: { hook: async () => {} },
  })
  return hooks.get("context")
}

test("personal structural classes are redacted and idempotent", () => {
  const input = `${SESSION} ${HOME} ${MAC_HOME} ${EMAIL}`
  const expected = `${SESSION_LABEL} ${HOME_LABEL} ${HOME_LABEL} ${EMAIL_LABEL}`
  assert.equal(redactPersonalIdentifiers(input, new Map()), expected)
  assert.equal(redactPersonalIdentifiers(expected, new Map()), expected)
})

test("near-neighbor paths, names, and malformed identifiers survive", () => {
  for (const value of ["~/project", "src/file.ts", "/etc/config", "alice", "ses_short", "alice@localhost"]) {
    assert.equal(redactPersonalIdentifiers(value, new Map()), value, value)
  }
})

test("disabled personal profile preserves marked agent text and message identity", async () => {
  const context = await setup(undefined)
  const messages = [{ role: "user", content: `[agent message · from worker] ${SESSION}` }]
  const first = messages[0]
  await context({ messages, system: [] })
  assert.equal(messages[0], first)
  assert.equal(messages[0].content, `[agent message · from worker] ${SESSION}`)
})

test("enabled profile redacts only marked agent text and composes with secrets", async () => {
  const context = await setup({ personalIdentifiers: true })
  const agent = `[agent message · from worker] ${SESSION} ${HOME} ${EMAIL} ${JWT}`
  const human = `${SESSION} ${HOME} ${EMAIL}`
  const messages = [{ role: "user", content: agent }, { role: "user", content: human }]
  await context({ messages, system: [] })
  assert.equal(messages[0].content, `[agent message · from worker] ${SESSION_LABEL} ${HOME_LABEL} ${EMAIL_LABEL} ${JWT_LABEL}`)
  assert.equal(messages[1].content, human)
})

test("enabled profile handles agent text in nested parts", async () => {
  const context = await setup({ personalIdentifiers: true })
  const messages = [{ role: "user", content: [{ type: "text", text: `[agent message · from worker] ${MAC_HOME}` }] }]
  await context({ messages, system: [] })
  assert.equal(messages[0].content[0].text, `[agent message · from worker] ${HOME_LABEL}`)
})

test("private placeholders are refused by the tool guard", () => {
  for (const label of [SESSION_LABEL, HOME_LABEL, EMAIL_LABEL]) {
    assert.throws(() => guard({ tool: "write", input: { content: label } }), /Refused/)
  }
})

test("personal redaction logs no private payload or session identifier", async () => {
  const context = await setup({ personalIdentifiers: true })
  await context({ sessionID: SESSION, messages: [{ role: "user", content: `[agent message · from worker] ${EMAIL}` }], system: [] })
  const raw = readFileSync(LOG, "utf8")
  assert.ok(!raw.includes(SESSION))
  assert.ok(!raw.includes(EMAIL))
  assert.ok(!raw.includes("sessionID"))
})

test("home-path matching does not treat a URL path as a home directory", () => {
  assert.equal(redactPersonalIdentifiers("https://host/home/page", new Map()), "https://host/home/page")
})

test("file URLs, colon-separated paths, and /var/home are redacted without destroying JSON", () => {
  assert.equal(redactPersonalIdentifiers("file:///home/alice/x.txt", new Map()), `file://${HOME_LABEL}`)
  assert.equal(redactPersonalIdentifiers("PATH=/home/alice/bin", new Map()), `PATH=${HOME_LABEL}`)
  assert.equal(redactPersonalIdentifiers("/var/home/alice/x", new Map()), HOME_LABEL)
  assert.equal(redactPersonalIdentifiers('{"cwd":"/home/alice/x","n":1}', new Map()), `{"cwd":"${HOME_LABEL}","n":1}`)
})

test("only marked text is personal-redacted; message metadata is untouched", async () => {
  const context = await setup({ personalIdentifiers: true })
  const messages = [{
    role: "user",
    content: `[agent message · from worker] ${HOME}`,
    metadata: { home: HOME, session: SESSION },
  }]
  await context({ messages, system: [] })
  assert.equal(messages[0].content, `[agent message · from worker] ${HOME_LABEL}`)
  assert.equal(messages[0].metadata.home, HOME)
  assert.equal(messages[0].metadata.session, SESSION)
})

test("marked metadata is preserved while content is personal-redacted", async () => {
  const context = await setup({ personalIdentifiers: true })
  const messages = [{
    role: "user",
    content: `[agent message · from worker] ${HOME}`,
    metadata: { text: `[agent message · from worker] ${HOME} ${SESSION}` },
  }]
  await context({ messages, system: [] })
  assert.equal(messages[0].content, `[agent message · from worker] ${HOME_LABEL}`)
  assert.equal(messages[0].metadata.text, `[agent message · from worker] ${HOME} ${SESSION}`)
})

test("marked text is redacted across system, tools, and options; unmarked fields survive", async () => {
  const context = await setup({ personalIdentifiers: true })
  const system = [{ type: "text", text: `[agent message · from worker] ${HOME}` }]
  const tools = { example: { description: `[agent message · from worker] ${HOME}`, other: HOME } }
  const options = { nested: { text: `[agent message · from worker] ${HOME}` }, other: HOME }
  await context({ messages: [], system, tools, options })
  assert.equal(system[0].text, `[agent message · from worker] ${HOME_LABEL}`)
  assert.equal(tools.example.description, `[agent message · from worker] ${HOME_LABEL}`)
  assert.equal(tools.example.other, HOME)
  assert.equal(options.nested.text, `[agent message · from worker] ${HOME_LABEL}`)
  assert.equal(options.other, HOME)
})
