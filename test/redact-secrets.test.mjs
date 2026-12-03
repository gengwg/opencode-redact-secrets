import { test } from "node:test"
import assert from "node:assert/strict"
import { existsSync, mkdirSync, readFileSync, rmSync } from "node:fs"
import { dirname, join } from "node:path"

const LOG = join(process.cwd(), "tmp", "redact-secrets-test-redact-secrets.log")
rmSync(LOG, { force: true })
mkdirSync(dirname(LOG), { recursive: true })
process.env.REDACT_SECRETS_LOG = LOG
const mod = await import(new URL("../src/index.ts", import.meta.url).pathname)
const { redact, scrub, guard } = mod
const plugin = mod.default

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url")
const JWT = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: "123", name: "demo" })}.c2lnbmF0dXJl_x-Y`
const JWT_LABEL = "[SECRET:" + "json-web-token]"
const PAT = "glpat-" + "a1B2c3D4e5F6g7H8i9J0"
const PAT_LABEL = "[SECRET:" + "gitlab-personal-access-token]"
const SSN_LABEL = "[" + "SSN]"

class Part {
  constructor(o) { Object.assign(this, o); Object.freeze(this) }
  kind() { return this.type }
}

test("JWT inside a frozen tool-result part is redacted, prototype kept, original untouched", () => {
  const part = new Part({ type: "tool-result", output: { type: "text", value: `docs say: Bearer ${JWT} end` } })
  const msg = { role: "tool", content: [part] }
  const hits = new Map()
  const out = redact(msg, hits)
  assert.notEqual(out, msg)
  assert.equal(out.content[0].output.value, `docs say: Bearer ${JWT_LABEL} end`)
  assert.ok(out.content[0] instanceof Part)
  assert.equal(out.content[0].kind(), "tool-result")
  assert.ok(part.output.value.includes(JWT), "stored object must not be mutated")
  assert.equal(hits.get("json-web-token"), 1)
})

test("clean content keeps identity (no copies)", () => {
  const msg = { role: "assistant", content: [{ type: "text", text: "nothing secret, eyJ alone, 2026-11-17, 550e8400-e29b-41d4-a716-446655440000" }] }
  const hits = new Map()
  assert.equal(redact(msg, hits), msg)
  assert.equal(hits.size, 0)
})

test("redaction is idempotent for existing placeholders", () => {
  const privateKeyLabel = "[SECRET:" + "private-key-block]"
  const webhookLabel = "[SECRET:" + "slack-webhook-url]"
  const awsLabel = "[SECRET:" + "aws-access-key-id]"
  const s = [
    `token ${PAT}`,
    `ssn ${SSN_LABEL}`,
    privateKeyLabel,
    webhookLabel,
    awsLabel,
  ].join("\n")
  const out = redact(s, new Map())
  assert.equal(out, ["token " + PAT_LABEL, `ssn ${SSN_LABEL}`, privateKeyLabel, webhookLabel, awsLabel].join("\n"))
  assert.equal(redact(out, new Map()), out, "idempotent")
})

test("PEM, webhook, AWS and SSN fixtures are redacted from raw text", () => {
  const begin = "-----BEGIN RSA " + "PRIVATE KEY-----"
  const end = "-----END RSA " + "PRIVATE KEY-----"
  const pem = `${begin}\nc2VjcmV0\n${end}`
  const webhook = ["https://hooks.slack.com/services", "T000", "B000", "fake"].join("/")
  const aws = "AKIA" + "IOSFODNN7EXAMPLE"
  const ssn = [123, 45, 6789].join("-")
  const pemLabel = "[SECRET:" + "private-key-block]"
  const webhookLabel = "[SECRET:" + "slack-webhook-url]"
  const awsLabel = "[SECRET:" + "aws-access-key-id]"
  const out = redact([pem, webhook, aws, ssn].join("\n"), new Map())
  assert.equal(out, [pemLabel, webhookLabel, awsLabel, SSN_LABEL].join("\n"))
})

test("truncated PEM and PGP armor are redacted to the end of input", () => {
  const pemLabel = "[SECRET:" + "private-key-block]"
  const truncated = redact("-----BEGIN RSA " + "PRIVATE KEY-----\nc2VjcmV0\n", new Map())
  const pgp = redact("-----BEGIN PGP " + "PRIVATE KEY BLOCK-----\nc2VjcmV0\n", new Map())
  assert.equal(truncated, pemLabel)
  assert.equal(pgp, pemLabel)
})

test("headerless key bodies and cut-off headers are redacted", () => {
  const pemLabel = "[SECRET:" + "private-key-block]"
  const bodyOnly = "c2VjcmV0\n-----END RSA " + "PRIVATE KEY-----"
  const cutOff = "-----BEGIN OPENSSH PRIVATE KEY\nb3BlbnNzaC1rZXktdjEAAAA"
  assert.equal(redact(bodyOnly, new Map()), pemLabel)
  assert.equal(redact(cutOff, new Map()), pemLabel)
})

test("lowercase armor, short dashes, and CRLF headers are redacted", () => {
  const pemLabel = "[SECRET:" + "private-key-block]"
  const lowercase = "-----begin rsa " + "private key-----\nc2VjcmV0\n-----end rsa " + "private key-----"
  const shortDashes = "--BEGIN RSA " + "PRIVATE KEY--\nc2VjcmV0\n"
  const crlf = "-----BEGIN RSA " + "PRIVATE KEY-----\r\nc2VjcmV0\r\n"
  assert.equal(redact(lowercase, new Map()), pemLabel)
  assert.equal(redact(shortDashes, new Map()), pemLabel)
  assert.equal(redact(crlf, new Map()), pemLabel)
})

test("benign look-alikes survive", () => {
  const benign = [
    "sha256:" + "a".repeat(64),
    "npm_config_cache=/home/x/.npm",
    "kubectl get nodes -o wide  10.0.0.1  2026-11-17",
    "phone [PHONE]",
    "data:image/png;base64,eyJAKIAIOSFODNN7EXAMPLE/QUJD",
  ]
  for (const s of benign) assert.equal(redact(s, new Map()), s, s)
})

test("only real base64 payloads are skipped", () => {
  assert.equal(redact(`data: {"token":"${JWT}"}`, new Map()), `data: {"token":"${JWT_LABEL}"}`)
  const blob = "QUJD+/".repeat(100) + "K" + "x".repeat(51) + "+" + "QUJD".repeat(50)
  assert.equal(redact({ type: "file", data: blob }, new Map()).data, blob)
})

test("a data URL with a non-base64 secret suffix fails closed", () => {
  assert.throws(() => redact(`data:text/plain;base64,QUJD ${JWT}`, new Map()), /redact-secrets: data URL contains a secret/)
})

test("plugin registers every session request hook and scrubs messages in place", async () => {
  const hooks = new Map()
  const toolHooks = new Map()
  await plugin.setup({
    session: { hook: async (name, cb) => void hooks.set(name, cb) },
    tool: { hook: async (name, cb) => void toolHooks.set(name, cb) },
  })
  assert.deepEqual([...hooks.keys()].sort(), ["compaction", "context", "generate", "title"])
  assert.equal(toolHooks.get("execute.before"), guard)
  const messages = [{ role: "user", content: "hi" }, { role: "tool", content: [new Part({ type: "tool-result", output: JWT })] }]
  const ref = messages
  const first = messages[0]
  const system = [{ type: "text", text: `sys ${JWT}` }]
  await hooks.get("context")({ sessionID: "ses_test", messages, system })
  assert.equal(ref, messages, "same array object")
  assert.equal(system[0].text, `sys ${JWT_LABEL}`)
  assert.equal(messages[0], first, "untouched message keeps identity")
  assert.equal(messages[1].content[0].output, JWT_LABEL)
})

test("title requests are redacted", async () => {
  const hooks = new Map()
  await plugin.setup({
    session: { hook: async (name, cb) => void hooks.set(name, cb) },
    tool: { hook: async () => {} },
  })
  assert.ok(hooks.has("title"), "title hook is registered")
  const messages = [{ role: "user", content: JWT }]
  await hooks.get("title")({ sessionID: "ses_title", messages, system: [] })
  assert.equal(messages[0].content, JWT_LABEL)
})

test("tool descriptions and schemas are redacted without replacing tool identities", () => {
  const tools = {
    execute: {
      description: `Example ${JWT}`,
      parameters: { type: "object", properties: { token: { description: PAT } } },
    },
    [JWT]: { description: PAT },
  }
  const ref = tools
  const definition = tools.execute
  scrub({ sessionID: "ses_tools", messages: [], system: [], tools })
  assert.equal(ref, tools)
  assert.equal(tools.execute, definition, "tool definition identity is preserved")
  assert.equal(tools.execute.description, `Example ${JWT_LABEL}`)
  assert.equal(tools.execute.parameters.properties.token.description, PAT_LABEL)
  assert.equal(tools[JWT].description, PAT_LABEL, "top-level tool names are not redacted")
})

test("a frozen tool definition does not stop later scrub sections", () => {
  const tools = {
    frozen: Object.freeze({ description: JWT }),
    live: { description: JWT },
  }
  const options = { stop: [JWT] }
  assert.doesNotThrow(() => scrub({ sessionID: "ses_frozen_tool", messages: [], system: [], tools, options }))
  assert.equal(tools.frozen.description, JWT_LABEL, "frozen definitions fall back to name-based replacement")
  assert.equal(tools.live.description, JWT_LABEL)
  assert.equal(options.stop[0], JWT_LABEL)
})

test("options and their serialized keys are redacted in place", () => {
  const options = {
    stop: [JWT],
    providerOptions: { [PAT]: { token: JWT } },
    [JWT]: true,
  }
  const ref = options
  scrub({ sessionID: "ses_options", messages: [], system: [], options })
  assert.equal(ref, options)
  assert.equal(options.stop[0], JWT_LABEL)
  assert.equal(options.providerOptions[PAT_LABEL].token, JWT_LABEL)
  assert.equal(options[JWT_LABEL], true)
  assert.ok(!Object.hasOwn(options, JWT))
})

test("redact renames serialized object keys", () => {
  const out = redact({ [JWT]: { [PAT]: "value" } }, new Map())
  assert.deepEqual(Object.keys(out), [JWT_LABEL])
  assert.deepEqual(Object.keys(out[JWT_LABEL]), [PAT_LABEL])
  assert.equal(out[JWT_LABEL][PAT_LABEL], "value")
})

test("redacted key collisions keep both values and remain guarded", () => {
  const otherJWT = JWT.slice(0, -1) + "A"
  const collisionLabel = `${JWT_LABEL.slice(0, -1)}#2]`
  const out = redact({ [JWT]: 1, [otherJWT]: 2 }, new Map())
  assert.deepEqual(Object.keys(out), [JWT_LABEL, collisionLabel])
  assert.equal(out[JWT_LABEL], 1)
  assert.equal(out[collisionLabel], 2)
  assert.throws(() => guard({ tool: "write", input: { content: collisionLabel } }), /Refused/)
})

const OPAQUE = "QUJD" + "x".repeat(320)
const OPAQUE_SECRET = "hf_" + "a".repeat(30) + "_-" + "B".repeat(320)
const HF_LABEL = "[SECRET:" + "huggingface-access-token]"

test("reasoning signature fields preserve opaque payloads by location", () => {
  for (const field of ["signature", "encrypted", "encrypted_content", "redactedData"]) {
    assert.equal(redact({ type: "reasoning", [field]: OPAQUE }, new Map())[field], OPAQUE, field)
  }
  const openAI = redact({ providerMetadata: { openai: { reasoningEncryptedContent: OPAQUE } } }, new Map())
  assert.equal(openAI.providerMetadata.openai.reasoningEncryptedContent, OPAQUE)
  const openRouter = redact({ providerMetadata: { openrouter: { reasoning_details: [{ type: "reasoning.encrypted", data: OPAQUE }] } } }, new Map())
  assert.equal(openRouter.providerMetadata.openrouter.reasoning_details[0].data, OPAQUE)
  const native = redact({ native: { reasoning_opaque: OPAQUE } }, new Map())
  assert.equal(native.native.reasoning_opaque, OPAQUE)
})

test("opaque field names outside provider and reasoning subtrees are still scanned", () => {
  const github = "ghp_" + "a".repeat(20)
  const githubLabel = "[SECRET:" + "github-token]"
  const out = redact({ type: "tool-result", result: { type: "json", value: { signature: { token: JWT }, encrypted: github } } }, new Map())
  assert.equal(out.result.value.signature.token, JWT_LABEL)
  assert.equal(out.result.value.encrypted, githubLabel)
})

test("opaque-shaped ordinary text is still scanned", () => {
  assert.equal(redact(OPAQUE_SECRET, new Map()), HF_LABEL + "_-" + "B".repeat(320))
})

test("a standalone 164-character OpenAI project key is redacted", () => {
  const key = "sk-proj-" + "a".repeat(140) + "T3BlbkFJ" + "b".repeat(8)
  const label = "[SECRET:" + "openai-api-key]"
  assert.equal(key.length, 164)
  assert.equal(redact(key, new Map()), label)
})

test("multiline KEY=value output is never treated as an opaque blob", () => {
  const github = "ghp_" + "a".repeat(20)
  const aws = "AKIA" + "IOSFODNN7EXAMPLE"
  const huggingface = "hf_" + "a".repeat(30)
  const githubLabel = "[SECRET:" + "github-token]"
  const awsLabel = "[SECRET:" + "aws-access-key-id]"
  const raw = [
    `GITHUB_TOKEN=${github}`,
    `GITLAB_TOKEN=${PAT}`,
    `AWS_ACCESS_KEY_ID=${aws}`,
    `HF_TOKEN=${huggingface}`,
  ].join("\n")
  const expected = [
    `GITHUB_TOKEN=${githubLabel}`,
    `GITLAB_TOKEN=${PAT_LABEL}`,
    `AWS_ACCESS_KEY_ID=${awsLabel}`,
    `HF_TOKEN=${HF_LABEL}`,
  ].join("\n")
  assert.equal(redact(raw, new Map()), expected)
})

test("seeded opaque base64url and base64 blobs survive", () => {
  let state = 0x6d2b79f5
  const next = () => {
    state ^= state << 13
    state ^= state >>> 17
    state ^= state << 5
    return state >>> 0
  }
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ" + "abcdefghijklmnopqrstuvwxyz" + "0123456789_-+/="
  for (const length of [128, 400, 4000]) {
    for (let i = 0; i < 16; i++) {
      const blob = Array.from({ length }, () => alphabet[next() % alphabet.length]).join("")
      assert.equal(redact({ type: "reasoning", signature: blob }, new Map()).signature, blob, `opaque blob length ${length}, iteration ${i}`)
    }
  }
})

test("standalone opaque-shaped secrets are still redacted", () => {
  const token = "hf_" + "a".repeat(30)
  assert.equal(redact(token, new Map()), HF_LABEL)
})

test("long base64-shaped ordinary text is still scanned", () => {
  const github = "ghp_" + "a".repeat(20)
  const githubLabel = "[SECRET:" + "github-token]"
  const raw = "A".repeat(520) + "/" + github
  assert.equal(redact(raw, new Map()), "A".repeat(520) + "/" + githubLabel)
})

test("short legacy Slack tokens are redacted", () => {
  const label = "[SECRET:" + "slack-legacy-workspace-token]"
  for (const token of ["xoxa-", "xoxr-", "xoxr-123-"]) assert.equal(redact(token, new Map()), label)
})

test("guard recognizes OpenRouter's additional redaction labels", () => {
  for (const id of ["openai-legacy-api-key", "slack-legacy-workspace-token"]) {
    const label = "[SECRET:" + id + "]"
    assert.throws(() => guard({ tool: "write", input: { content: label } }), /Refused/)
  }
})

test("setup logs its registration", async () => {
  await plugin.setup({
    session: { hook: async () => {} },
    tool: { hook: async () => {} },
  })
  assert.ok(existsSync(LOG), "setup writes its registration log")
  const entries = readFileSync(LOG, "utf8").trim().split("\n").map((line) => JSON.parse(line))
  assert.ok(entries.some((entry) => entry.registered === "gengwg.redact-secrets"))
})

test("log entries contain hit counts but never fixture content", () => {
  scrub({ sessionID: "ses_log_content", messages: [{ role: "user", content: JWT }], system: [] })
  const raw = readFileSync(LOG, "utf8")
  const entries = raw.trim().split("\n").map((line) => JSON.parse(line))
  const entry = entries.find((entry) => entry.hits?.["json-web-token"] === 1)
  assert.deepEqual(entry.hits, { "json-web-token": 1 })
  assert.ok(!raw.includes("sessionID"))
  assert.ok(!raw.includes("ses_"))
  assert.ok(!raw.includes(JWT))
  assert.ok(!raw.includes(PAT))
})

test("the event-shape warning is logged only once while every dispatch is refused", () => {
  assert.throws(() => scrub({ sessionID: "ses_shape_warning" }), /no messages array/)
  assert.throws(() => scrub({ sessionID: "ses_shape_warning" }), /no messages array/)
  const entries = readFileSync(LOG, "utf8").trim().split("\n").map((line) => JSON.parse(line))
  assert.equal(entries.filter((entry) => entry.warning).length, 1)
  assert.ok(entries.every((entry) => !Object.hasOwn(entry, "sessionID")))
})

test("guard refuses tool calls that would write or send a placeholder", () => {
  const kubeconfig = `users:\n- name: sa\n  user:\n    token: ${JWT_LABEL}\n`
  assert.throws(() => guard({ tool: "write", input: { path: "kube.yaml", content: kubeconfig } }), /Refused: this tool call contains/)
  assert.throws(() => guard({ tool: "shell", input: { command: `echo 'id ${SSN_LABEL}' > f` } }), /Refused/)
  assert.throws(() => guard({ tool: "edit", input: { newString: `t=${PAT_LABEL}` } }))
})

test("guard allows ordinary calls and unknown labels", () => {
  guard({ tool: "write", input: { path: "a.txt", content: "hello [SECRET:not-a-format] [SECRET:" } })
  guard({ tool: "shell", input: { command: "rg -n '\\[SECRET:' ." } })
  guard({ tool: "read", input: undefined })
})

test("scrub rejects missing context messages and tolerates valid empty messages", () => {
  assert.throws(() => scrub({}), /context event has no messages array/)
  assert.throws(() => scrub({ messages: "not-an-array" }), /redact-secrets: redaction failed/)
  assert.doesNotThrow(() => scrub({ messages: [] }))
})
