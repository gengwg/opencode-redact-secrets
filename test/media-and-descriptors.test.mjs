import { test } from "node:test"
import assert from "node:assert/strict"
import { mkdirSync } from "node:fs"
import { join } from "node:path"

process.env.REDACT_SECRETS_LOG = join(process.cwd(), "tmp", "redact-secrets-test-media-and-descriptors.log")
mkdirSync(join(process.cwd(), "tmp"), { recursive: true })
const { redact } = await import(new URL("../src/index.ts", import.meta.url).pathname)
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url")
const JWT = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: "123", name: "demo" })}.c2lnbmF0dXJl_x-Y`

test("a delimiter-free secret appended to a data URL fails closed", () => {
  const github = "ghp_" + "a".repeat(36)
  assert.throws(
    () => redact(`data:image/png;base64,QUJD${github}`, new Map()),
    /redact-secrets: data URL contains a secret/,
  )
})

test("file URL and media fields use the same data-URL junction checks", () => {
  const aws = "AKIA" + "IOSFODNN7EXAMPLE"
  const url = `data:image/png;base64,QUJD${aws}`
  assert.throws(
    () => redact({ type: "file", mime: "image/png", url }, new Map()),
    /redact-secrets: data URL contains a secret/,
  )
  assert.throws(
    () => redact({ type: "media", mediaType: "image/png", media: url }, new Map()),
    /redact-secrets: data URL contains a secret/,
  )
})

test("valid media data URLs preserve secret-shaped text in the payload middle", () => {
  const middle = "A".repeat(100) + "AIza" + "Bc9".repeat(10) + "/" + "A".repeat(100)
  const url = `data:image/png;base64,${middle}`
  assert.equal(redact({ type: "file", mime: "image/png", data: url }, new Map()).data, url)
  assert.equal(redact({ type: "media", mediaType: "image/png", media: url }, new Map()).media, url)
})

test("headerless private-key detection stays bounded on large ordinary text", () => {
  const input = "A".repeat(256 * 1024)
  const started = performance.now()
  assert.equal(redact(input, new Map()), input)
  const elapsed = performance.now() - started
  assert.ok(elapsed < 3000, `redaction took ${elapsed.toFixed(0)}ms`)
})

test("non-enumerable accessors fail closed", () => {
  const value = {}
  Object.defineProperty(value, "text", { get: () => JWT, enumerable: false })
  assert.throws(() => redact(value, new Map()), /redact-secrets: non-enumerable data/)
})
