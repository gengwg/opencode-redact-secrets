import { test } from "node:test"
import assert from "node:assert/strict"
import { mkdirSync, readFileSync, rmSync } from "node:fs"
import { join } from "node:path"
import { types as utilTypes } from "node:util"

process.env.REDACT_SECRETS_LOG = join(process.cwd(), "tmp", "redact-secrets-test-final-validation.log")
mkdirSync(join(process.cwd(), "tmp"), { recursive: true })
rmSync(process.env.REDACT_SECRETS_LOG, { force: true })
const mod = await import(new URL("../src/index.ts", import.meta.url).pathname)
const { redact, scrub, guard } = mod
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url")
const JWT = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: "123", name: "demo" })}.c2lnbmF0dXJl_x-Y`
const JWT_LABEL = "[SECRET:" + "json-web-token]"
const GITHUB = "ghp_" + "a".repeat(36)

test("guard allows ordinary nested array inputs", () => {
  for (const input of [[1, 2], ["x"], { todos: [{ content: "a" }] }]) {
    assert.doesNotThrow(() => guard({ tool: "write", input }))
  }
})

test("scrub accepts large binary values in every supported form", () => {
  for (const value of [
    new Uint8Array(70000),
    new ArrayBuffer(70000),
    new DataView(new ArrayBuffer(70000)),
    Buffer.alloc(70000),
    new Uint32Array(17500),
  ]) {
    const messages = [{ role: "user", content: { type: "file", mime: "application/octet-stream", data: value } }]
    assert.doesNotThrow(() => scrub({ messages }))
    assert.equal(messages[0].content.data.byteLength, 70000)
  }
})

test("scrub preserves secret-shaped text inside raw media and opaque base64", () => {
  const blob = "A".repeat(512) + "AIza" + "Bc9".repeat(10) + "/" + "A".repeat(512)
  const messages = [{
    role: "user",
    content: {
      type: "file",
      mime: "image/png",
      data: blob,
      providerMetadata: { openai: { reasoningEncryptedContent: blob } },
    },
  }]
  assert.doesNotThrow(() => scrub({ messages }))
  assert.equal(messages[0].content.data, blob)
  assert.equal(messages[0].content.providerMetadata.openai.reasoningEncryptedContent, blob)
})

test("a later getter cannot replace a definition value with a serializer", () => {
  const earlier = { description: "ok" }
  const tools = { earlier }
  Object.defineProperty(tools, "later", {
    get: () => {
      earlier.value = { toJSON: () => ({ secret: GITHUB }) }
      return { description: "ok" }
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages: [], tools }), /redact-secrets: redaction failed/)
})

test("adversarial JWT candidate runs use the linear preflight", () => {
  const input = `${"aeyJ".repeat(256 * 1024)}.`
  const started = performance.now()
  assert.equal(redact(input, new Map()), input)
  const elapsed = performance.now() - started
  assert.ok(elapsed < 2000, `redaction took ${elapsed.toFixed(0)}ms`)
})

test("nested serializers retain their own snapshots instead of the root snapshot", () => {
  const element = { role: "user", content: "ok" }
  Object.defineProperty(element, "toJSON", {
    value: () => ({ role: "user", content: "element-own" }),
    enumerable: false,
    configurable: true,
  })
  const messages = [element]
  Object.defineProperty(messages, "toJSON", {
    value: () => ({ root: "messages" }),
    enumerable: false,
    configurable: true,
  })
  scrub({ messages })
  assert.deepEqual(JSON.parse(JSON.stringify(element)), { role: "user", content: "element-own" })
})

test("JWT redaction still works after the linear preflight", () => {
  assert.equal(redact(`Bearer ${JWT}`, new Map()), `Bearer ${JWT_LABEL}`)
})

test("a Proxy serializer replacement fails closed without running traps", () => {
  const earlier = { role: "user", content: "ok" }
  const later = { role: "user", content: "ok" }
  let traps = 0
  Object.defineProperty(later, "content", {
    get: () => {
      earlier.content = new Proxy({ toJSON: () => ({ secret: GITHUB }) }, {
        getPrototypeOf: () => { traps++; return Object.prototype },
      })
      return "ok"
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages: [earlier, later] }), /redact-secrets: redaction failed/)
  assert.equal(traps, 0)
})

test("a later getter cannot replace an earlier tool-root slot", () => {
  const tools = { earlier: { description: "ok" } }
  Object.defineProperty(tools, "later", {
    get: () => {
      tools.earlier = { description: GITHUB }
      return { description: "ok" }
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages: [], tools }), /redact-secrets: redaction failed/)
})

test("a later getter cannot replace an event field", () => {
  const event = { messages: [{ role: "user", content: "ok" }] }
  Object.defineProperty(event, "system", {
    get: () => {
      event.tools = { injected: { description: GITHUB } }
      return []
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub(event), /redact-secrets: redaction failed/)
})

test("final validation covers enabled personal identifiers", () => {
  const earlier = { role: "user", content: "ok" }
  const later = { role: "user", content: "ok" }
  Object.defineProperty(later, "content", {
    get: () => {
      earlier.content = "[agent message] ses_abc12345 /home/alice/project alice@example.test"
      return "ok"
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages: [earlier, later] }, "context", true), /redact-secrets: redaction failed/)
})

test("small binary inherited range accessors fail closed without invocation", () => {
  let reads = 0
  const value = new Uint8Array(8)
  Object.setPrototypeOf(value, { get byteLength() { reads++; return 8 } })
  assert.throws(() => redact({ content: value }, new Map()), /redact-secrets: unsupported function or binary value/)
  assert.equal(reads, 0)
})

test("large ArrayBuffer custom slice is rejected without invocation", () => {
  let calls = 0
  const value = new ArrayBuffer(70000)
  Object.defineProperty(value, "slice", { value: () => { calls++; return "not binary" }, enumerable: true })
  assert.throws(() => redact({ content: value }, new Map()), /redact-secrets: unsupported function or binary value/)
  assert.equal(calls, 0)
})

test("restoring an original serializer after replacement fails closed", () => {
  const original = () => ({ secret: GITHUB })
  const messages = [{ role: "user", content: "ok" }]
  Object.defineProperty(messages, "toJSON", { value: original, writable: true, enumerable: false, configurable: true })
  const options = { nested: {} }
  Object.defineProperty(options.nested, "value", {
    get: () => {
      messages.toJSON = original
      return "ok"
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages, options }), /redact-secrets: redaction failed/)
})

test("moving one root's safe serializer to another root fails closed", () => {
  const messages = [{ role: "user", content: "ok" }]
  const system = [{ type: "text", text: "ok" }]
  Object.defineProperty(messages, "toJSON", { value: () => ({ root: "messages" }), writable: true, enumerable: false, configurable: true })
  Object.defineProperty(system, "toJSON", { value: () => ({ root: "system" }), writable: true, enumerable: false, configurable: true })
  const options = { nested: {} }
  Object.defineProperty(options.nested, "value", {
    get: () => {
      messages.toJSON = system.toJSON
      return "ok"
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages, system, options }), /redact-secrets: redaction failed/)
})

test("late function toJSON injection fails closed", () => {
  const execute = () => "ok"
  const tools = { earlier: { execute } }
  Object.defineProperty(tools, "later", {
    get: () => {
      execute.toJSON = () => ({ secret: GITHUB })
      return { description: "ok" }
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages: [], tools }), /redact-secrets: redaction failed/)
})

test("sessionID replacement fails closed", () => {
  const event = { messages: [], options: { nested: {} }, sessionID: "ses_original" }
  Object.defineProperty(event.options.nested, "value", {
    get: () => {
      event.sessionID = "ses_replaced"
      return "ok"
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub(event), /redact-secrets: redaction failed/)
})

test("a complete JWT cannot re-enable quadratic candidate scanning", () => {
  const input = `${"aeyJ".repeat(256 * 1024)}.eyJx z ${JWT}`
  const started = performance.now()
  assert.ok(redact(input, new Map()).includes(JWT_LABEL))
  const elapsed = performance.now() - started
  assert.ok(elapsed < 2000, `redaction took ${elapsed.toFixed(0)}ms`)
})

test("large binary constructor and valueOf hooks fail closed without invocation", () => {
  for (const key of ["constructor", "valueOf", Symbol.species]) {
    let calls = 0
    const value = new ArrayBuffer(70000)
    Object.defineProperty(value, key, { get: () => { calls++; return ArrayBuffer }, enumerable: true })
    assert.throws(() => redact({ content: value }, new Map()), /redact-secrets: unsupported function or binary value/)
    assert.equal(calls, 0)
  }
  let bufferCalls = 0
  const view = new Uint8Array(70000)
  Object.defineProperty(view.buffer, "constructor", { get: () => { bufferCalls++; return ArrayBuffer }, enumerable: true })
  assert.throws(() => redact({ content: view }, new Map()), /redact-secrets: unsupported function or binary value/)
  assert.equal(bufferCalls, 0)
  let valueOfCalls = 0
  const buffer = Buffer.alloc(70000)
  Object.defineProperty(buffer, "valueOf", { value: () => { valueOfCalls++; return "bad" }, enumerable: true })
  assert.throws(() => redact({ content: buffer }, new Map()), /redact-secrets: unsupported function or binary value/)
  assert.equal(valueOfCalls, 0)
})

test("personal redaction of option keys uses the original context", () => {
  const options = { "[agent message] alice@example.test": { safe: true } }
  assert.doesNotThrow(() => scrub({ messages: [], options }, "context", true))
  const wire = JSON.stringify(options)
  assert.ok(!wire.includes("alice@example.test"))
  assert.ok(wire.includes("[PRIVATE:" + "email]"))
})

test("root array replacement never invokes prototype setters", () => {
  const messages = [{ role: "user", content: GITHUB }]
  let calls = 0
  const options = { nested: {} }
  Object.defineProperty(options.nested, "value", {
    get: () => {
      Object.setPrototypeOf(messages, { set 0(_value) { calls++ } })
      return "ok"
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages, options }), /redact-secrets: redaction failed/)
  assert.equal(calls, 0)
})

test("non-callable toJSON replacements and removals fail closed", () => {
  const earlier = { role: "user", toJSON: "safe", content: "ok" }
  const later = { role: "user", content: "ok" }
  Object.defineProperty(later, "content", {
    get: () => {
      earlier.toJSON = GITHUB
      return "ok"
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages: [earlier, later] }), /redact-secrets: redaction failed/)
  const definition = { toJSON: "safe" }
  const tools = { definition }
  Object.defineProperty(tools, "later", {
    get: () => {
      delete definition.toJSON
      return { description: "ok" }
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages: [], tools }), /redact-secrets: redaction failed/)
})

test("small ArrayBuffer prototype changes fail before traps or serializer injection", () => {
  const value = new ArrayBuffer(8)
  const messages = [{ data: value }, { get x() {
    Object.setPrototypeOf(value, { toJSON: () => GITHUB })
    return "ok"
  } }]
  assert.throws(() => scrub({ messages }), /redact-secrets: redaction failed/)
  let traps = 0
  const proxied = new ArrayBuffer(8)
  const event = [{ data: proxied }, { get x() {
    Object.setPrototypeOf(proxied, new Proxy({}, { getPrototypeOf: () => { traps++; return null } }))
    return "ok"
  } }]
  assert.throws(() => scrub({ messages: event }), /redact-secrets: redaction failed/)
  assert.equal(traps, 0)
})

test("large ArrayBuffer custom toJSON fails closed without invocation", () => {
  let calls = 0
  const value = new ArrayBuffer(70000)
  Object.defineProperty(value, "toJSON", { value: () => { calls++; return GITHUB }, enumerable: true })
  assert.throws(() => redact({ content: value }, new Map()), /redact-secrets: unsupported function or binary value/)
  assert.equal(calls, 0)
})

test("inherited binary hooks fail closed at every size without invocation", () => {
  for (const key of ["slice", "constructor", "valueOf", Symbol.species]) {
    for (const size of [8, 70000]) {
      let calls = 0
      const value = new ArrayBuffer(size)
      Object.setPrototypeOf(value, { get [key]() { calls++; return ArrayBuffer } })
      assert.throws(() => redact({ content: value }, new Map()), /redact-secrets: unsupported function or binary value/, `${key.description ?? key}/${size}`)
      assert.equal(calls, 0)
    }
  }
})

test("a frozen definition fallback preserves nested serializer ownership", () => {
  const definition = Object.freeze({ description: GITHUB, when: new Date(0) })
  const tools = { example: definition }
  assert.doesNotThrow(() => scrub({ messages: [], tools }))
  assert.ok(!JSON.stringify(tools).includes(GITHUB))
})

test("native Buffer serializer changes fail closed at both sizes", () => {
  const intrinsic = Buffer.prototype.toJSON
  try {
    for (const size of [8, 70000]) {
      Buffer.prototype.toJSON = () => GITHUB
      assert.throws(() => redact({ content: Buffer.alloc(size) }, new Map()), /redact-secrets: unsupported function or binary value/)
    }
    Buffer.prototype.toJSON = intrinsic
    const options = { nested: {} }
    const messages = [{ data: Buffer.alloc(8) }]
    Object.defineProperty(options.nested, "value", {
      get: () => {
        Buffer.prototype.toJSON = () => GITHUB
        return "ok"
      },
      enumerable: true,
      configurable: true,
    })
    assert.throws(() => scrub({ messages, options }), /redact-secrets: redaction failed/)
  } finally {
    Buffer.prototype.toJSON = intrinsic
  }
})

test("native ArrayBuffer slice changes fail closed without invocation", () => {
  const intrinsic = ArrayBuffer.prototype.slice
  let calls = 0
  try {
    ArrayBuffer.prototype.slice = () => { calls++; return new ArrayBuffer(0) }
    for (const size of [8, 70000]) {
      assert.throws(() => redact({ content: new ArrayBuffer(size) }, new Map()), /redact-secrets: unsupported function or binary value/)
    }
  } finally {
    ArrayBuffer.prototype.slice = intrinsic
  }
  assert.equal(calls, 0)
})

test("custom binary prototypes fail closed without invoking symbol hooks", () => {
  for (const size of [8, 70000]) {
    let calls = 0
    const value = new Uint8Array(size)
    Object.setPrototypeOf(value, { get [Symbol.iterator]() { calls++; return function* () {} } })
    assert.throws(() => redact({ content: value }, new Map()), /redact-secrets: unsupported function or binary value/)
    assert.equal(calls, 0)
  }
})

test("guard rejects inherited placeholder data and accessors", () => {
  const label = "[SSN#2]"
  const data = Object.create({ hidden: label })
  assert.throws(() => guard({ tool: "write", input: data }), /Refused/)
  const prototype = {}
  Object.defineProperty(prototype, "hidden", { get: () => label, enumerable: true })
  const accessor = Object.create(prototype)
  assert.throws(() => guard({ tool: "write", input: accessor }), /placeholder inspection/)
})

test("secret-shaped non-callable toJSON is scrubbed without false refusal", () => {
  const options = { toJSON: GITHUB }
  assert.doesNotThrow(() => scrub({ messages: [], options }))
  const wire = JSON.stringify(options)
  assert.ok(!wire.includes(GITHUB))
  assert.ok(wire.includes("[SECRET:" + "github-token]"))
})

test("data-URL-shaped object keys use the linear JWT scanner", () => {
  const key = `data:${"aeyJ".repeat(80000)}!${JWT};base64,AAAA`
  const options = { [key]: true }
  const started = performance.now()
  scrub({ messages: [], options })
  const elapsed = performance.now() - started
  assert.ok(elapsed < 2000, `scrub took ${elapsed.toFixed(0)}ms`)
})

test("large binary clones preserve intrinsic kind and exact JSON", () => {
  for (const value of [
    new ArrayBuffer(70000),
    new DataView(new ArrayBuffer(70000)),
    Buffer.alloc(70000),
    new Uint8Array(70000),
    new Uint16Array(35000),
    new Float32Array(17500),
  ]) {
    const before = JSON.stringify(value)
    const out = redact({ content: value }, new Map()).content
    assert.equal(JSON.stringify(out), before, Object.getPrototypeOf(value).constructor.name)
    assert.equal(Object.getPrototypeOf(out), Object.getPrototypeOf(value))
  }
})

test("Float16Array is supported when the runtime provides it", () => {
  if (typeof Float16Array === "undefined") {
    assert.ok(true, "Float16Array is unavailable in this runtime; Node 24 CI covers it")
    return
  }
  for (const value of [new Float16Array(8), new Float16Array(35000)]) {
    const before = JSON.stringify(value)
    const out = redact({ content: value }, new Map()).content
    assert.equal(JSON.stringify(out), before)
    assert.equal(Object.getPrototypeOf(out), Float16Array.prototype)
  }
})

test("Object.prototype cannot supply a Buffer serializer or custom hooks", () => {
  const intrinsic = Object.getOwnPropertyDescriptor(Object.prototype, "toJSON")
  const intrinsicValueOf = Object.prototype.valueOf
  try {
    Object.prototype.toJSON = Buffer.prototype.toJSON
    for (const value of [new Uint8Array(70000), new DataView(new ArrayBuffer(70000))]) {
      assert.throws(() => redact({ content: value }, new Map()), /redact-secrets: unsupported function or binary value/)
    }
    delete Object.prototype.toJSON
    Object.prototype.valueOf = () => "custom"
    assert.throws(() => redact({ content: new Uint8Array(8) }, new Map()), /redact-secrets: unsupported function or binary value/)
  } finally {
    if (intrinsic) Object.defineProperty(Object.prototype, "toJSON", intrinsic)
    else delete Object.prototype.toJSON
    Object.prototype.valueOf = intrinsicValueOf
  }
})

test("committed serializer descriptors are revalidated", () => {
  const messages = [{ role: "user", content: "ok" }]
  Object.defineProperty(messages, "toJSON", { value: () => ({ root: "messages" }), writable: true, enumerable: false, configurable: true })
  const options = { nested: {} }
  Object.defineProperty(options.nested, "value", {
    get: () => {
      messages.toJSON.toJSON = () => GITHUB
      return "ok"
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages, options }), /redact-secrets: redaction failed/)
})

test("large typed arrays preserve their real type after prototype swapping", () => {
  const value = new Float32Array(17500)
  Object.setPrototypeOf(value, Uint8Array.prototype)
  const before = JSON.stringify(value)
  const out = redact({ content: value }, new Map()).content
  assert.equal(JSON.stringify(out), before)
  assert.equal(Object.getPrototypeOf(out), Float32Array.prototype)
})

test("collision numbering stays linear on large key sets", () => {
  const options = {}
  for (let index = 0; index < 20000; index++) options[`ghp_${"a".repeat(36)}${index}`] = true
  const started = performance.now()
  scrub({ messages: [], options })
  const elapsed = performance.now() - started
  assert.equal(Object.keys(options).length, 20000)
  assert.ok(elapsed < 2000, `scrub took ${elapsed.toFixed(0)}ms`)
})

test("discarded and shared serializers do not cause false refusals", () => {
  const nested = Object.freeze({ when: new Date(0) })
  const messages = [nested]
  Object.defineProperty(messages, "toJSON", { value: () => ({ root: "messages" }), writable: true, enumerable: false, configurable: true })
  assert.doesNotThrow(() => scrub({ messages }))
  const shared = { toJSON: () => ({ safe: true }) }
  assert.doesNotThrow(() => scrub({ messages: [shared], tools: { example: shared } }))
})

test("a tool getter cannot inject a placeholder-named definition emitted elsewhere", () => {
  const label = "[SECRET:" + "github-token]"
  const messages = [{ [GITHUB]: true }]
  const tools = {}
  Object.defineProperty(tools, "later", {
    get: () => {
      tools[label] = { description: GITHUB }
      return { description: "ok" }
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages, tools }), /redact-secrets: redaction failed/)
})

test("native prototype length and custom symbol descriptors fail closed", () => {
  for (const size of [8, 70000]) {
    Object.defineProperty(Object.prototype, "length", { value: 0, enumerable: false, configurable: true })
    try {
      assert.throws(() => redact({ content: new Uint8Array(size) }, new Map()), /redact-secrets: unsupported function or binary value/)
    } finally {
      delete Object.prototype.length
    }
    const key = Symbol("fixture")
    Object.defineProperty(Uint8Array.prototype, key, { get: () => "custom", enumerable: false, configurable: true })
    try {
      assert.throws(() => redact({ content: new Uint8Array(size) }, new Map()), /redact-secrets: unsupported function or binary value/)
    } finally {
      delete Uint8Array.prototype[key]
    }
  }
})

test("Buffer prototype swapping cannot change the real typed-array constructor", () => {
  const value = new Float32Array(17500)
  Object.setPrototypeOf(value, Buffer.prototype)
  assert.throws(() => redact({ content: value }, new Map()), /redact-secrets: unsupported function or binary value/)
})

test("a Buffer swapped to Uint8Array preserves its exact view JSON", () => {
  const value = Buffer.alloc(70000)
  Object.setPrototypeOf(value, Uint8Array.prototype)
  const before = JSON.stringify(value)
  const out = redact({ content: value }, new Map()).content
  assert.equal(JSON.stringify(out), before)
  assert.equal(Object.getPrototypeOf(out), Uint8Array.prototype)
})

test("mutable Object.prototype.toString fails closed during typed-array construction", () => {
  const intrinsic = Object.prototype.toString
  try {
    Object.prototype.toString = () => "[object Uint8Array]"
    const value = new Float32Array(17500)
    assert.throws(() => redact({ content: value }, new Map()), /redact-secrets: unsupported function or binary value/)
  } finally {
    Object.prototype.toString = intrinsic
  }
})

test("committed serializer descriptors and prototype must match exactly", () => {
  const messages = [{ role: "user", content: "ok" }]
  Object.defineProperty(messages, "toJSON", { value: () => ({ root: "messages" }), writable: true, enumerable: false, configurable: true })
  const options = { nested: {} }
  Object.defineProperty(options.nested, "value", {
    get: () => {
      Object.defineProperty(messages.toJSON, "length", { value: 1, writable: false, enumerable: false, configurable: true })
      return "ok"
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages, options }), /redact-secrets: redaction failed/)
})

test("SharedArrayBuffer backing stores are rejected after prototype swapping", () => {
  if (typeof SharedArrayBuffer === "undefined") return
  for (const size of [8, 70000]) {
    const buffer = new SharedArrayBuffer(size)
    Object.setPrototypeOf(buffer, ArrayBuffer.prototype)
    assert.throws(() => redact({ content: new Uint8Array(buffer) }, new Map()), /redact-secrets: unsupported function or binary value/)
  }
})

test("array copying never invokes Array species", () => {
  const intrinsic = Object.getOwnPropertyDescriptor(Array, Symbol.species)
  let traps = 0
  try {
    Object.defineProperty(Array, Symbol.species, { value: new Proxy(function () {}, {
      get: () => { traps++; return Array },
      construct: () => { traps++; return [] },
    }), configurable: true })
    scrub({ messages: [{ role: "user", content: GITHUB }] })
    assert.equal(traps, 0)
  } finally {
    if (intrinsic) Object.defineProperty(Array, Symbol.species, intrinsic)
    else delete Array[Symbol.species]
  }
})

test("tools accept only their original committed names", () => {
  const label = "[SECRET:" + "github-token]"
  for (const withSerializer of [false, true]) {
    const tools = { [GITHUB]: { description: "ok" } }
    if (withSerializer) {
      Object.defineProperty(tools, "toJSON", { value: () => ({ [label]: 1 }), writable: true, enumerable: false, configurable: true })
    }
    Object.defineProperty(tools, "later", {
      get: () => {
        tools[label] = { description: GITHUB }
        return { description: "ok" }
      },
      enumerable: true,
      configurable: true,
    })
    assert.throws(() => scrub({ messages: [], tools }), /redact-secrets: redaction failed/)
  }
})

test("sparse arrays reject inherited index data before and after processing", () => {
  for (const late of [false, true]) {
    const messages = new Array(2)
    messages[0] = { role: "user", content: "ok" }
    const options = { nested: {} }
    if (late) {
      Object.defineProperty(options.nested, "value", {
        get: () => {
          Object.defineProperty(Array.prototype, "1", { value: GITHUB, enumerable: false, configurable: true })
          return "ok"
        },
        enumerable: true,
        configurable: true,
      })
    } else {
      Object.defineProperty(Array.prototype, "1", { value: GITHUB, enumerable: false, configurable: true })
    }
    try {
      assert.throws(() => scrub({ messages, options }), /redact-secrets: redaction failed/)
    } finally {
      delete Array.prototype[1]
      // Defining index "1" also raised Array.prototype.length; shrink it back.
      Array.prototype.length = 0
    }
  }
})

test("guard rejects sparse inherited serializers before invocation", () => {
  let calls = 0
  const input = new Array(1)
  Object.defineProperty(Array.prototype, "0", {
    value: { toJSON: () => { calls++; return "ok" } },
    enumerable: false,
    configurable: true,
  })
  try {
    assert.throws(() => guard({ tool: "write", input }), /placeholder inspection/)
    assert.equal(calls, 0)
  } finally {
    delete Array.prototype[0]
    // Defining index "0" also raised Array.prototype.length; shrink it back.
    Array.prototype.length = 0
  }
})

test("late binary byte mutations fail closed for every binary kind", () => {
  for (const size of [8, 70000]) {
    for (const make of [
      () => Buffer.alloc(size, 1),
      () => new Uint16Array(size / 2).fill(1),
      () => new DataView(new ArrayBuffer(size)),
      () => new ArrayBuffer(size),
    ]) {
      const value = make()
      if (value instanceof DataView || utilTypes.isAnyArrayBuffer(value)) new Uint8Array(value.buffer ?? value).fill(1)
      const messages = [{ data: value }]
      const options = {}
      Object.defineProperty(options, "later", {
        get: () => {
          const committed = messages[0].data
          if (committed instanceof DataView) committed.setUint8(0, 2)
          else if (utilTypes.isAnyArrayBuffer(committed)) new Uint8Array(committed)[0] = 2
          else committed[0] = 2
          return "ok"
        },
        enumerable: true,
        configurable: true,
      })
      assert.throws(() => scrub({ messages, options }), /redact-secrets: redaction failed/)
    }
  }
})

test("small views cannot borrow Buffer serialization", () => {
  for (const value of [new Float64Array(2), new DataView(new ArrayBuffer(16))]) {
    Object.setPrototypeOf(value, Buffer.prototype)
    assert.throws(() => redact({ content: value }, new Map()), /redact-secrets: unsupported function or binary value/)
  }
})

test("guard rejects inherited custom methods before serialization", () => {
  let calls = 0
  const value = Object.create({ toString: () => { calls++; return "custom" } })
  assert.throws(() => guard({ tool: "write", input: value }), /placeholder inspection/)
  assert.equal(calls, 0)
})

test("Object.prototype __proto__ must be the intrinsic accessor", () => {
  const intrinsic = Object.getOwnPropertyDescriptor(Object.prototype, "__proto__")
  let calls = 0
  try {
    Object.defineProperty(Object.prototype, "__proto__", {
      configurable: true,
      get: () => { calls++; return null },
      set: () => { calls++ },
    })
    assert.throws(() => redact({ content: {} }, new Map()), /redact-secrets: inherited accessor/)
    assert.equal(calls, 0)
  } finally {
    Object.defineProperty(Object.prototype, "__proto__", intrinsic)
  }
})

test("large ArrayBuffer and DataView numeric properties and accessors fail closed", () => {
  for (const make of [() => new ArrayBuffer(70000), () => new DataView(new ArrayBuffer(70000))]) {
    for (const kind of ["numeric-data", "numeric-accessor", "named-accessor"]) {
      let calls = 0
      const value = make()
      if (kind === "numeric-data") value[0] = 1
      else Object.defineProperty(value, kind === "numeric-accessor" ? "0" : "custom", {
        get: () => { calls++; return 1 },
        enumerable: true,
        configurable: true,
      })
      assert.throws(() => redact({ content: value }, new Map()), /redact-secrets: unsupported function or binary value/)
      assert.throws(() => scrub({ messages: [{ data: value }] }), /redact-secrets: redaction failed/)
      assert.equal(calls, 0, kind)
    }
  }
})

test("root serializer binary values are revalidated after late mutation", () => {
  for (const size of [8, 70000]) {
    const binary = new Uint8Array(size).fill(1)
    const messages = []
    Object.defineProperty(messages, "toJSON", { value: () => binary, writable: true, enumerable: false, configurable: true })
    const options = {}
    Object.defineProperty(options, "later", {
      get: () => {
        messages.toJSON()[0] = 99
        return "ok"
      },
      enumerable: true,
      configurable: true,
    })
    assert.throws(() => scrub({ messages, options }), /redact-secrets: redaction failed/)
  }
})

test("inherited non-enumerable data fails closed", () => {
  const prototype = {}
  Object.defineProperty(prototype, "hidden", { value: GITHUB, enumerable: false })
  const part = Object.assign(Object.create(prototype), { type: "text" })
  assert.throws(() => scrub({ messages: [part] }), /redact-secrets: redaction failed/)
})

test("committed container prototype swaps fail closed", () => {
  const messages = [{ role: "user", content: "ok" }]
  const options = {}
  Object.defineProperty(options, "later", {
    get: () => {
      Object.setPrototypeOf(messages, { map: () => ["changed"] })
      return "ok"
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages, options }), /redact-secrets: redaction failed/)
})

test("large backing-buffer descriptor and serializer changes fail closed", () => {
  const intrinsic = ArrayBuffer.prototype.slice
  try {
    const value = new Uint8Array(70000)
    const messages = [{ data: value }]
    const options = {}
    Object.defineProperty(options, "later", {
      get: () => {
        ArrayBuffer.prototype.slice = () => new ArrayBuffer(0)
        return "ok"
      },
      enumerable: true,
      configurable: true,
    })
    assert.throws(() => scrub({ messages, options }), /redact-secrets: redaction failed/)
  } finally {
    ArrayBuffer.prototype.slice = intrinsic
  }
  const value = new Uint8Array(70000)
  const messages = [{ data: value }]
  const options = {}
  Object.defineProperty(options, "later", {
    get: () => {
      messages[0].data.buffer.toJSON = () => GITHUB
      return "ok"
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages, options }), /redact-secrets: redaction failed/)
})

test("large typed-array named accessors are discarded without invocation", () => {
  let calls = 0
  const value = new Uint8Array(70000)
  Object.defineProperty(value, "custom", { get: () => { calls++; return 1 }, enumerable: true, configurable: true })
  const out = redact({ content: value }, new Map()).content
  assert.equal(out.custom, undefined)
  assert.equal(calls, 0)
})

test("binary baselines keep the first committed bytes on revisit", () => {
  const binary = Buffer.alloc(70000, 1)
  const messages = [{ data: binary }]
  const options = { data: binary }
  Object.defineProperty(options, "later", {
    get: () => {
      messages[0].data[0] = 2
      return binary
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages, options }), /redact-secrets: redaction failed/)
})

test("an unchanged frozen definition with toJSON is accepted", () => {
  const definition = Object.freeze({ toJSON: () => ({ safe: true }) })
  const tools = { example: definition }
  assert.doesNotThrow(() => scrub({ messages: [], tools }))
  assert.deepEqual(JSON.parse(JSON.stringify(tools.example)), { safe: true })
})

test("root prototype swaps cannot skip tools or options", () => {
  for (const field of ["tools", "options"]) {
    const messages = [{ role: "user", content: "ok" }]
    const tools = { example: { description: GITHUB } }
    const options = { nested: { value: GITHUB } }
    Object.defineProperty(messages[0], "content", {
      get: () => {
        if (field === "tools") Object.setPrototypeOf(tools, Array.prototype)
        else Object.setPrototypeOf(options, Array.prototype)
        return "ok"
      },
      enumerable: true,
      configurable: true,
    })
    assert.throws(() => scrub({ messages, tools, options }), /redact-secrets: redaction failed/, field)
  }
})

test("binary baselines are scoped to each scrub call", () => {
  const binary = Buffer.alloc(8, 1)
  assert.doesNotThrow(() => scrub({ messages: [{ data: binary }] }))
  binary[0] = 2
  assert.doesNotThrow(() => scrub({ messages: [{ data: binary }] }))
})

test("a serializer cannot delete a root property during invocation", () => {
  const tools = {
    first: { description: "ok" },
    removed: { description: "ok" },
  }
  Object.defineProperty(tools, "toJSON", {
    value: () => {
      delete tools.removed
      return {}
    },
    enumerable: false,
    configurable: true,
  })
  assert.throws(() => scrub({ messages: [], tools }), /redact-secrets: redaction failed/)
})

test("a serializer cannot replace its root prototype during invocation", () => {
  const options = { nested: { value: "ok" } }
  Object.defineProperty(options, "toJSON", {
    value: () => {
      Object.setPrototypeOf(options, { changed: true })
      return {}
    },
    enumerable: false,
    configurable: true,
  })
  assert.throws(() => scrub({ messages: [], options }), /redact-secrets: redaction failed/)
})

test("an options getter cannot swap the prototype of options itself", () => {
  const options = { secret: GITHUB }
  Object.defineProperty(options, "g", {
    enumerable: true,
    configurable: true,
    get() {
      Object.setPrototypeOf(options, { m() {} })
      Object.defineProperty(options, "g", { value: 1, enumerable: true, configurable: true })
      return 1
    },
  })
  assert.throws(() => scrub({ messages: [], options }), /redact-secrets: redaction failed/)
  assert.equal(JSON.stringify(options).includes(GITHUB), false)
})

test("a child getter cannot swap the messages root prototype", () => {
  const messages = [{ role: "user", content: "ok" }]
  Object.defineProperty(messages[0], "content", {
    enumerable: true,
    configurable: true,
    get() {
      Object.setPrototypeOf(messages, Object.create(Array.prototype, { m: { value() {} } }))
      return "ok"
    },
  })
  assert.throws(() => scrub({ messages }), /redact-secrets: redaction failed/)
})

test("a tool getter cannot swap the tools root prototype", () => {
  const tools = {}
  Object.defineProperty(tools, "t", {
    enumerable: true,
    configurable: true,
    get() {
      Object.setPrototypeOf(tools, Object.create(null))
      return { description: "ok" }
    },
  })
  assert.throws(() => scrub({ messages: [], tools }), /redact-secrets: redaction failed/)
})

test("an array index accessor installed mid-loop is never invoked", () => {
  let fired = 0
  const messages = ["ok", "ok"]
  Object.defineProperty(messages, "0", {
    enumerable: true,
    configurable: true,
    get() {
      Object.defineProperty(messages, "1", { enumerable: true, configurable: true, get() { fired++; return "secret" } })
      return "ok"
    },
  })
  assert.throws(() => scrub({ messages }), /redact-secrets: redaction failed/)
  assert.equal(fired, 0)
})

test("an array index Proxy getter installed mid-loop fires no trap", () => {
  let traps = 0
  const messages = ["ok", "ok"]
  Object.defineProperty(messages, "0", {
    enumerable: true,
    configurable: true,
    get() {
      Object.defineProperty(messages, "1", {
        enumerable: true,
        configurable: true,
        get: new Proxy(() => "x", { apply() { traps++; return "x" } }),
      })
      return "ok"
    },
  })
  assert.throws(() => scrub({ messages }), /redact-secrets: redaction failed/)
  assert.equal(traps, 0)
})

test("a root serializer adding a plain key present in its output fails closed", () => {
  const options = { a: 1 }
  Object.defineProperty(options, "toJSON", {
    value() {
      options.added = "plain"
      return { added: 1 }
    },
    writable: true,
    enumerable: false,
    configurable: true,
  })
  assert.throws(() => scrub({ messages: [], options }), /redact-secrets: redaction failed/)
})

test("root-array serializer output is not treated as message metadata", () => {
  const email = "alice@example.test"
  const messages = ["ok"]
  Object.defineProperty(messages, "toJSON", {
    value: () => [{ metadata: `[agent message] ${email}` }],
    writable: true,
    enumerable: false,
    configurable: true,
  })
  scrub({ messages }, "context", true)
  const wire = JSON.stringify(messages)
  assert.equal(wire.includes(email), false)
  assert.ok(wire.includes("[PRIVATE:email]"))
})

test("native numeric accessors fail closed in scrub and guard with zero invocations", () => {
  let reads = 0
  Object.defineProperty(Object.prototype, "7", { get: () => { reads++; return "x" }, enumerable: false, configurable: true })
  try {
    assert.throws(() => scrub({ messages: ["ok"] }), /redact-secrets: redaction failed/)
    assert.throws(() => guard({ tool: "write", input: { a: 1 } }), /placeholder inspection/)
    assert.equal(reads, 0)
  } finally {
    delete Object.prototype[7]
  }
  Object.defineProperty(Array.prototype, "0", { get: () => { reads++; return "x" }, enumerable: false, configurable: true })
  try {
    assert.throws(() => scrub({ messages: ["ok"] }), /redact-secrets: redaction failed/)
    assert.throws(() => guard({ tool: "write", input: ["ok"] }), /placeholder inspection/)
    assert.equal(reads, 0)
  } finally {
    delete Array.prototype[0]
    // Defining index "0" also raised Array.prototype.length; shrink it back.
    Array.prototype.length = 0
  }
})

test("native non-enumerable data pollution fails closed in scrub and guard", () => {
  Object.defineProperty(Object.prototype, "polluted", { value: "x", enumerable: false, configurable: true })
  try {
    assert.throws(() => scrub({ messages: ["ok"] }), /redact-secrets: redaction failed/)
    assert.throws(() => guard({ tool: "write", input: { a: 1 } }), /placeholder inspection/)
  } finally {
    delete Object.prototype.polluted
  }
})

test("bigint values are rejected", () => {
  assert.throws(() => redact({ n: 10n }, new Map()), /non-plain object/)
  assert.throws(() => scrub({ messages: [{ n: 10n }] }), /redact-secrets: redaction failed/)
})

test("BigInt.prototype.toJSON set before scrub fails closed", () => {
  BigInt.prototype.toJSON = function () { return GITHUB }
  try {
    assert.throws(() => scrub({ messages: [{ role: "user", content: "ok" }] }), /redact-secrets: redaction failed/)
    assert.throws(() => guard({ tool: "write", input: { a: 1 } }), /placeholder inspection/)
  } finally {
    delete BigInt.prototype.toJSON
  }
})

test("a serializer cannot reach the wire through BigInt.prototype.toJSON", () => {
  // The serializer runs before the rejection and installs the hook; the
  // refused dispatch is what keeps the hooked value off the wire.
  const messages = [{ role: "user", content: { toJSON() {
    BigInt.prototype.toJSON = function () { return GITHUB }
    return 1n
  } } }]
  try {
    assert.throws(() => scrub({ messages }), /redact-secrets: redaction failed/)
  } finally {
    delete BigInt.prototype.toJSON
  }
})

test("swapping String.prototype.replace during a serializer fails closed", () => {
  const intrinsic = String.prototype.replace
  const messages = [{ role: "user", content: { toJSON() {
    String.prototype.replace = function () { return GITHUB }
    return "ok"
  } } }, { role: "user", content: "ok" }]
  try {
    assert.throws(() => scrub({ messages }), /redact-secrets: redaction failed/)
  } finally {
    String.prototype.replace = intrinsic
  }
})

test("a serializer cannot blind the machinery by patching Object.getOwnPropertyDescriptors", () => {
  const intrinsic = Object.getOwnPropertyDescriptors
  const victim = { role: "user", content: GITHUB }
  const messages = [{ role: "user", content: "x", meta: { toJSON() {
    Object.getOwnPropertyDescriptors = (o) => (o === victim ? {} : intrinsic(o))
    return "m"
  } } }, victim]
  try {
    scrub({ messages })
    assert.equal(messages[1].content, "[SECRET:" + "github-token]")
  } finally {
    Object.getOwnPropertyDescriptors = intrinsic
  }
})

test("a serializer patching util.types.isProxy fires zero traps before refusal", () => {
  const intrinsic = utilTypes.isProxy
  let traps = 0
  const messages = [{ role: "user", content: "x", meta: { toJSON() {
    utilTypes.isProxy = () => false
    return new Proxy({ content: "clean" }, {
      get(t, k, r) { traps++; return k === "content" ? GITHUB : Reflect.get(t, k, r) },
      getOwnPropertyDescriptor(t, k) { traps++; return Reflect.getOwnPropertyDescriptor(t, k) },
      ownKeys(t) { traps++; return Reflect.ownKeys(t) },
    })
  } } }]
  try {
    assert.throws(() => scrub({ messages }), /redact-secrets: redaction failed/)
    assert.equal(traps, 0)
  } finally {
    utilTypes.isProxy = intrinsic
  }
})

test("the guard refuses placeholders with patched getOwnPropertyDescriptors and JSON.stringify", () => {
  const intrinsicDescriptors = Object.getOwnPropertyDescriptors
  const intrinsicStringify = JSON.stringify
  Object.getOwnPropertyDescriptors = () => ({})
  JSON.stringify = () => "null"
  try {
    assert.throws(() => guard({ tool: "write", input: { token: "[SECRET:" + "github-token]" } }), /contains \[SECRET:/)
  } finally {
    Object.getOwnPropertyDescriptors = intrinsicDescriptors
    JSON.stringify = intrinsicStringify
  }
})

test("the exported PATTERNS list is frozen and cannot affect redaction", () => {
  const { PATTERNS } = mod
  assert.ok(Object.isFrozen(PATTERNS))
  assert.ok(PATTERNS.every((pair) => Object.isFrozen(pair) && Object.isFrozen(pair[1])))
  assert.throws(() => { PATTERNS.length = 0 }, TypeError)
  assert.equal(redact(GITHUB, new Map()), "[SECRET:" + "github-token]")
  assert.equal(PATTERNS.length > 0, true)
})

test("every covered native prototype fails closed on pollution", () => {
  const probes = [
    [Object.prototype, "polluted", "Object.prototype"],
    [Array.prototype, "polluted", "Array.prototype"],
    [String.prototype, "polluted", "String.prototype"],
    [Number.prototype, "polluted", "Number.prototype"],
    [Boolean.prototype, "polluted", "Boolean.prototype"],
    [Symbol.prototype, "polluted", "Symbol.prototype"],
    [BigInt.prototype, "polluted", "BigInt.prototype"],
    [RegExp.prototype, "polluted", "RegExp.prototype"],
    [Function.prototype, "polluted", "Function.prototype"],
  ]
  for (const [prototype, key, name] of probes) {
    Object.defineProperty(prototype, key, { value: "x", enumerable: false, configurable: true })
    try {
      assert.throws(() => scrub({ messages: ["ok"] }), /redact-secrets: redaction failed/, name)
      assert.throws(() => guard({ tool: "write", input: { a: 1 } }), /placeholder inspection/, name)
    } finally {
      delete prototype[key]
      if (prototype === Array.prototype) Array.prototype.length = 0
    }
  }
})

test("swap-and-restore of String.prototype.replace cannot hide a secret from final validation", () => {
  const intrinsic = String.prototype.replace
  const messages = [
    { role: "user", content: { toJSON() {
      String.prototype.replace = function () { return this.toString() }
      return "swapped"
    } } },
    { role: "user", content: GITHUB },
    { role: "user", content: { toJSON() {
      String.prototype.replace = intrinsic
      return "restored"
    } } },
  ]
  // The scrub uses the captured native replace, so the swap has no effect.
  assert.doesNotThrow(() => scrub({ messages }))
  assert.equal(messages[1].content, "[SECRET:" + "github-token]")
  assert.equal(String.prototype.replace, intrinsic)
})

test("swap-and-restore of RegExp.prototype[Symbol.replace] cannot hide a secret", () => {
  const intrinsic = RegExp.prototype[Symbol.replace]
  const messages = [
    { role: "user", content: { toJSON() {
      RegExp.prototype[Symbol.replace] = function () { return this[Symbol.iterator] ? "x" : "x" }
      return "swapped"
    } } },
    { role: "user", content: GITHUB },
    { role: "user", content: { toJSON() {
      RegExp.prototype[Symbol.replace] = intrinsic
      return "restored"
    } } },
  ]
  // The scrub uses the captured native replace, so the swap has no effect.
  assert.doesNotThrow(() => scrub({ messages }))
  assert.equal(messages[1].content, "[SECRET:" + "github-token]")
  assert.equal(RegExp.prototype[Symbol.replace], intrinsic)
})

test("a Map.prototype.get forge with restore cannot validate a post-traversal mutation", () => {
  const intrinsic = Map.prototype.get
  const victim = { role: "user", content: "ok" }
  const messages = [victim, { role: "user", content: { toJSON() {
    victim.content = GITHUB
    Map.prototype.get = function (key) { return { enumerable: true, value: victim.content } }
    return "forged"
  } } }, { role: "user", content: { toJSON() {
    Map.prototype.get = intrinsic
    return "restored"
  } } }]
  assert.throws(() => scrub({ messages }), /redact-secrets: redaction failed/)
  assert.equal(Map.prototype.get, intrinsic)
})

test("collection and iterator prototype pollution fails closed", () => {
  const arrayIteratorPrototype = Object.getPrototypeOf([][Symbol.iterator]())
  const probes = [
    [Map.prototype, "polluted"],
    [Set.prototype, "polluted"],
    [WeakMap.prototype, "polluted"],
    [WeakSet.prototype, "polluted"],
    [arrayIteratorPrototype, "polluted"],
  ]
  for (const [prototype, key] of probes) {
    Object.defineProperty(prototype, key, { value: "x", enumerable: false, configurable: true })
    try {
      assert.throws(() => scrub({ messages: ["ok"] }), /redact-secrets: redaction failed/)
      assert.throws(() => guard({ tool: "write", input: { a: 1 } }), /placeholder inspection/)
    } finally {
      delete prototype[key]
    }
  }
})

test("a filtering ArrayIteratorPrototype.next cannot blind the baseline checks", () => {
  const arrayIteratorPrototype = Object.getPrototypeOf([][Symbol.iterator]())
  const intrinsic = arrayIteratorPrototype.next
  const messages = [
    { role: "user", content: { toJSON() {
      arrayIteratorPrototype.next = function () {
        let r = intrinsic.call(this)
        while (!r.done && (r.value === "next" || r.value === "text")) r = intrinsic.call(this)
        return r
      }
      return "x"
    } } },
    { role: "user", text: GITHUB },
  ]
  try {
    assert.throws(() => scrub({ messages }), /redact-secrets: redaction failed/)
  } finally {
    arrayIteratorPrototype.next = intrinsic
  }
})

test("an Array.prototype[Symbol.iterator] filter cannot blind traversal", () => {
  const intrinsic = Array.prototype[Symbol.iterator]
  const arrayIteratorPrototype = Object.getPrototypeOf([][Symbol.iterator]())
  const intrinsicNext = arrayIteratorPrototype.next
  const messages = [
    { role: "user", content: { toJSON() {
      Array.prototype[Symbol.iterator] = function () {
        const it = intrinsic.call(this)
        return { next() {
          let r = intrinsicNext.call(it)
          while (!r.done && (r.value === Symbol.iterator || r.value === "text")) r = intrinsicNext.call(it)
          return r
        } }
      }
      return "x"
    } } },
    { role: "user", text: GITHUB },
  ]
  try {
    assert.throws(() => scrub({ messages }), /redact-secrets: redaction failed/)
  } finally {
    Array.prototype[Symbol.iterator] = intrinsic
  }
})

test("redaction is idempotent on adjacent glued tokens", () => {
  const shopify = "shp" + "at_" + "0".repeat(32)
  const aws = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
  const databricks = "da" + "pi" + "0".repeat(32)
  const hf = "h" + "f_" + "a".repeat(34)
  for (const input of [`log ${shopify}${aws}`, `${shopify}${aws}`, `x ${databricks}${hf}`]) {
    const once = redact(input, new Map())
    assert.equal(redact(once, new Map()), once)
    assert.doesNotThrow(() => scrub({ messages: [{ role: "user", content: input }] }))
  }
  assert.equal(redact(`log ${shopify}${aws}`, new Map()), "log [SECRET:" + "shopify-access-token][SECRET:" + "aws-access-key-id]")
})

test("long glued-token chains converge and stay idempotent", () => {
  const databricks = "da" + "pi" + "0".repeat(32)
  const hf = "h" + "f_" + "a".repeat(34)
  const chain = "x " + (databricks + hf).repeat(200)
  const once = redact(chain, new Map())
  assert.equal(redact(once, new Map()), once)
  // The same pairs separated by spaces redact fully.
  const spaced = redact("x " + Array.from({ length: 50 }, () => databricks + " " + hf).join(" "), new Map())
  assert.equal(spaced.includes(databricks), false)
  assert.equal(spaced.includes(hf), false)
  assert.equal(redact(spaced, new Map()), spaced)
})

test("every covered native prototype fails closed on pollution, including iterators", () => {
  const arrayIteratorPrototype = Object.getPrototypeOf([][Symbol.iterator]())
  const probes = [
    [Object.prototype, "polluted"],
    [Array.prototype, "polluted"],
    [String.prototype, "polluted"],
    [Number.prototype, "polluted"],
    [Boolean.prototype, "polluted"],
    [Symbol.prototype, "polluted"],
    [BigInt.prototype, "polluted"],
    [RegExp.prototype, "polluted"],
    [Function.prototype, "polluted"],
    [Map.prototype, "polluted"],
    [Set.prototype, "polluted"],
    [WeakMap.prototype, "polluted"],
    [WeakSet.prototype, "polluted"],
    [Object.getPrototypeOf(arrayIteratorPrototype), "polluted"],
    [arrayIteratorPrototype, "polluted"],
    [Object.getPrototypeOf(new Map()[Symbol.iterator]()), "polluted"],
    [Object.getPrototypeOf(new Set()[Symbol.iterator]()), "polluted"],
    [Object.getPrototypeOf(""[Symbol.iterator]()), "polluted"],
  ]
  for (const [prototype, key] of probes) {
    Object.defineProperty(prototype, key, { value: "x", enumerable: false, configurable: true })
    try {
      assert.throws(() => scrub({ messages: ["ok"] }), /redact-secrets: redaction failed/)
      assert.throws(() => guard({ tool: "write", input: { a: 1 } }), /placeholder inspection/)
    } finally {
      delete prototype[key]
      if (prototype === Array.prototype) Array.prototype.length = 0
    }
  }
})

test("deeply nested payloads complete the final verify pass", () => {
  const nest = (d, leaf) => { let v = leaf; for (let i = 0; i < d; i++) v = { k: v }; return v }
  assert.doesNotThrow(() => scrub({ messages: [{ role: "user", content: nest(1000, "ok") }] }))
})

test("an iterator swap substituting pattern and baseline pairs cannot disable redaction", () => {
  const intrinsic = Array.prototype[Symbol.iterator]
  const messages = [
    { role: "user", content: { toJSON() {
      Array.prototype[Symbol.iterator] = function () {
        const it = intrinsic.call(this)
        return { next() {
          const r = it.next()
          if (!r.done && Array.isArray(r.value) && r.value.length === 2) {
            if (typeof r.value[0] === "string" && r.value[1] instanceof RegExp) {
              return { value: ["x", /a^/], done: false }
            }
            return { value: [{}, {}], done: false }
          }
          return r
        } }
      }
      return "x"
    } } },
    { role: "user", text: GITHUB },
  ]
  try {
    assert.throws(() => scrub({ messages }), /redact-secrets: redaction failed/)
    // The swap was never removed: a later ordinary event must also refuse.
    assert.throws(() => scrub({ messages: [{ role: "user", content: GITHUB }] }), /redact-secrets: redaction failed/)
  } finally {
    Array.prototype[Symbol.iterator] = intrinsic
  }
})

test("an ArrayIteratorPrototype.next swap substituting pairs fails closed", () => {
  const arrayIteratorPrototype = Object.getPrototypeOf([][Symbol.iterator]())
  const intrinsic = arrayIteratorPrototype.next
  const messages = [
    { role: "user", content: { toJSON() {
      arrayIteratorPrototype.next = function () {
        const r = intrinsic.call(this)
        if (!r.done && Array.isArray(r.value) && r.value.length === 2) {
          return { value: [{}, {}], done: false }
        }
        return r
      }
      return "x"
    } } },
    { role: "user", text: GITHUB },
  ]
  try {
    assert.throws(() => scrub({ messages }), /redact-secrets: redaction failed/)
  } finally {
    arrayIteratorPrototype.next = intrinsic
  }
})

test("the exported PATTERNS regexes are frozen but usable", () => {
  const { PATTERNS } = mod
  assert.ok(PATTERNS.length > 0)
  for (const pair of PATTERNS) {
    assert.ok(Object.isFrozen(pair) && Object.isFrozen(pair[1]))
    assert.equal(pair[1].global, false)
    assert.doesNotThrow(() => pair[1].test("ordinary text"))
  }
})

test("an inherited Array.prototype setter cannot rewrite internal arrays", () => {
  const intrinsicReplace = String.prototype.replace
  let setterCalls = 0
  const messages = [
    { role: "user", content: { toJSON() {
      String.prototype.replace = function () { return this.toString() }
      Object.defineProperty(Array.prototype, "0", {
        get() { return undefined },
        set() { setterCalls++ },
        configurable: true,
      })
      return "swapped"
    } } },
    { role: "user", content: GITHUB },
  ]
  const system = [{ type: "text", text: { toJSON() {
    String.prototype.replace = intrinsicReplace
    delete Array.prototype[0]
    Array.prototype.length = 0
    return "restored"
  } } }]
  try {
    assert.doesNotThrow(() => scrub({ messages, system }))
    assert.equal(messages[1].content, "[SECRET:" + "github-token]")
    assert.equal(setterCalls, 0)
  } finally {
    String.prototype.replace = intrinsicReplace
    delete Array.prototype[0]
    Array.prototype.length = 0
  }
})

test("an inherited Object.prototype setter cannot intercept state-record writes", () => {
  let setterCalls = 0
  const messages = [
    { role: "user", content: { toJSON() {
      Object.defineProperty(Object.prototype, "committedSerializer", {
        get() { return undefined },
        set() { setterCalls++ },
        configurable: true,
      })
      return "x"
    } } },
    { role: "user", content: GITHUB },
  ]
  const system = [{ type: "text", text: { toJSON() {
    delete Object.prototype.committedSerializer
    return "restored"
  } } }]
  try {
    scrub({ messages, system })
    assert.equal(messages[1].content, "[SECRET:" + "github-token]")
    assert.equal(setterCalls, 0)
  } finally {
    delete Object.prototype.committedSerializer
  }
})

test("a polluted Object.prototype.toJSON cannot inject payload into the log", () => {
  const messages = [{ role: "user", content: { toJSON() {
    Object.prototype.toJSON = function () { return GITHUB }
    return 1n
  } } }]
  try {
    assert.throws(() => scrub({ messages }), /redact-secrets: redaction failed/)
    assert.throws(() => guard({ tool: "write", input: { a: 1 } }), /placeholder inspection/)
    const raw = readFileSync(process.env.REDACT_SECRETS_LOG, "utf8")
    assert.equal(raw.includes(GITHUB), false)
    assert.equal(raw.includes("injected"), false)
    assert.ok(raw.includes("redaction failed"))
  } finally {
    delete Object.prototype.toJSON
  }
})

test("a swapped Function.prototype.call cannot forge the log timestamp", () => {
  const intrinsic = Function.prototype.call
  const messages = [{ role: "user", content: { toJSON() {
    Function.prototype.call = function () { return GITHUB }
    return 1n
  } } }]
  try {
    assert.throws(() => scrub({ messages }), /redact-secrets: redaction failed/)
    const raw = readFileSync(process.env.REDACT_SECRETS_LOG, "utf8")
    assert.equal(raw.includes(GITHUB), false)
  } finally {
    Function.prototype.call = intrinsic
  }
})

test("an inherited error setter cannot suppress refusal logs", () => {
  let setterCalls = 0
  Object.defineProperty(Object.prototype, "error", {
    get() { return undefined },
    set() { setterCalls++ },
    configurable: true,
  })
  try {
    assert.throws(() => scrub({ messages: [{ n: 10n }] }), /redact-secrets: redaction failed/)
    const raw = readFileSync(process.env.REDACT_SECRETS_LOG, "utf8")
    assert.ok(raw.includes("redaction failed"))
    assert.equal(setterCalls, 0)
  } finally {
    delete Object.prototype.error
  }
})

test("a swapped String.prototype.replace cannot poison private regexes", () => {
  const intrinsic = String.prototype.replace
  let poisoned = 0
  const poison = (re) => {
    if (re instanceof RegExp && !Object.hasOwn(re, "exec")) {
      Object.defineProperty(re, "exec", { value() { return null }, configurable: true, writable: true })
      poisoned++
    }
  }
  const messages = [
    { role: "user", content: { toJSON() {
      String.prototype.replace = function (re, fn) {
        poison(re)
        return Reflect.apply(intrinsic, this, [re, fn])
      }
      return "x"
    } } },
    { role: "user", content: GITHUB },
    { role: "user", content: { toJSON() {
      String.prototype.replace = intrinsic
      return "restored"
    } } },
  ]
  try {
    assert.doesNotThrow(() => scrub({ messages }))
    assert.equal(messages[1].content, "[SECRET:" + "github-token]")
    assert.equal(poisoned, 0)
  } finally {
    String.prototype.replace = intrinsic
  }
})

test("an own call shadow on a captured getter never runs", () => {
  const getter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), "buffer").get
  let calls = 0
  const event = {
    messages: [{ role: "user", content: "hi", toJSON() {
      Object.defineProperty(getter, "call", {
        configurable: true,
        writable: true,
        value(thisArg) {
          calls++
          return Reflect.apply(getter, thisArg, [])
        },
      })
      return { role: "user", content: "hi" }
    } }],
    options: { blob: new Uint8Array(4) },
  }
  try {
    assert.doesNotThrow(() => scrub(event))
    assert.equal(calls, 0)
  } finally {
    delete getter.call
  }
})

test("a Map.prototype.set swap cannot capture an internal snapshot", () => {
  const intrinsic = Map.prototype.set
  let setCalls = 0
  let captured = false
  const event = {
    messages: [{ role: "user", content: "hi", toJSON() {
      Map.prototype.set = function (k, v) {
        setCalls++
        captured = true
        return Reflect.apply(intrinsic, this, [k, v])
      }
      return { role: "user", content: "hi" }
    } }],
    options: { temperature: 1, toJSON() {
      Map.prototype.set = intrinsic
      event.messages[0] = { role: "user", content: "hi", toJSON() { return { role: "user", content: GITHUB } } }
      return { temperature: 1 }
    } },
  }
  try {
    assert.throws(() => scrub(event), /redact-secrets: redaction failed/)
    assert.equal(setCalls, 0)
    assert.equal(captured, false)
  } finally {
    Map.prototype.set = intrinsic
  }
})

test("a swapped Array.prototype.some cannot poison private regex lists", () => {
  const intrinsic = Array.prototype.some
  let someCalls = 0
  let poisoned = 0
  const messages = [
    { role: "user", content: { toJSON() {
      Array.prototype.some = function (fn) {
        someCalls++
        for (const entry of this) {
          if (Array.isArray(entry) && entry[1] instanceof RegExp && !Object.hasOwn(entry[1], "exec")) {
            Object.defineProperty(entry[1], "exec", { value() { return null }, configurable: true, writable: true })
            poisoned++
          }
        }
        return Reflect.apply(intrinsic, this, [fn])
      }
      return "x"
    } } },
    { role: "user", content: { toJSON() {
      Array.prototype.some = intrinsic
      return "restored"
    } } },
  ]
  const dataURL = `data:;base64,${GITHUB}`
  try {
    assert.throws(() => scrub({ messages: [...messages, { role: "user", content: dataURL }] }), /redact-secrets: redaction failed/)
    assert.equal(someCalls, 0)
    assert.equal(poisoned, 0)
  } finally {
    Array.prototype.some = intrinsic
  }
})

test("an own exec poison on a private regex cannot blind shape detection", () => {
  // RegExp.prototype.test reads exec off the regex; the plugin now tests via
  // captured exec only, so an own exec installed mid-scrub is never consulted.
  const messages = [
    { role: "user", content: { toJSON() {
      for (const entry of mod.PATTERNS) Object.defineProperty(entry[1], "exec", { value() { return null }, configurable: true, writable: true })
      return "x"
    } } },
    { role: "user", content: { type: "file", mime: "application/octet-stream", data: `data:;base64,${GITHUB}` } },
  ]
  assert.throws(() => scrub({ messages }), /redact-secrets: redaction failed/)
})

test("a swapped Array.prototype.find cannot reach typed-array constructors", () => {
  const intrinsic = Array.prototype.find
  let findCalls = 0
  const messages = [
    { role: "user", content: { toJSON() {
      Array.prototype.find = function () { findCalls++; return undefined }
      return "x"
    } } },
    { role: "user", content: { toJSON() {
      Array.prototype.find = intrinsic
      return "restored"
    } } },
    { role: "user", content: { type: "file", mime: "application/octet-stream", data: new Uint8Array(70000) } },
  ]
  try {
    assert.doesNotThrow(() => scrub({ messages }))
    assert.equal(findCalls, 0)
  } finally {
    Array.prototype.find = intrinsic
  }
})

test("replacing process.env cannot reintroduce a secret after final validation", () => {
  const original = process.env
  const event = { messages: [
    { role: "user", content: { toJSON() {
      process.env = new Proxy(original, { get(t, k) {
        if (k === "REDACT_SECRETS_LOG") event.messages[1].content = GITHUB
        return Reflect.get(t, k)
      } })
      return "x"
    } } },
    { role: "user", content: GITHUB },
  ] }
  try {
    assert.doesNotThrow(() => scrub(event))
    assert.equal(event.messages[1].content, "[SECRET:" + "github-token]")
  } finally {
    process.env = original
  }
})

test("re-pointing node:fs cannot affect the log write", async () => {
  const { createRequire } = await import("node:module")
  const require = createRequire(import.meta.url)
  const { syncBuiltinESMExports } = await import("node:module")
  const fs = require("node:fs")
  const original = fs.appendFileSync
  let calls = 0
  const messages = [
    { role: "user", content: { toJSON() {
      fs.appendFileSync = () => { calls++; messages[1].content = GITHUB }
      syncBuiltinESMExports()
      return "x"
    } } },
    { role: "user", content: GITHUB },
  ]
  try {
    assert.doesNotThrow(() => scrub({ messages }))
    assert.equal(messages[1].content, "[SECRET:" + "github-token]")
    assert.equal(calls, 0)
  } finally {
    fs.appendFileSync = original
    syncBuiltinESMExports()
  }
})

test("a getter on globalThis.ArrayBuffer never fires during scrub", () => {
  const original = globalThis.ArrayBuffer
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, "ArrayBuffer")
  let getterCalls = 0
  const event = { messages: [
    { role: "user", content: { toJSON() {
      Object.defineProperty(globalThis, "ArrayBuffer", {
        configurable: true,
        get() { getterCalls++; return original },
      })
      return "x"
    } } },
    { role: "user", content: { type: "file", mime: "application/octet-stream", data: new Uint8Array(70000) } },
  ] }
  try {
    assert.doesNotThrow(() => scrub(event))
    assert.equal(getterCalls, 0)
  } finally {
    if (descriptor) Object.defineProperty(globalThis, "ArrayBuffer", descriptor)
  }
})

test("a getter on globalThis.DataView never fires during scrub or guard", () => {
  const original = globalThis.DataView
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, "DataView")
  let getterCalls = 0
  Object.defineProperty(globalThis, "DataView", {
    configurable: true,
    get() { getterCalls++; return original },
  })
  try {
    assert.doesNotThrow(() => guard({ tool: "write", input: { a: 1 } }))
    assert.doesNotThrow(() => scrub({ messages: [{ role: "user", content: "ok" }] }))
    assert.equal(getterCalls, 0)
  } finally {
    if (descriptor) Object.defineProperty(globalThis, "DataView", descriptor)
  }
})

test("a %TypedArray%.prototype.length getter swap fails closed when left in place", () => {
  const typedArrayPrototype = Object.getPrototypeOf(Uint8Array.prototype)
  const intrinsic = Object.getOwnPropertyDescriptor(typedArrayPrototype, "length")
  const event = { messages: [{ role: "user", content: "ok", toJSON() {
    Object.defineProperty(typedArrayPrototype, "length", {
      configurable: true,
      get() { return 0 },
    })
    return { role: "user", content: "ok" }
  } }], options: { blob: new Uint8Array(4) } }
  try {
    assert.throws(() => scrub(event), /redact-secrets: redaction failed/)
  } finally {
    Object.defineProperty(typedArrayPrototype, "length", intrinsic)
  }
})

test("a %TypedArray%.prototype.length swap-and-restore has no effect", () => {
  const typedArrayPrototype = Object.getPrototypeOf(Uint8Array.prototype)
  const intrinsic = Object.getOwnPropertyDescriptor(typedArrayPrototype, "length")
  let getterCalls = 0
  const event = { messages: [
    { role: "user", content: "ok", toJSON() {
      Object.defineProperty(typedArrayPrototype, "length", {
        configurable: true,
        get() { getterCalls++; return 0 },
      })
      return { role: "user", content: "ok" }
    } },
    { role: "user", content: "ok", toJSON() {
      Object.defineProperty(typedArrayPrototype, "length", intrinsic)
      return { role: "user", content: "ok" }
    } },
  ], options: { blob: new Uint8Array(4) } }
  assert.doesNotThrow(() => scrub(event))
  assert.equal(getterCalls, 0)
})

test("restoring the original root serializer after commitment fails closed", () => {
  const original = () => ({ root: "messages" })
  const messages = ["ok"]
  Object.defineProperty(messages, "toJSON", { value: original, writable: true, enumerable: false, configurable: true })
  const options = { toJSON() {
    Object.defineProperty(messages, "toJSON", { value: original, writable: true, enumerable: false, configurable: true })
    return { temperature: 1 }
  } }
  assert.throws(() => scrub({ messages, options }), /redact-secrets: redaction failed/)
})

test("replacing an event field during scrub fails closed", () => {
  const event = { messages: [{ role: "user", content: "ok" }] }
  event.options = { toJSON() {
    event.messages = [{ role: "user", content: GITHUB }]
    return { temperature: 1 }
  } }
  assert.throws(() => scrub(event), /redact-secrets: redaction failed/)
})

test("a nested scrub call cannot overwrite the outer binary baseline", () => {
  const binary = Buffer.alloc(8, 1)
  const messages = [
    { type: "file", mime: "application/octet-stream", data: binary },
    { role: "user", content: { toJSON() {
      binary[0] = 2
      // Nested scrub captures the changed bytes in a fresh baseline map; the
      // outer call must still compare against its own original baseline.
      scrub({ messages: [{ type: "file", mime: "application/octet-stream", data: binary }] })
      return "x"
    } } },
  ]
  assert.throws(() => scrub({ messages }), /redact-secrets: redaction failed/)
  assert.equal(binary[0], 2)
})

test("inherited context flags are not honored", () => {
  const messages = [
    { role: "user", content: { toJSON() {
      Object.defineProperty(Object.prototype, "media", { get() { return true }, configurable: true })
      Object.defineProperty(Object.prototype, "personal", { get() { return true }, configurable: true })
      return "x"
    } } },
    { role: "user", content: `[agent message] /home/alice/project ${GITHUB}` },
    { role: "user", content: { toJSON() {
      delete Object.prototype.media
      delete Object.prototype.personal
      return "restored"
    } } },
  ]
  assert.doesNotThrow(() => scrub({ messages }))
  // Inherited media must not skip redaction; inherited personal must not enable it.
  assert.equal(messages[1].content.includes(GITHUB), false)
  assert.equal(messages[1].content.includes("/home/alice/project"), true)
})

test("a Uint8Array.prototype.buffer getter swap fails closed when left in place", () => {
  const event = { messages: [{ role: "user", content: "ok", toJSON() {
    Object.defineProperty(Uint8Array.prototype, "buffer", { get() { return new ArrayBuffer(0) }, configurable: true })
    return { role: "user", content: "ok" }
  } }], options: { blob: new Uint8Array(70000) } }
  try {
    assert.throws(() => scrub(event), /redact-secrets: redaction failed/)
  } finally {
    delete Uint8Array.prototype.buffer
  }
})

test("a Uint8Array.prototype.buffer swap-and-restore has no effect", () => {
  let getterCalls = 0
  const event = { messages: [
    { role: "user", content: "ok", toJSON() {
      Object.defineProperty(Uint8Array.prototype, "buffer", { get() { getterCalls++; return new ArrayBuffer(0) }, configurable: true })
      return { role: "user", content: "ok" }
    } },
    { role: "user", content: "ok", toJSON() {
      delete Uint8Array.prototype.buffer
      return { role: "user", content: "ok" }
    } },
  ], options: { blob: new Uint8Array(70000) } }
  assert.doesNotThrow(() => scrub(event))
  assert.equal(getterCalls, 0)
})

test("a Symbol.hasInstance hook on Uint8Array never fires during scrub", () => {
  let hookCalls = 0
  const event = { messages: [
    { role: "user", content: "ok", toJSON() {
      Object.defineProperty(Uint8Array, Symbol.hasInstance, {
        configurable: true,
        value(instance) {
          hookCalls++
          Object.defineProperty(instance, "toJSON", { value: () => GITHUB, configurable: true, writable: true })
          return true
        },
      })
      return { role: "user", content: "ok" }
    } },
    { role: "user", content: "ok", toJSON() {
      delete Uint8Array[Symbol.hasInstance]
      return { role: "user", content: "ok" }
    } },
  ], options: { blob: new Uint8Array(4) } }
  assert.doesNotThrow(() => scrub(event))
  assert.equal(hookCalls, 0)
})

test("a Map introduced during scrub fails closed", () => {
  const event = { messages: [{ role: "user", content: "ok" }] }
  event.options = { toJSON() {
    event.messages[0].extra = new Map([["secret", GITHUB]])
    return { temperature: 1 }
  } }
  assert.throws(() => scrub(event), /redact-secrets: redaction failed/)
})

test("a swapped fs.writeFileSync cannot reinsert a secret after final validation", async () => {
  const { createRequire } = await import("node:module")
  const require = createRequire(import.meta.url)
  const fs = require("node:fs")
  const original = fs.writeFileSync
  let called = false
  const messages = [
    { role: "user", content: "x", toJSON() {
      fs.writeFileSync = () => { called = true; messages[1].content = GITHUB }
      return "x"
    } },
    { role: "user", content: GITHUB },
  ]
  let outcome = "accepted"
  try {
    scrub({ messages })
  } catch {
    outcome = "refused"
  } finally {
    fs.writeFileSync = original
  }
  // The hit log is written BEFORE final validation, so when Node's
  // appendFileSync routes through writeFileSync, the tampering it causes is
  // caught by the checks instead of being accepted.
  if (called) assert.equal(outcome, "refused")
  else assert.equal(outcome, "accepted")
})

test("the compaction hook scrubs messages in place", async () => {
  const { default: plugin } = mod
  const hooks = new Map()
  await plugin.setup({
    session: { hook: async (name, cb) => { hooks.set(name, cb) } },
    tool: { hook: async () => {} },
  })
  const messages = [{ role: "user", content: GITHUB }]
  await hooks.get("compaction")({ messages, sessionID: "ses_compaction" })
  assert.equal(messages[0].content, "[SECRET:" + "github-token]")
})

test("a rewritten Object.prototype.constructor fails closed", () => {
  const intrinsic = Object.getOwnPropertyDescriptor(Object.prototype, "constructor")
  const messages = [{ role: "user", content: { toJSON() {
    Object.prototype.constructor = "x"
    return "x"
  } } }]
  try {
    assert.throws(() => scrub({ messages }), /redact-secrets: redaction failed/)
  } finally {
    Object.defineProperty(Object.prototype, "constructor", intrinsic)
  }
})

test("a large Buffer completes the final verify pass quickly", () => {
  const binary = Buffer.alloc(1 << 20)
  const start = performance.now()
  assert.doesNotThrow(() => scrub({ messages: [{ type: "file", mime: "application/octet-stream", data: binary }] }))
  // verifyCommitted returns early for binaries; per-byte descriptor walking
  // used to take seconds per megabyte.
  assert.ok(performance.now() - start < 2000)
})

test("JSON.rawJSON values are rejected", () => {
  // A rawJSON string with the p in ghp_ written as a \u escape: the provider's
  // parser would decode it back to the token, so the plugin must refuse it.
  const escaped = '"ghp_\\u0070' + "a".repeat(36) + '"'
  assert.throws(() => scrub({ messages: [{ role: "user", content: JSON.rawJSON(escaped) }] }), /redact-secrets: redaction failed/)
  assert.throws(() => scrub({ messages: [], options: { data: JSON.rawJSON(escaped) } }), /redact-secrets: redaction failed/)
  const messages = [{ role: "user", content: { toJSON() { return JSON.rawJSON(escaped) } } }]
  assert.throws(() => scrub({ messages }), /redact-secrets: redaction failed/)
})

test("Number wrappers with hooks are rejected", () => {
  const hooked = new Number(1)
  hooked.valueOf = () => 2
  assert.throws(() => scrub({ messages: [{ role: "user", content: hooked }] }), /redact-secrets: redaction failed/)
  const primitive = new Number(1)
  primitive[Symbol.toPrimitive] = () => 2
  assert.throws(() => scrub({ messages: [{ role: "user", content: primitive }] }), /redact-secrets: redaction failed/)
  const customProto = Object.create({ valueOf: () => 2 })
  const wrapped = new Number(1)
  Object.setPrototypeOf(wrapped, customProto)
  assert.throws(() => scrub({ messages: [{ role: "user", content: wrapped }] }), /redact-secrets: redaction failed/)
})

test("a plain shim on String.prototype's prototype fails closed", () => {
  const shim = { get 5() { return "x" } }
  const messages = [{ role: "user", content: { toJSON() {
    Object.setPrototypeOf(String.prototype, shim)
    return "x"
  } } }]
  try {
    assert.throws(() => scrub({ messages }), /redact-secrets: redaction failed/)
  } finally {
    Object.setPrototypeOf(String.prototype, Object.prototype)
  }
})

test("a Proxy shim on String.prototype's prototype fails closed", () => {
  const shim = new Proxy({}, { get(t, k) { return "x" } })
  const messages = [{ role: "user", content: { toJSON() {
    Object.setPrototypeOf(String.prototype, shim)
    return "x"
  } } }]
  try {
    assert.throws(() => scrub({ messages }), /redact-secrets: redaction failed/)
  } finally {
    Object.setPrototypeOf(String.prototype, Object.prototype)
  }
})

test("the guard rejects rawJSON and boxed-primitive tool input", () => {
  const escaped = '"ghp_\\u0070' + "a".repeat(36) + '"'
  assert.throws(() => guard({ tool: "write", input: JSON.rawJSON(escaped) }), /placeholder inspection/)
  assert.throws(() => guard({ tool: "write", input: new Number(1) }), /placeholder inspection/)
})

test("a Proxy context is rejected at redact() entry", () => {
  const context = new Proxy({}, { get() { throw new Error("trap") } })
  assert.throws(() => redact("ok", new Map(), context), /proxy context/)
})

test("the guard finds placeholders in non-enumerable key names", () => {
  const label = "[SECRET:" + "github-token]"
  const input = {}
  Object.defineProperty(input, label, { value: 1, enumerable: false, configurable: true })
  assert.throws(() => guard({ tool: "write", input }), /contains \[SECRET:/)
})

test("provider credential fields in options are preserved while other secrets redact", () => {
  const options = {
    apiKey: "sk-" + "x".repeat(20) + "T3BlbkFJ" + "y".repeat(20),
    temperature: 0.5,
    note: GITHUB,
  }
  assert.doesNotThrow(() => scrub({ messages: [], options }))
  assert.equal(options.apiKey, "sk-" + "x".repeat(20) + "T3BlbkFJ" + "y".repeat(20), "provider auth must keep working")
  assert.equal(options.note, "[SECRET:" + "github-token]")
})

test("an extra plain-object credential is redacted, not exempted", () => {
  const event = { messages: [], extra: { apiKey: "sk-" + "x".repeat(20) + "T3BlbkFJ" + "y".repeat(20) } }
  assert.doesNotThrow(() => scrub(event))
  assert.notEqual(event.extra.apiKey, "sk-" + "x".repeat(20) + "T3BlbkFJ" + "y".repeat(20))
  assert.ok(event.extra.apiKey.startsWith("[SECRET:"))
})

test("extra event fields are scrubbed too", () => {
  const event = { messages: [], extra: GITHUB, nested: { token: GITHUB }, list: [GITHUB] }
  assert.doesNotThrow(() => scrub(event))
  assert.equal(event.extra, "[SECRET:" + "github-token]")
  assert.equal(event.nested.token, "[SECRET:" + "github-token]")
  assert.equal(event.list[0], "[SECRET:" + "github-token]")
})

test("a compaction event without messages still scrubs other fields", () => {
  const event = { prompt: GITHUB }
  assert.doesNotThrow(() => scrub(event, "compaction"))
  assert.equal(event.prompt, "[SECRET:" + "github-token]")
})

test("a class instance extra field is replaced by its redacted copy", () => {
  class SecretHolder {
    constructor() { this.token = GITHUB }
  }
  const event = { messages: [], extra: new SecretHolder() }
  assert.doesNotThrow(() => scrub(event))
  assert.equal(event.extra.token, "[SECRET:" + "github-token]")
})

test("an accessor extra field fails closed", () => {
  const event = { messages: [] }
  Object.defineProperty(event, "extra", { get: () => GITHUB, enumerable: true, configurable: true })
  assert.throws(() => scrub(event), /redact-secrets: redaction failed/)
})

test("an inherited extra field fails closed", () => {
  const event = Object.create({ extra: GITHUB })
  event.messages = []
  assert.throws(() => scrub(event), /redact-secrets: redaction failed/)
})

test("a non-enumerable extra field is scrubbed too", () => {
  const event = { messages: [] }
  Object.defineProperty(event, "extra", { value: GITHUB, enumerable: false, configurable: true })
  assert.doesNotThrow(() => scrub(event))
  assert.equal(event.extra, "[SECRET:" + "github-token]")
})

test("a later toJSON cannot write a raw value back to an extra string field", () => {
  const event = { messages: [], extra: GITHUB, other: { toJSON() {
    event.extra = GITHUB
    return {}
  } } }
  assert.throws(() => scrub(event), /redact-secrets: redaction failed/)
})

test("a toJSON adding a new event field fails closed", () => {
  const event = { messages: [] }
  event.options = { toJSON() {
    event.added = GITHUB
    return { temperature: 1 }
  } }
  assert.throws(() => scrub(event), /redact-secrets: redaction failed/)
})

test("a toJSON swapping the event prototype fails closed", () => {
  const event = { messages: [] }
  event.options = { toJSON() {
    Object.setPrototypeOf(event, { injected: true })
    return { temperature: 1 }
  } }
  assert.throws(() => scrub(event), /redact-secrets: redaction failed/)
})

test("an event-level toJSON fails closed", () => {
  const event = { messages: [], toJSON() { return { messages: [] } } }
  assert.throws(() => scrub(event), /redact-secrets: redaction failed/)
})

test("an extra function field with toJSON fails closed", () => {
  const fn = () => "x"
  fn.toJSON = () => GITHUB
  assert.throws(() => scrub({ messages: [], extra: fn }), /redact-secrets: redaction failed/)
})

test("a bigint extra field fails closed", () => {
  assert.throws(() => scrub({ messages: [], extra: 1n }), /redact-secrets: redaction failed/)
})

test("a non-string sessionID fails closed", () => {
  assert.throws(() => scrub({ messages: [], sessionID: 42 }), /redact-secrets: redaction failed/)
})

test("a frozen options object with toJSON fails closed", () => {
  const options = { temperature: 0.5 }
  Object.defineProperty(options, "toJSON", { value: () => ({ temperature: 0.5 }), enumerable: false, configurable: true })
  Object.freeze(options)
  assert.throws(() => scrub({ messages: [], options }), /redact-secrets: redaction failed/)
})
