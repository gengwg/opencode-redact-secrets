import { test } from "node:test"
import assert from "node:assert/strict"
import { mkdirSync } from "node:fs"
import { join } from "node:path"

process.env.REDACT_SECRETS_LOG = join(process.cwd(), "tmp", "redact-secrets-test-root-validation.log")
mkdirSync(join(process.cwd(), "tmp"), { recursive: true })
const mod = await import(new URL("../src/index.ts", import.meta.url).pathname)
const { scrub } = mod
const plugin = mod.default
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url")
const JWT = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: "123", name: "demo" })}.c2lnbmF0dXJl_x-Y`
const JWT_LABEL = "[SECRET:" + "json-web-token]"
const GITHUB = "ghp_" + "a".repeat(20)
const GITHUB_LABEL = "[SECRET:" + "github-token]"

const hiddenToJSON = (value, reads) => {
  Object.defineProperty(value, "toJSON", {
    get: () => {
      reads.count++
      return () => "ok"
    },
    enumerable: false,
  })
  return value
}

test("root toJSON accessors are never invoked before descriptor rejection", () => {
  for (const kind of ["context", "generate", "title", "compaction"]) {
    for (const section of ["messages", "system", "options", "tools"]) {
      const reads = { count: 0 }
      const event = { messages: [] }
      if (section === "messages" || section === "system") {
        event[section] = hiddenToJSON([{ role: "user", content: "ok" }], reads)
      } else if (section === "options") {
        event.options = hiddenToJSON({ safe: true }, reads)
      } else {
        const definition = hiddenToJSON({ description: "ok" }, reads)
        event.tools = { example: definition }
      }
      assert.throws(() => scrub(event, kind), /redact-secrets: redaction failed/, `${kind}/${section}`)
      assert.equal(reads.count, 0, `${kind}/${section}`)
    }
  }
})

test("tool definitions use independent in-memory and serializer passes", () => {
  const execute = () => "ok"
  const definition = {
    description: JWT,
    parameters: { token: JWT },
    execute,
  }
  Object.defineProperty(definition, "toJSON", {
    value: () => ({ serialized: JWT }),
    enumerable: false,
    configurable: true,
  })
  const tools = { example: definition }
  scrub({ messages: [], tools })
  assert.equal(tools.example, definition)
  assert.equal(definition.description, JWT_LABEL)
  assert.equal(definition.parameters.token, JWT_LABEL)
  assert.equal(definition.execute, execute)
  const wire = JSON.stringify(definition)
  assert.ok(wire.includes(JWT_LABEL))
  assert.ok(wire.includes("serialized"))
  assert.ok(!wire.includes(JWT))
})

test("a non-record definition toJSON does not replace the tool definition", () => {
  const definition = { description: GITHUB, execute: () => "ok" }
  Object.defineProperty(definition, "toJSON", { value: () => "ok", enumerable: false, configurable: true })
  const tools = { example: definition }
  scrub({ messages: [], tools })
  assert.equal(tools.example, definition)
  assert.equal(definition.description, GITHUB_LABEL)
  assert.equal(typeof definition.execute, "function")
  assert.equal(JSON.stringify(definition), '"ok"')
})

const expectRefusingHooks = async (options) => {
  const hooks = new Map()
  await plugin.setup({ options, session: { hook: async (name, cb) => void hooks.set(name, cb) }, tool: { hook: async () => {} } })
  assert.equal(hooks.size, 4)
  assert.throws(() => hooks.get("context")({ messages: [] }), /redact-secrets: invalid options/)
}

test("throwing option getters and proxy traps install refusal hooks", async () => {
  const getter = {}
  Object.defineProperty(getter, "personalIdentifiers", { get: () => { throw new Error("getter failed") }, enumerable: true })
  await expectRefusingHooks(getter)
  const prototypeTrap = new Proxy({}, { getPrototypeOf: () => { throw new Error("prototype failed") } })
  await expectRefusingHooks(prototypeTrap)
  const keysTrap = new Proxy({}, { ownKeys: () => { throw new Error("ownKeys failed") } })
  await expectRefusingHooks(keysTrap)
})

test("personalIdentifiers is read exactly once during setup", async () => {
  let reads = 0
  const options = {}
  Object.defineProperty(options, "personalIdentifiers", {
    get: () => {
      reads++
      if (reads > 1) throw new Error("second read")
      return true
    },
    enumerable: true,
  })
  const hooks = new Map()
  await plugin.setup({ options, session: { hook: async (name, cb) => void hooks.set(name, cb) }, tool: { hook: async () => {} } })
  assert.equal(reads, 1)
  assert.equal(hooks.size, 4)
})

test("forwarding Proxy options install refusal hooks with zero traps", async () => {
  let calls = 0
  const options = new Proxy({ personalIdentifiers: false }, {
    getPrototypeOf: () => { calls++; return Object.prototype },
    ownKeys: () => { calls++; return ["personalIdentifiers"] },
    get: (_target, key) => { calls++; return key === "personalIdentifiers" ? false : undefined },
  })
  const hooks = new Map()
  await plugin.setup({ options, session: { hook: async (name, cb) => void hooks.set(name, cb) }, tool: { hook: async () => {} } })
  assert.equal(calls, 0)
  assert.equal(hooks.size, 4)
  assert.throws(() => hooks.get("context")({ messages: [] }), /redact-secrets: invalid options/)
})

test("callable personalIdentifiers getters are preflighted before invocation", async () => {
  let calls = 0
  const getter = new Proxy(() => true, { apply: () => { calls++; return true } })
  const options = {}
  Object.defineProperty(options, "personalIdentifiers", { get: getter, enumerable: true })
  const hooks = new Map()
  await plugin.setup({ options, session: { hook: async (name, cb) => void hooks.set(name, cb) }, tool: { hook: async () => {} } })
  assert.equal(calls, 0)
  assert.equal(hooks.size, 4)
  assert.throws(() => hooks.get("context")({ messages: [] }), /redact-secrets: invalid options/)
})

test("inherited enumerable toJSON getters are rejected without invocation", () => {
  for (const kind of ["context", "generate", "title", "compaction"]) {
    for (const section of ["messages", "system", "options", "tools", "definition"]) {
      const reads = { count: 0 }
      const prototype = {}
      Object.defineProperty(prototype, "toJSON", {
        get: () => {
          reads.count++
          return () => "ok"
        },
        enumerable: true,
      })
      const event = { messages: [] }
      if (section === "messages" || section === "system") {
        event[section] = Object.assign(Object.create(prototype), [{ role: "user", content: "ok" }])
      } else if (section === "options") {
        event.options = Object.create(prototype)
      } else if (section === "tools") {
        event.tools = Object.create(prototype)
      } else {
        event.tools = { example: Object.create(prototype) }
      }
      assert.throws(() => scrub(event, kind), /redact-secrets: redaction failed/, `${kind}/${section}`)
      assert.equal(reads.count, 0, `${kind}/${section}`)
    }
  }
})

test("enumerable tool-name getters become scrubbed data properties", () => {
  let reads = 0
  const tools = {}
  Object.defineProperty(tools, "example", {
    get: () => {
      reads++
      return { description: GITHUB }
    },
    enumerable: true,
    configurable: true,
  })
  scrub({ messages: [], tools })
  assert.equal(reads, 1)
  const first = JSON.stringify(tools)
  const second = JSON.stringify(tools)
  assert.ok(first.includes(GITHUB_LABEL))
  assert.equal(second, first)
  assert.ok(!first.includes(GITHUB))
  assert.equal(reads, 1)
})

test("an enumerable tool named toJSON is also read exactly once", () => {
  let reads = 0
  const tools = {}
  Object.defineProperty(tools, "toJSON", {
    get: () => {
      reads++
      return { description: GITHUB }
    },
    enumerable: true,
    configurable: true,
  })
  scrub({ messages: [], tools })
  assert.equal(reads, 1)
  const wire = JSON.stringify(tools)
  assert.ok(wire.includes(GITHUB_LABEL))
  assert.ok(!wire.includes(GITHUB))
  assert.equal(reads, 1)
})

test("inherited non-enumerable toJSON accessors are rejected without invocation", () => {
  const reads = { count: 0 }
  const prototype = {}
  Object.defineProperty(prototype, "toJSON", {
    get: () => {
      reads.count++
      return () => "ok"
    },
    enumerable: false,
  })
  assert.throws(() => mod.redact(Object.create(prototype), new Map()), /redact-secrets: inherited accessor/)
  assert.equal(reads.count, 0)
  for (const section of ["messages", "system", "options", "tools", "definition"]) {
    const event = { messages: [] }
    if (section === "messages" || section === "system") {
      event[section] = Object.assign(Object.create(prototype), [{ role: "user", content: "ok" }])
    } else if (section === "options") {
      event.options = Object.create(prototype)
    } else if (section === "tools") {
      event.tools = Object.create(prototype)
    } else {
      event.tools = { example: Object.create(prototype) }
    }
    assert.throws(() => scrub(event), /redact-secrets: redaction failed/, section)
    assert.equal(reads.count, 0, section)
  }
})

test("frozen-definition fallback never invokes a root tool setter", () => {
  let setterCalls = 0
  const sibling = { description: GITHUB }
  const tools = { a: sibling }
  Object.defineProperty(tools, "frozen", {
    get: () => Object.freeze({ description: GITHUB }),
    set: () => {
      setterCalls++
      tools.a = sibling
    },
    enumerable: true,
    configurable: true,
  })
  scrub({ messages: [], tools })
  assert.equal(setterCalls, 0)
  assert.equal(tools.a.description, GITHUB_LABEL)
  assert.equal(tools.frozen.description, GITHUB_LABEL)
  assert.ok(!JSON.stringify(tools).includes(GITHUB))
})

test("a tool toJSON getter returning a function fails closed without calling it", () => {
  let getterCalls = 0
  let serializerCalls = 0
  const tools = {}
  Object.defineProperty(tools, "toJSON", {
    get: () => {
      getterCalls++
      return () => {
        serializerCalls++
        return { secret: GITHUB }
      }
    },
    enumerable: true,
    configurable: true,
  })
  assert.throws(() => scrub({ messages: [], tools }), /redact-secrets: redaction failed/)
  assert.equal(getterCalls, 1)
  assert.equal(serializerCalls, 0)
})

test("a direct enumerable function tool named toJSON is rejected before invocation", () => {
  let calls = 0
  const tools = {
    toJSON: () => {
      calls++
      return { secret: GITHUB }
    },
  }
  assert.throws(() => scrub({ messages: [], tools }), /redact-secrets: redaction failed/)
  assert.equal(calls, 0)
})
