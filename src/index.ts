import {
  getPrototypeOf,
  getOwnPropertyDescriptor,
  hasOwn,
  ownKeys,
  reflectApply,
  isArray,
  isProxy,
  OBJECT_PROTOTYPE,
  ARRAY_PROTOTYPE,
  ErrorCtor,
} from "./intrinsics.ts"
import { log, scrub } from "./redact.ts"
import { guard } from "./guard.ts"

export { PATTERNS, redact, scrub, log } from "./redact.ts"
export { guard } from "./guard.ts"

type PluginContext = {
  options?: Record<string, unknown>
  session: { hook(name: string, cb: (event: never) => Promise<void> | void): Promise<unknown> }
  tool: { hook(name: string, cb: (event: never) => Promise<void> | void): Promise<unknown> }
}

const hasProxy = (value: unknown): boolean => {
  let current = value
  while (current) {
    if (isProxy(current)) return true
    current = getPrototypeOf(current)
  }
  return false
}

export default {
  id: "gengwg.redact-secrets",
  async setup(ctx: PluginContext) {
    const options = ctx.options
    let invalidOptions = options !== null && (typeof options === "object" || typeof options === "function") && hasProxy(options)
    let personalIdentifiers: unknown
    if (!invalidOptions) try {
      if (options !== undefined) {
        if (options === null || typeof options !== "object" || isArray(options) || !(getPrototypeOf(options) === OBJECT_PROTOTYPE || getPrototypeOf(options) === null)) {
          invalidOptions = true
        } else {
          const __items1 = ownKeys(options)
          for (let __i1 = 0; __i1 < __items1.length; __i1++) {
            const key = __items1[__i1]
            if (key !== "personalIdentifiers") invalidOptions = true
          }
          const descriptor = getOwnPropertyDescriptor(options, "personalIdentifiers")
          if (descriptor && !("value" in descriptor)) {
            if (typeof descriptor.get !== "function" || hasProxy(descriptor.get)) {
              invalidOptions = true
            } else {
              personalIdentifiers = reflectApply(descriptor.get, options, [])
            }
          } else {
            personalIdentifiers = descriptor?.value
          }
          if (personalIdentifiers !== undefined && typeof personalIdentifiers !== "boolean") invalidOptions = true
        }
      }
    } catch {
      invalidOptions = true
    }
    if (invalidOptions) {
      const refuse = () => {
        throw new ErrorCtor("redact-secrets: invalid options; refusing model dispatch")
      }
      const __items2 = ["context", "compaction", "generate", "title"]
      for (let __i2 = 0; __i2 < __items2.length; __i2++) {
        const name = __items2[__i2]
        await ctx.session.hook(name, refuse)
      }
      await ctx.tool.hook("execute.before", refuse)
      log({ error: "invalid options" })
      return
    }
    const __items3 = ["context", "compaction", "generate", "title"]
    for (let __i3 = 0; __i3 < __items3.length; __i3++) {
      const name = __items3[__i3]
      await ctx.session.hook(name, (event) => scrub(event, name, personalIdentifiers as boolean | undefined))
    }
    await ctx.tool.hook("execute.before", guard)
    log({ registered: "gengwg.redact-secrets" })
  },
}
