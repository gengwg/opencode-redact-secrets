import {
  preventExtensions,
  getPrototypeOf,
  getOwnPropertyDescriptor,
  getOwnPropertyDescriptors,
  hasOwn,
  ownKeys,
  isArray,
  jsonStringify,
  isProxy,
  isMap,
  isSet,
  SetCtor,
  NumberCtor,
  jsonIsRawJSON,
  isBoxedPrimitive,
  OBJECT_PROTOTYPE,
  ARRAY_PROTOTYPE,
  ErrorCtor,
  RegExpCtor,
} from "./intrinsics.ts"
import { assertNativePrototypesIntact, log, PATTERNS, setAdd, setHas, regexpTest, regexpExec, mapArray } from "./redact.ts"

type ToolEvent = { tool?: string; sessionID?: string; input?: unknown }

const LABEL_IDS = mapArray(PATTERNS, (entry) => entry[0]).concat(["openai-legacy-api-key"])
const LABEL = preventExtensions(new RegExpCtor(`\\[SECRET:(?:${LABEL_IDS.join("|")})(?:#\\d+)?\\]|\\[SSN(?:#\\d+)?\\]`))
const PRIVATE_LABEL = preventExtensions(/\[(?:PRIVATE:(?:session-id|absolute-home-path|email)(?:#\d+)?)\]/)

const hasUnsafeInherited = (value: object) => {
  const stop = isArray(value) ? ARRAY_PROTOTYPE : OBJECT_PROTOTYPE
  for (let prototype = getPrototypeOf(value); prototype && prototype !== stop; prototype = getPrototypeOf(prototype)) {
    const __items1 = ownKeys(prototype)
    for (let __i1 = 0; __i1 < __items1.length; __i1++) {
      const key = __items1[__i1]
      if (getOwnPropertyDescriptor(prototype, key)) return true
    }
  }
  return false
}

const hasUnsupported = (value: unknown, seen = new SetCtor<object>()): boolean => {
  if (typeof value === "function" || typeof value === "symbol") return true
  if (value === null || typeof value !== "object") return false
  if ((jsonIsRawJSON && jsonIsRawJSON(value)) || isBoxedPrimitive(value)) return true
  let current: object | null = value
  while (current) {
    if (isProxy(current)) return true
    current = getPrototypeOf(current)
  }
  if (hasUnsafeInherited(value)) return true
  if (setHas(seen, value)) return false
  if (isMap(value) || isSet(value)) return true
  setAdd(seen, value)
  if (isArray(value)) {
    if ("toJSON" in value) return true
    for (let index = 0; index < value.length; index++) {
      if (!hasOwn(value, index)) return true
    }
    const descriptors = getOwnPropertyDescriptors(value)
    const __items2 = ownKeys(descriptors)
    for (let __i2 = 0; __i2 < __items2.length; __i2++) {
      const key = __items2[__i2]
      if (isArray(value) && key === "length") continue
      const descriptor = descriptors[key]
      if (!(regexpTest(/^(?:0|[1-9]\d*)$/, key) && NumberCtor(key) < 4_294_967_295) || !("value" in descriptor)) return true
      if (hasUnsupported(descriptor.value, seen)) return true
    }
    for (let prototype = getPrototypeOf(value); prototype; prototype = getPrototypeOf(prototype)) {
      const __items3 = ownKeys(prototype)
      for (let __i3 = 0; __i3 < __items3.length; __i3++) {
        const key = __items3[__i3]
        if (typeof key === "string" && regexpTest(/^(?:0|[1-9]\d*)$/, key) && NumberCtor(key) < 4_294_967_295) {
          const descriptor = getOwnPropertyDescriptor(prototype, key)
          if (descriptor && !("value" in descriptor)) return true
        }
      }
    }
    return false
  }
  if ("toJSON" in value) return true
  const __items4 = ownKeys(value)
  for (let __i4 = 0; __i4 < __items4.length; __i4++) {
    const key = __items4[__i4]
    const descriptor = getOwnPropertyDescriptor(value, key)
    if (!descriptor || !("value" in descriptor)) return true
    if ("value" in descriptor && hasUnsupported(descriptor.value, seen)) return true
  }
  return false
}

const findPlaceholder = (value: unknown, seen = new SetCtor<object>()): RegExpMatchArray | null => {
  if (typeof value === "string") return regexpExec(LABEL, value) ?? regexpExec(PRIVATE_LABEL, value)
  if (value === null || typeof value !== "object") return null
  if (setHas(seen, value)) return null
  setAdd(seen, value)
  const descriptors = getOwnPropertyDescriptors(value)
  const __items5 = ownKeys(descriptors)
  for (let __i5 = 0; __i5 < __items5.length; __i5++) {
    const key = __items5[__i5]
    if (isArray(value) && key === "length") continue
    if (typeof key === "string") {
      const keyMatch = regexpExec(LABEL, key) ?? regexpExec(PRIVATE_LABEL, key)
      if (keyMatch) return keyMatch
    }
    const descriptor = descriptors[key]
    if (!("value" in descriptor)) continue
    const match = findPlaceholder(descriptor.value, seen)
    if (match) return match
  }
  return null
}

/**
 * The model only ever sees the placeholder, so a tool call carrying one would
 * write it over the real secret or send it somewhere. Refusing keeps that loud.
 */
export const guard = (event: ToolEvent) => {
  let text: string
  let input: unknown
  try {
    let current: object | null = event
    while (current) {
      if (isProxy(current)) throw new ErrorCtor("proxy tool event")
      current = getPrototypeOf(current)
    }
    assertNativePrototypesIntact()
    const descriptor = getOwnPropertyDescriptor(event, "input")
    if (!descriptor) throw new ErrorCtor("missing tool input")
    if (!("value" in descriptor)) throw new ErrorCtor("tool input accessor")
    input = descriptor?.value
    if (hasUnsupported(input ?? "")) throw new ErrorCtor("unsupported tool input")
    text = jsonStringify(input ?? "")
    if (typeof text !== "string") throw new ErrorCtor("unserializable")
  } catch {
    log({ error: "unserializable tool input" })
    throw new ErrorCtor("Refused: placeholder inspection failed for this tool call")
  }
  const m = findPlaceholder(input ?? "") ?? regexpExec(LABEL, text) ?? regexpExec(PRIVATE_LABEL, text)
  if (!m) return
  log({ refused: true, label: m[0] })
  throw new ErrorCtor(
    `Refused: this tool call contains ${m[0]}, a placeholder the redact-secrets plugin put where a ` +
      `secret-shaped value was. The real value still exists but was hidden from you, so writing or sending the ` +
      `placeholder would corrupt the file or request. Use a targeted edit that leaves that value untouched, or ask the user.`,
  )
}
