import { Buffer } from "node:buffer"
import {
  getPrototypeOf,
  getOwnPropertyDescriptor,
  getOwnPropertyDescriptors,
  getOwnPropertySymbols,
  hasOwn,
  defineProperty,
  preventExtensions,
  isExtensible,
  objectKeys,
  objectEntries,
  objectCreate,
  objectIs,
  ownKeys,
  reflectApply,
  isArray,
  jsonStringify,
  arrayBufferIsView,
  bufferFrom,
  numberIsSafeInteger,
  isProxy,
  isMap,
  isSet,
  isAnyArrayBuffer,
  isDataView,
  isSharedArrayBuffer,
  isInt8Array,
  isUint8Array,
  isUint8ClampedArray,
  isInt16Array,
  isUint16Array,
  isInt32Array,
  isUint32Array,
  isFloat32Array,
  isFloat64Array,
  isBigInt64Array,
  isBigUint64Array,
  isFloat16Array,
  MapCtor,
  SetCtor,
  WeakMapCtor,
  WeakSetCtor,
  ArrayCtor,
  NumberCtor,
  StringCtor,
  DateCtor,
  DATE_TO_ISO_STRING,
  URL_TO_STRING,
  URLCtor,
  TypeErrorCtor,
  Uint8ArrayCtor,
  DataViewCtor,
  STRING_REPLACE,
  STRING_REPLACE_ALL,
  STRING_INCLUDES,
  STRING_STARTS_WITH,
  STRING_ENDS_WITH,
  STRING_SLICE,
  STRING_CHAR_CODE_AT,
  STRING_LAST_INDEX_OF,
  STRING_TO_UPPER_CASE,
  REGEXP_EXEC,
  MAP_GET,
  MAP_SET,
  MAP_HAS,
  MAP_FOR_EACH,
  SET_HAS,
  SET_ADD,
  SET_FOR_EACH,
  WEAK_MAP_GET,
  WEAK_MAP_SET,
  WEAK_MAP_HAS,
  WEAK_SET_ADD,
  WEAK_SET_HAS,
  replaceGlobal,
  jsonIsRawJSON,
  isBoxedPrimitive,
  PROCESS_ENV,
  fsAppendFileSync,
  pathJoin,
  osHomedir,
  ErrorCtor,
  RegExpCtor,
  MAP_SIZE_GET,
  SET_SIZE_GET,
  SET_CLEAR,
  OBJECT_PROTOTYPE,
  ARRAY_PROTOTYPE,
  ArrayBufferCtor,
} from "./intrinsics.ts"
import { redactPersonalIdentifiers } from "./personal-identifiers.ts"

// Set/Map snapshots via forEach (a baselined method) so no iterator protocol
// is involved at runtime; the returned arrays are walked with indexed loops.
// Elements are written with defineProperty because an inherited readonly index
// on ARRAY_PROTOTYPE would make [[Set]] (push/assignment) throw. Sets are
// built with add() instead of the array-taking constructor, which iterates.
const setFrom = <T>(items: readonly T[]): Set<T> => {
  const out = new SetCtor<T>()
  for (let index = 0; index < items.length; index++) setAdd(out, items[index])
  return out
}
const setItems = <T>(set: Set<T>): T[] => {
  const out: T[] = []
  setForEach(set, (v) => { defineProperty(out, StringCtor(out.length), { value: v, writable: true, enumerable: true, configurable: true }) })
  return out
}
// Every internal container write goes through defineProperty: a plain push or
// index assignment would invoke an inherited setter installed mid-scrub.
const appendItem = <T>(array: T[], value: T): void => {
  defineProperty(array, StringCtor(array.length), { value, writable: true, enumerable: true, configurable: true })
}
export const mapArray = <T, R>(items: readonly T[], fn: (item: T) => R): R[] => {
  const out: R[] = []
  for (let index = 0; index < items.length; index++) appendItem(out, fn(items[index]))
  return out
}
const filterArray = <T>(items: readonly T[], fn: (item: T) => boolean): T[] => {
  const out: T[] = []
  for (let index = 0; index < items.length; index++) {
    if (fn(items[index])) appendItem(out, items[index])
  }
  return out
}
const sealPatterns = <T extends ReadonlyArray<readonly [string, RegExp]>>(table: T): T => {
  for (let index = 0; index < table.length; index++) preventExtensions(table[index][1])
  return Object.freeze(table)
}
// Every method invocation goes through a captured reference with Reflect.apply:
// a live `.call` or method lookup could be shadowed mid-scrub, running payload
// code or handing private objects (regexes, internal Maps) to a payload.
const stringReplace = (s: string, re: RegExp, replacement: unknown): string =>
  reflectApply(STRING_REPLACE, s, [re, replacement]) as string
const stringReplaceAll = (s: string, re: RegExp | string, replacement: string): string =>
  reflectApply(STRING_REPLACE_ALL, s, [re, replacement]) as string
export const regexpTest = (re: RegExp, s: string): boolean => regexpExec(re, s) !== null
export const regexpExec = (re: RegExp, s: string): RegExpExecArray | null => reflectApply(REGEXP_EXEC, re, [s]) as RegExpExecArray | null
const stringIncludes = (s: string, needle: string): boolean => reflectApply(STRING_INCLUDES, s, [needle]) as boolean
const stringStartsWith = (s: string, needle: string, position?: number): boolean =>
  reflectApply(STRING_STARTS_WITH, s, position === undefined ? [needle] : [needle, position]) as boolean
const stringEndsWith = (s: string, needle: string): boolean => reflectApply(STRING_ENDS_WITH, s, [needle]) as boolean
const stringSlice = (s: string, start?: number, end?: number): string => {
  const args: unknown[] = []
  if (start !== undefined) appendItem(args, start)
  if (end !== undefined) appendItem(args, end)
  return reflectApply(STRING_SLICE, s, args) as string
}
const stringCharCodeAt = (s: string, index: number): number => reflectApply(STRING_CHAR_CODE_AT, s, [index]) as number
const stringLastIndexOf = (s: string, needle: string, position?: number): number =>
  reflectApply(STRING_LAST_INDEX_OF, s, position === undefined ? [needle] : [needle, position]) as number
const stringToUpperCase = (s: string): string => reflectApply(STRING_TO_UPPER_CASE, s, []) as string
const applyOptional = (fn: (() => unknown) | undefined, thisArg: object): unknown =>
  fn === undefined ? undefined : reflectApply(fn, thisArg, [])
const mapGet = <K, V>(map: Map<K, V>, key: K): V | undefined => reflectApply(MAP_GET, map, [key]) as V | undefined
const mapSet = <K, V>(map: Map<K, V>, key: K, value: V): void => { reflectApply(MAP_SET, map, [key, value]) }
const mapHas = <K, V>(map: Map<K, V>, key: K): boolean => reflectApply(MAP_HAS, map, [key]) as boolean
const mapForEach = <K, V>(map: Map<K, V>, callback: (value: V, key: K) => void): void => { reflectApply(MAP_FOR_EACH, map, [callback]) }
export const setHas = <T>(set: Set<T>, value: T): boolean => reflectApply(SET_HAS, set, [value]) as boolean
export const setAdd = <T>(set: Set<T>, value: T): void => { reflectApply(SET_ADD, set, [value]) }
const setForEach = <T>(set: Set<T>, callback: (value: T) => void): void => { reflectApply(SET_FOR_EACH, set, [callback]) }
const weakMapGet = <K extends object, V>(map: WeakMap<K, V>, key: K): V | undefined => reflectApply(WEAK_MAP_GET, map, [key]) as V | undefined
const weakMapSet = <K extends object, V>(map: WeakMap<K, V>, key: K, value: V): void => { reflectApply(WEAK_MAP_SET, map, [key, value]) }
const weakMapHas = <K extends object>(map: WeakMap<K, unknown>, key: K): boolean => reflectApply(WEAK_MAP_HAS, map, [key]) as boolean
const weakSetAdd = <T extends object>(set: WeakSet<T>, value: T): void => { reflectApply(WEAK_SET_ADD, set, [value]) }
const weakSetHas = <T extends object>(set: WeakSet<T>, value: T): boolean => reflectApply(WEAK_SET_HAS, set, [value]) as boolean

const JWT_SOURCE = String.raw`eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[\w\-+\/=]*`

// The text is often JSON or terminal output, where the character before a token
// can be the last letter of an escape: `\n`, `\u001b[32m`, a raw colour code or
// `%3D`. A plain \b sees no boundary there.
const TOKEN_START = String.raw`(?:\b|(?<=\\[abefnrtv0]|\\x[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4}|\[[?>=]?[0-9;:]*[A-Za-z]|%(?:25)*[0-9A-Fa-f]{2}|=[0-9A-F]{2}))`
const anchorAfterEscapes = (entry: readonly [string, RegExp]) =>
  [entry[0], new RegExpCtor(stringReplace(entry[1].source, /^\\b/, () => TOKEN_START), entry[1].flags)] as const

const PATTERN_LIST: ReadonlyArray<readonly [string, RegExp]> = sealPatterns(mapArray([
  ["private-key-block", /-{2,64}BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?(?:-{2,64}|\r?\n)[\s\S]*?(?:-{2,64}END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-{2,64}|$)/gi],
  ["private-key-block", /^[\s\S]*-{2,64}END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-{2,64}/gi],
  ["json-web-token", new RegExpCtor(`(?<!eyJ)${JWT_SOURCE}`, "g")],
  ["aws-access-key-id", /\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{12,}/g],
  ["github-fine-grained-pat", /github_pat_\w{20,}/g],
  ["github-token", /\bgh[pousr]_[A-Za-z0-9]{20,}/g],
  ["gitlab-personal-access-token", /glpat-[\w\-.]{10,}/g],
  ["anthropic-api-key", /sk-ant-(?:api03|admin01|oat01|ort01)-[\w-]{10,}/g],
  ["openrouter-api-key", /sk-or-v1-[0-9a-f]{32,}/g],
  ["openai-api-key", /sk-[\w-]{0,256}T3BlbkFJ[\w-]{0,256}/g],
  ["google-api-key", /AIza[\w-]{20,}/g],
  ["google-oauth-client-secret", /GOCSPX-[\w-]{10,}/g],
  ["stripe-secret-key", /\b[rs]k_(?:live|test)_[A-Za-z0-9]{10,}/g],
  ["slack-webhook-url", /https:\/\/hooks\.slack\.com\/(?:services|workflows|triggers)\/[\w\/-]+/g],
  ["slack-token", /xoxd-[\w%+\/=-]{10,}|xox[bceops]-[\w-]{10,}/g],
  ["slack-legacy-workspace-token", /xox[ar]-(?:\d+-)?[\w-]*/g],
  ["slack-app-token", /xapp-[\w-]{10,}/g],
  ["npm-access-token", /\bnpm_[A-Za-z0-9]{30,}/g],
  ["sendgrid-api-key", /\bSG\.[\w-]{10,}\.[\w-]{10,}/g],
  ["huggingface-access-token", /\bhf_[A-Za-z0-9]{30,}/g],
  ["databricks-api-token", /\bdapi[0-9a-f]{32}(?:-\d+)?/g],
  ["atlassian-api-token", /AT[AC]TT3[\w=-]{10,}/g],
  ["doppler-token", /\bdp\.(?:pt|st|ct|sa|scim|audit)\.\w{10,}/g],
  ["linear-api-key", /lin_(?:api|oauth)_[A-Za-z0-9]{20,}/g],
  ["shopify-access-token", /shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}/g],
  ["telegram-bot-token", /\b\d{8,10}:AA[\w-]{30,}/g],
  ["age-secret-key", /AGE-SECRET-KEY-1[0-9A-Z]{50,}/g],
  ["bitcoin-extended-private-key", /\b[xyzYZtuvUV]prv[1-9A-HJ-NP-Za-km-z]{100,}/g],
  ["bitcoin-wif-uncompressed", /\b5[HJK][1-9A-HJ-NP-Za-km-z]{49}\b/g],
  ["bitcoin-wif-compressed", /\b[KL][1-9A-HJ-NP-Za-km-z]{51}\b/g],
  ["ethereum-private-key", /\b0x[0-9a-fA-F]{64}\b/g],
  ["pypi-upload-token", /pypi-AgEIcHlwaS5vcmc[\w-]{10,}/g],
  ["digitalocean-token", /\bdo[oprs]_v1_[0-9a-f]{64}/g],
] as ReadonlyArray<readonly [string, RegExp]>, anchorAfterEscapes))
/**
 * Informational frozen copy of the active patterns, without the global flag
 * so the frozen regexes stay callable (test/exec would otherwise throw on the
 * read-only lastIndex). The engine iterates the private PATTERN_LIST, so
 * mutating this export (or its regexes) cannot weaken redaction.
 */
export const PATTERNS: ReadonlyArray<readonly [string, RegExp]> = Object.freeze(
  mapArray(PATTERN_LIST, (entry) => Object.freeze([entry[0], Object.freeze(new RegExpCtor(entry[1].source, stringReplace(entry[1].flags, "g", "")))] as const)),
)
const SSN = preventExtensions(/\b\d{3}-\d{2}-\d{4}\b/g)

type Hits = Map<string, number>

const DATA_URL = preventExtensions(/^data:[^\s,;]*(?:;[^\s,;]+)*;base64,/i)
const BASE64_PAYLOAD = preventExtensions(/^[A-Za-z0-9_\-+\/]+={0,2}$/)
const BASE64_BLOB = preventExtensions(/^[A-Za-z0-9_\-+\/]{512,}={0,2}$/)
const patternEnabled = (id: string, s: string) => {
  if (id === "private-key-block") return stringIncludes(stringToUpperCase(s), "PRIVATE KEY")
  if (id === "openai-api-key") return stringIncludes(s, "T3BlbkFJ")
  if (id === "json-web-token") return hasCompleteJWTShape(s)
  return true
}
const mapEntries = <K, V>(map: Map<K, V>): [K, V][] => {
  const out: [K, V][] = []
  mapForEach(map, (v, k) => { defineProperty(out, StringCtor(out.length), { value: [k, v], writable: true, enumerable: true, configurable: true }) })
  return out
}

const JUNCTION_EXCLUDED = setFrom(["bitcoin-wif-uncompressed", "bitcoin-wif-compressed"])
const WHOLE_SECRET = sealPatterns(mapArray(PATTERN_LIST, (entry) => [entry[0], new RegExpCtor(`^(?:${entry[1].source})$`, stringReplace(entry[1].flags, "g", ""))] as const))
const SECRET_IN_TEXT = sealPatterns(mapArray(PATTERN_LIST, (entry) => [entry[0], new RegExpCtor(entry[1].source, stringReplace(entry[1].flags, "g", ""))] as const))
const SSN_IN_TEXT = preventExtensions(/\b\d{3}-\d{2}-\d{4}\b/)
const hasWholeSecret = (s: string) => {
  for (let index = 0; index < WHOLE_SECRET.length; index++) {
    const entry = WHOLE_SECRET[index]
    if (patternEnabled(entry[0], s) && regexpTest(entry[1], s)) return true
  }
  return false
}
const hasSecretShape = (s: string) => {
  if (hasCompleteJWTShape(s) || regexpTest(SSN_IN_TEXT, s)) return true
  for (let index = 0; index < SECRET_IN_TEXT.length; index++) {
    const entry = SECRET_IN_TEXT[index]
    if (entry[0] !== "json-web-token" && patternEnabled(entry[0], s) && regexpTest(entry[1], s)) return true
  }
  return false
}
const JUNCTION_PATTERNS = filterArray(PATTERN_LIST, (entry) => !setHas(JUNCTION_EXCLUDED, entry[0]) && entry[0] !== "private-key-block" && entry[0] !== "json-web-token")
const junctionSource = (id: string, re: RegExp) => {
  if (id === "json-web-token") return JWT_SOURCE
  if (id === "google-api-key") return "AIza[\\w-]{35}"
  if (id === "github-token") return "gh[pousr]_[A-Za-z0-9]{36}"
  if (id === "huggingface-access-token") return "hf_[A-Za-z0-9]{34}"
  if (id === "slack-legacy-workspace-token") return "xox[ar]-(?:\\d+-)?[\\w-]{0,128}"
  if (id === "pypi-upload-token" || id === "atlassian-api-token") return stringReplace(re.source, /\{(\d+),\}/g, "{$1,4096}")
  return stringReplaceAll(
    stringReplaceAll(
      stringReplaceAll(
        stringReplace(re.source, /\{(\d+),\}/g, "{$1,128}"),
        "[\\w\\/-]+", "[\\w\\/-]{1,128}"),
      "[\\w-]*", "[\\w-]{0,128}"),
    "[\\w-]+", "[\\w-]{1,128}")
}
const APPENDED_SECRET = sealPatterns(mapArray(JUNCTION_PATTERNS, (entry) => [entry[0], new RegExpCtor(`${junctionSource(entry[0], entry[1]).replace(/\\b/g, "")}={0,2}$`, stringReplace(entry[1].flags, "g", ""))] as const))
const PREPENDED_SECRET = sealPatterns(mapArray(JUNCTION_PATTERNS, (entry) => [entry[0], new RegExpCtor(`^(?:${junctionSource(entry[0], entry[1]).replace(/\\b/g, "")})`, stringReplace(entry[1].flags, "g", ""))] as const))
const hasJWTShape = (s: string) => {
  if (!stringIncludes(s, ".eyJ")) return false
  let candidate = false
  for (let i = 0; i < s.length; i++) {
    const code = stringCharCodeAt(s, i)
    const base64url = (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95 || code === 45
    if (base64url) {
      if (stringStartsWith(s, "eyJ", i)) candidate = true
      continue
    }
    if (stringSlice(s, i, i + 1) === "." && candidate && stringStartsWith(s, "eyJ", i + 1)) return true
    candidate = false
  }
  return false
}

const hasCompleteJWTShape = (s: string) => {
  if (!stringIncludes(s, ".eyJ")) return false
  let candidate = false
  let payload = false
  for (let i = 0; i < s.length; i++) {
    const code = stringCharCodeAt(s, i)
    const base64url = (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95 || code === 45
    if (base64url) {
      if (!candidate && stringStartsWith(s, "eyJ", i)) candidate = true
      continue
    }
    if (candidate && stringSlice(s, i, i + 1) === ".") {
      if (!payload && stringStartsWith(s, "eyJ", i + 1)) {
        payload = true
        i += 3
        continue
      }
      if (payload) return true
    }
    candidate = false
    payload = false
  }
  return false
}

const APPENDED_JWT = preventExtensions(new RegExpCtor(`^${JWT_SOURCE}={0,2}$`))
const PREPENDED_JWT = preventExtensions(new RegExpCtor(`^${JWT_SOURCE}`))
const hasAppendedJWT = (s: string) => {
  const signatureDot = stringLastIndexOf(s, ".")
  if (signatureDot <= 0) return false
  const payloadDot = stringLastIndexOf(s, ".", signatureDot - 1)
  if (payloadDot <= 0) return false
  const start = stringLastIndexOf(s, "eyJ", payloadDot)
  return start >= 0 && regexpTest(APPENDED_JWT, stringSlice(s, start))
}
const hasAppendedSecret = (s: string) => {
  if (s.length > 65536 && hasJWTShape(s)) return true
  if (hasAppendedJWT(s)) return true
  const tail = stringSlice(s, -65536)
  if (regexpTest(/\d{3}-\d{2}-\d{4}={0,2}$/, tail)) return true
  for (let index = 0; index < APPENDED_SECRET.length; index++) {
    const entry = APPENDED_SECRET[index]
    if (patternEnabled(entry[0], tail) && regexpTest(entry[1], tail)) return true
  }
  return false
}
const hasPrependedSecret = (s: string) => {
  if (s.length > 65536 && hasJWTShape(s)) return true
  if (regexpTest(PREPENDED_JWT, s)) return true
  const head = stringSlice(s, 0, 65536)
  if (regexpTest(/^\d{3}-\d{2}-\d{4}/, head)) return true
  for (let index = 0; index < PREPENDED_SECRET.length; index++) {
    const entry = PREPENDED_SECRET[index]
    if (patternEnabled(entry[0], head) && regexpTest(entry[1], head)) return true
  }
  return false
}

const OPAQUE_FIELDS = setFrom([
  "signature",
  "encrypted",
  "encrypted_content",
  "encryptedContent",
  "encryptedData",
  "encrypted_reasoning",
  "reasoningEncryptedContent",
  "reasoning_opaque",
  "redactedData",
  "redacted_data",
])
const MEDIA_TYPES = setFrom(["file", "image", "media"])
const PROVIDER_CREDENTIAL_FIELDS = setFrom([
  "apiKey", "api_key", "apikey", "api-key", "authorization", "Authorization",
  "x-api-key", "X-Api-Key", "x-goog-api-key", "X-Goog-Api-Key", "openaiApiKey", "anthropicApiKey",
])
const TYPED_ARRAY_PROTOTYPE = getPrototypeOf(Uint8Array.prototype)
const TYPED_ARRAY_LENGTH = getOwnPropertyDescriptor(TYPED_ARRAY_PROTOTYPE, "length")?.get
const TYPED_ARRAY_BUFFER = getOwnPropertyDescriptor(TYPED_ARRAY_PROTOTYPE, "buffer")?.get
const TYPED_ARRAY_BYTE_OFFSET = getOwnPropertyDescriptor(TYPED_ARRAY_PROTOTYPE, "byteOffset")?.get
const TYPED_ARRAY_BYTE_LENGTH = getOwnPropertyDescriptor(TYPED_ARRAY_PROTOTYPE, "byteLength")?.get
const ARRAY_BUFFER_BYTE_LENGTH = getOwnPropertyDescriptor(ArrayBufferCtor.prototype, "byteLength")?.get
const DATAVIEW_BUFFER = getOwnPropertyDescriptor(DataView.prototype, "buffer")?.get
const DATAVIEW_BYTE_OFFSET = getOwnPropertyDescriptor(DataView.prototype, "byteOffset")?.get
const DATAVIEW_BYTE_LENGTH = getOwnPropertyDescriptor(DataView.prototype, "byteLength")?.get
const INTRINSIC_RANGE_GETTERS = setFrom([
  TYPED_ARRAY_BUFFER,
  TYPED_ARRAY_BYTE_OFFSET,
  TYPED_ARRAY_BYTE_LENGTH,
  DATAVIEW_BUFFER,
  DATAVIEW_BYTE_OFFSET,
  DATAVIEW_BYTE_LENGTH,
  ARRAY_BUFFER_BYTE_LENGTH,
])
const BUFFER_PROTOTYPE = Buffer.prototype
const BUFFER_TO_JSON = BUFFER_PROTOTYPE.toJSON
const INTRINSIC_BINARY_PROTOTYPES = setFrom([
  ArrayBufferCtor.prototype,
  DataView.prototype,
  TYPED_ARRAY_PROTOTYPE,
  Int8Array.prototype,
  Uint8Array.prototype,
  Uint8ClampedArray.prototype,
  Int16Array.prototype,
  Uint16Array.prototype,
  Int32Array.prototype,
  Uint32Array.prototype,
  Float32Array.prototype,
  Float64Array.prototype,
  BigInt64Array.prototype,
  BigUint64Array.prototype,
  Buffer.prototype,
  OBJECT_PROTOTYPE,
])
if (typeof Float16Array !== "undefined") setAdd(INTRINSIC_BINARY_PROTOTYPES, Float16Array.prototype)
const TYPED_ARRAY_CONSTRUCTORS: ReadonlyArray<readonly [(value: unknown) => boolean, new (buffer: ArrayBuffer) => ArrayBufferView]> = [
  [isInt8Array, Int8Array],
  [isUint8Array, Uint8Array],
  [isUint8ClampedArray, Uint8ClampedArray],
  [isInt16Array, Int16Array],
  [isUint16Array, Uint16Array],
  [isInt32Array, Int32Array],
  [isUint32Array, Uint32Array],
  [isFloat32Array, Float32Array],
  [isFloat64Array, Float64Array],
  [isBigInt64Array, BigInt64Array],
  [isBigUint64Array, BigUint64Array],
].concat(typeof Float16Array !== "undefined" && isFloat16Array !== undefined
  ? [[isFloat16Array, Float16Array] as const]
  : [])
const BINARY_HOOK_KEYS = ["slice", "constructor", "valueOf", Symbol.species, "toJSON"] as const
// Baselines are frozen null-prototype copies: a payload that reaches one can
// neither rewrite it nor fire an inherited getter while it is compared.
const baselineDescriptors = (prototype: object): Record<PropertyKey, PropertyDescriptor> => {
  const source = getOwnPropertyDescriptors(prototype)
  const copy = objectCreate(null) as Record<PropertyKey, PropertyDescriptor>
  const keys = ownKeys(source)
  for (let index = 0; index < keys.length; index++) {
    const key = keys[index]
    const descriptor = source[key]
    const fields = objectCreate(null) as PropertyDescriptor
    const fieldNames = ownKeys(descriptor)
    for (let fieldIndex = 0; fieldIndex < fieldNames.length; fieldIndex++) {
      const field = fieldNames[fieldIndex]
      defineProperty(fields, field, getOwnPropertyDescriptor(descriptor, field)!)
    }
    defineProperty(copy, key, { value: Object.freeze(fields), writable: false, enumerable: true, configurable: false })
  }
  return Object.freeze(copy)
}
const INTRINSIC_BINARY_DESCRIPTORS = (() => {
  const out = new MapCtor<object, Record<PropertyKey, PropertyDescriptor>>()
  const prototypes = setItems(INTRINSIC_BINARY_PROTOTYPES)
  for (let index = 0; index < prototypes.length; index++) {
    const prototype = prototypes[index]
    mapSet(out, prototype, baselineDescriptors(prototype))
  }
  return out
})()
const descriptorField = (descriptor: PropertyDescriptor, key: string): unknown => getOwnPropertyDescriptor(descriptor, key)?.value
const sameDescriptor = (left: PropertyDescriptor, right: PropertyDescriptor) =>
  objectIs(descriptorField(left, "value"), descriptorField(right, "value")) &&
  descriptorField(left, "get") === descriptorField(right, "get") &&
  descriptorField(left, "set") === descriptorField(right, "set") &&
  descriptorField(left, "writable") === descriptorField(right, "writable") &&
  descriptorField(left, "enumerable") === descriptorField(right, "enumerable") &&
  descriptorField(left, "configurable") === descriptorField(right, "configurable")
// validateContainer's prototype walk stops before OBJECT_PROTOTYPE and
// ARRAY_PROTOTYPE, so pollution on the natives themselves (for example a
// numeric accessor) would escape it. Compare their full own-descriptor sets
// against module-init baselines once per scrub/guard call instead. The
// wrapper prototypes are included because JSON.stringify consults
// BigInt.prototype.toJSON for bigint primitives, and the redaction engine
// itself depends on String.prototype and RegExp.prototype methods. The
// collection and iterator prototypes back every internal Map/Set and every
// for..of loop the validation machinery performs.
const ARRAY_ITERATOR_PROTOTYPE = getPrototypeOf([][Symbol.iterator]())
// Stored as a plain array of pairs and walked with indexed loops: a check that
// is supposed to catch a tampered built-in iterator must not itself iterate.
const NATIVE_CONTAINER_DESCRIPTORS: ReadonlyArray<readonly [object, Record<PropertyKey, PropertyDescriptor>]> = [
  [OBJECT_PROTOTYPE, baselineDescriptors(OBJECT_PROTOTYPE)],
  [ARRAY_PROTOTYPE, baselineDescriptors(ARRAY_PROTOTYPE)],
  [String.prototype, baselineDescriptors(String.prototype)],
  [Number.prototype, baselineDescriptors(Number.prototype)],
  [Boolean.prototype, baselineDescriptors(Boolean.prototype)],
  [Symbol.prototype, baselineDescriptors(Symbol.prototype)],
  [BigInt.prototype, baselineDescriptors(BigInt.prototype)],
  [RegExp.prototype, baselineDescriptors(RegExp.prototype)],
  [Function.prototype, baselineDescriptors(Function.prototype)],
  [Map.prototype, baselineDescriptors(Map.prototype)],
  [Set.prototype, baselineDescriptors(Set.prototype)],
  [WeakMap.prototype, baselineDescriptors(WeakMap.prototype)],
  [WeakSet.prototype, baselineDescriptors(WeakSet.prototype)],
  [getPrototypeOf(ARRAY_ITERATOR_PROTOTYPE) as object, baselineDescriptors(getPrototypeOf(ARRAY_ITERATOR_PROTOTYPE) as object)],
  [ARRAY_ITERATOR_PROTOTYPE, baselineDescriptors(ARRAY_ITERATOR_PROTOTYPE)],
  [getPrototypeOf(new MapCtor()[Symbol.iterator]()), baselineDescriptors(getPrototypeOf(new MapCtor()[Symbol.iterator]()))],
  [getPrototypeOf(new SetCtor()[Symbol.iterator]()), baselineDescriptors(getPrototypeOf(new SetCtor()[Symbol.iterator]()))],
  [getPrototypeOf(""[Symbol.iterator]()), baselineDescriptors(getPrototypeOf(""[Symbol.iterator]()))],
  [TYPED_ARRAY_PROTOTYPE, baselineDescriptors(TYPED_ARRAY_PROTOTYPE)],
  [Int8Array.prototype, baselineDescriptors(Int8Array.prototype)],
  [Uint8Array.prototype, baselineDescriptors(Uint8Array.prototype)],
  [Uint8ClampedArray.prototype, baselineDescriptors(Uint8ClampedArray.prototype)],
  [Int16Array.prototype, baselineDescriptors(Int16Array.prototype)],
  [Uint16Array.prototype, baselineDescriptors(Uint16Array.prototype)],
  [Int32Array.prototype, baselineDescriptors(Int32Array.prototype)],
  [Uint32Array.prototype, baselineDescriptors(Uint32Array.prototype)],
  [Float32Array.prototype, baselineDescriptors(Float32Array.prototype)],
  [Float64Array.prototype, baselineDescriptors(Float64Array.prototype)],
  [BigInt64Array.prototype, baselineDescriptors(BigInt64Array.prototype)],
  [BigUint64Array.prototype, baselineDescriptors(BigUint64Array.prototype)],
  [ArrayBufferCtor.prototype, baselineDescriptors(ArrayBufferCtor.prototype)],
  [DataViewCtor.prototype, baselineDescriptors(DataViewCtor.prototype)],
  [Buffer.prototype, baselineDescriptors(Buffer.prototype)],
  [Buffer, baselineDescriptors(Buffer)],
  [Uint8Array, baselineDescriptors(Uint8Array)],
  [getPrototypeOf(Uint8Array), baselineDescriptors(getPrototypeOf(Uint8Array))],
  [URLCtor, baselineDescriptors(URLCtor)],
  [TypeErrorCtor, baselineDescriptors(TypeErrorCtor)],
]
if (typeof Float16Array !== "undefined") {
  appendItem(NATIVE_CONTAINER_DESCRIPTORS, [Float16Array.prototype, baselineDescriptors(Float16Array.prototype)])
}
const NATIVE_INHERITED = (() => {
  const out = new MapCtor<object, object | null>()
  for (let index = 0; index < NATIVE_CONTAINER_DESCRIPTORS.length; index++) {
    const prototype = NATIVE_CONTAINER_DESCRIPTORS[index][0]
    mapSet(out, prototype, getPrototypeOf(prototype))
  }
  return out
})()
export const assertNativePrototypesIntact = () => {
  for (let pairIndex = 0; pairIndex < NATIVE_CONTAINER_DESCRIPTORS.length; pairIndex++) {
    const baselinePair = NATIVE_CONTAINER_DESCRIPTORS[pairIndex]
    const prototype = baselinePair[0]
    const expected = baselinePair[1]
    const actual = getOwnPropertyDescriptors(prototype)
    const expectedKeys = ownKeys(expected)
    for (let keyIndex = 0; keyIndex < expectedKeys.length; keyIndex++) {
      const key = expectedKeys[keyIndex]
      if (!hasOwn(actual, key) || !sameDescriptor(actual[key], expected[key])) {
        throw new ErrorCtor("redact-secrets: native prototype changed")
      }
    }
    const actualKeys = ownKeys(actual)
    for (let keyIndex = 0; keyIndex < actualKeys.length; keyIndex++) {
      const key = actualKeys[keyIndex]
      if (!hasOwn(expected, key)) throw new ErrorCtor("redact-secrets: native prototype changed")
    }
    // Own descriptors are not enough: a setPrototypeOf on a native prototype
    // installs a shim whose properties would be inherited by every value.
    if (getPrototypeOf(prototype) !== mapGet(NATIVE_INHERITED, prototype)) {
      throw new ErrorCtor("redact-secrets: native prototype changed")
    }
  }
}
const validateBinaryHooks = (value: object) => {
  let instance = true
  for (let current: object | null = value; current; current = getPrototypeOf(current)) {
    const intrinsic = setHas(INTRINSIC_BINARY_PROTOTYPES, current)
    if (!instance && !intrinsic) throw new ErrorCtor("redact-secrets: unsupported function or binary value")
    if (instance) {
      const __items1 = BINARY_HOOK_KEYS
      for (let __i1 = 0; __i1 < __items1.length; __i1++) {
        const key = __items1[__i1]
        if (hasOwn(current, key)) throw new ErrorCtor("redact-secrets: unsupported function or binary value")
      }
    } else {
      const expected = mapGet(INTRINSIC_BINARY_DESCRIPTORS, current) as Record<PropertyKey, PropertyDescriptor>
      const actual = getOwnPropertyDescriptors(current)
      const __items2 = ownKeys(expected)
      for (let __i2 = 0; __i2 < __items2.length; __i2++) {
        const key = __items2[__i2]
        if (!hasOwn(actual, key) || !sameDescriptor(actual[key], expected[key])) {
          throw new ErrorCtor("redact-secrets: unsupported function or binary value")
        }
      }
      const __items3 = ownKeys(actual)
      for (let __i3 = 0; __i3 < __items3.length; __i3++) {
        const key = __items3[__i3]
        if (!hasOwn(expected, key)) throw new ErrorCtor("redact-secrets: unsupported function or binary value")
      }
    }
    instance = false
  }
}
const OBJECT_PROTO_ACCESSOR = getOwnPropertyDescriptor(OBJECT_PROTOTYPE, "__proto__")

type RedactContext = { opaque?: boolean; provider?: boolean; media?: boolean; personal?: boolean; message?: boolean; preserveAuth?: boolean }
type FinalState = {
  value: object
  expectedKeys: Set<PropertyKey>
  hadSerializer: boolean
  serializer?: () => unknown
  committedSerializer?: () => unknown
  committedSerializerDescriptors?: { descriptors: Record<PropertyKey, PropertyDescriptor>; prototype: object | null }
  owner: object
  prototype: object | null
  context: RedactContext
  snapshot: Map<PropertyKey, { enumerable: boolean; value: unknown }>
  nonCallableToJSON?: { enumerable: boolean; value: unknown }
  serializedSnapshot?: { value: unknown }
}
const cleanLargeBinaries = new WeakSetCtor<object>()
const snapshotFor = (value: object) => {
  const snapshot = new MapCtor<PropertyKey, { enumerable: boolean; value: unknown }>()
  const descriptors = getOwnPropertyDescriptors(value)
  const __items4 = ownKeys(descriptors)
  for (let __i4 = 0; __i4 < __items4.length; __i4++) {
    const key = __items4[__i4]
    const descriptor = descriptors[key]
    if (key === "toJSON" && "value" in descriptor && typeof descriptor.value === "function") continue
    mapSet(snapshot, key, { enumerable: descriptor.enumerable, value: "value" in descriptor ? descriptor.value : undefined })
  }
  return snapshot
}
const functionSnapshot = (value: Function) => ({
  descriptors: getOwnPropertyDescriptors(value),
  prototype: getPrototypeOf(value),
})
const assertFunctionSnapshot = (value: Function, snapshot: ReturnType<typeof functionSnapshot> | undefined) => {
  if (!snapshot || getPrototypeOf(value) !== snapshot.prototype) {
    throw new ErrorCtor("redact-secrets: committed serializer descriptor changed")
  }
  const expected = snapshot.descriptors
  const actual = getOwnPropertyDescriptors(value)
  const __items5 = ownKeys(expected)
  for (let __i5 = 0; __i5 < __items5.length; __i5++) {
    const key = __items5[__i5]
    if (!hasOwn(actual, key) || !sameDescriptor(actual[key], expected[key])) {
      throw new ErrorCtor("redact-secrets: committed serializer descriptor changed")
    }
  }
  const __items6 = ownKeys(actual)
  for (let __i6 = 0; __i6 < __items6.length; __i6++) {
    const key = __items6[__i6]
    if (!hasOwn(expected, key)) throw new ErrorCtor("redact-secrets: committed serializer descriptor changed")
  }
}

const isBinaryValue = (value: unknown) => arrayBufferIsView(value) || isAnyArrayBuffer(value)
// Native Buffer brand via prototype identity: instanceof would run a
// payload-defined Symbol.hasInstance on the constructor chain.
const isNativeBuffer = (value: unknown): boolean =>
  isUint8Array(value) && getPrototypeOf(value as object) === BUFFER_PROTOTYPE
const cleanLargeBinary = <T extends object>(value: T): T => {
  weakSetAdd(cleanLargeBinaries, value)
  preventExtensions(value)
  return value
}
type BinaryBaseline = { kind: unknown; bytes: Uint8Array; byteLength: number }
let binaryBaselines = new WeakMapCtor<object, BinaryBaseline>()
const binaryRange = (value: object) => {
  const buffer = (isAnyArrayBuffer(value) ? value : (isDataView(value) ? applyOptional(DATAVIEW_BUFFER, value) : applyOptional(TYPED_ARRAY_BUFFER, value))) as ArrayBuffer
  const offset = (isAnyArrayBuffer(value) ? 0 : (isDataView(value) ? applyOptional(DATAVIEW_BYTE_OFFSET, value) : applyOptional(TYPED_ARRAY_BYTE_OFFSET, value))) as number
  const byteLength = (isAnyArrayBuffer(value) ? applyOptional(ARRAY_BUFFER_BYTE_LENGTH, value) : (isDataView(value) ? applyOptional(DATAVIEW_BYTE_LENGTH, value) : applyOptional(TYPED_ARRAY_BYTE_LENGTH, value))) as number
  return { buffer, offset, byteLength }
}
const binaryKind = (value: object) => {
  if (isAnyArrayBuffer(value)) return ArrayBufferCtor
  if (isDataView(value)) return DataViewCtor
  if (isNativeBuffer(value)) return Buffer
  for (let index = 0; index < TYPED_ARRAY_CONSTRUCTORS.length; index++) {
    const entry = TYPED_ARRAY_CONSTRUCTORS[index]
    if (entry[0](value)) return entry[1]
  }
  return undefined
}
const captureBinaryBaseline = (value: object) => {
  if (weakMapHas(binaryBaselines, value)) return
  const { buffer, offset, byteLength } = binaryRange(value)
  weakMapSet(binaryBaselines, value, {
    kind: binaryKind(value),
    bytes: new Uint8ArrayCtor(new Uint8ArrayCtor(buffer, offset, byteLength)),
    byteLength,
  })
}
const withLargeBinaryBaseline = <T extends object>(value: T): T => {
  cleanLargeBinary(value)
  captureBinaryBaseline(value)
  return value
}
const withBinaryBaseline = <T extends object>(value: T): T => {
  captureBinaryBaseline(value)
  return value
}
const assertBinaryBaseline = (value: object, baseline: BinaryBaseline | undefined) => {
  if (!baseline || binaryKind(value) !== baseline.kind) throw new ErrorCtor("redact-secrets: final binary kind changed")
  const { buffer, offset, byteLength } = binaryRange(value)
  if (byteLength !== baseline.byteLength) throw new ErrorCtor("redact-secrets: final binary length changed")
  const current = new Uint8ArrayCtor(buffer, offset, byteLength)
  for (let index = 0; index < baseline.byteLength; index++) {
    if (current[index] !== baseline.bytes[index]) throw new ErrorCtor("redact-secrets: final binary bytes changed")
  }
}

const isBase64URLCode = (code: number) =>
  (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95 || code === 45
const isJWTSignatureCode = (code: number) => isBase64URLCode(code) || code === 43 || code === 47 || code === 61

const redactJWT = (s: string, replacement: () => string) => {
  let out = ""
  let cursor = 0
  let index = 0
  let changed = false
  while (index < s.length) {
    if (!stringStartsWith(s, "eyJ", index) || (index >= 3 && stringStartsWith(s, "eyJ", index - 3))) {
      index++
      continue
    }
    const start = index
    index += 3
    while (index < s.length && isBase64URLCode(stringCharCodeAt(s, index))) index++
    if (stringSlice(s, index, index + 1) !== "." || !stringStartsWith(s, "eyJ", index + 1)) continue
    index += 4
    while (index < s.length && isBase64URLCode(stringCharCodeAt(s, index))) index++
    if (stringSlice(s, index, index + 1) !== ".") continue
    index++
    while (index < s.length && isJWTSignatureCode(stringCharCodeAt(s, index))) index++
    out += stringSlice(s, cursor, start) + replacement()
    cursor = index
    changed = true
  }
  return changed ? out + stringSlice(s, cursor) : s
}

const redactString = (s: string, hits: Hits, context: RedactContext = {}): string => {
  const dataURL = regexpExec(DATA_URL, s)
  const payload = dataURL ? stringSlice(s, dataURL[0].length) : ""
  if (dataURL && regexpTest(BASE64_PAYLOAD, payload) && !hasSecretShape(s)) return s
  const sub = (label: string, id: string) => () => {
    mapSet(hits, id, (mapGet(hits, id) ?? 0) + 1)
    return label
  }
  let out = s
  // Run to a fixpoint: a token glued to another token's tail is invisible to
  // the \b-anchored patterns until its neighbour is redacted, so one pass can
  // leave a later token raw while a second pass would redact it. Iterating
  // until stable keeps redaction idempotent; each pass only adds
  // placeholders, so it converges. A chain that still moves after
  // sixteen passes is adversarial and fails closed.
  for (let pass = 0; ; pass++) {
    if (pass >= 16) throw new ErrorCtor("redact-secrets: redaction did not converge")
    const before = out
    const __items7 = PATTERN_LIST
    for (let __i7 = 0; __i7 < __items7.length; __i7++) {
      const patternEntry = __items7[__i7]
      const id = patternEntry[0]
      const re = patternEntry[1]
      if (id === "json-web-token") {
        out = redactJWT(out, sub(`[SECRET:${id}]`, id))
        continue
      }
      if (patternEnabled(id, before)) out = replaceGlobal(out, re, sub(`[SECRET:${id}]`, id))
    }
    out = replaceGlobal(out, SSN, sub("[" + "SSN]", "ssn"))
    if (context.personal && stringIncludes(out, "[agent message")) out = redactPersonalIdentifiers(out, hits)
    if (out === before) return out
  }
}

const validateContainer = (v: object) => {
  assertNoProxyPrototype(v)
  // Inherited enumerable data must be a function (methods). Walk the chain
  // with indexed loops rather than for..in so no iterator protocol is involved
  // and every loop in the module is an indexed loop.
  for (let prototype = getPrototypeOf(v); prototype; prototype = getPrototypeOf(prototype)) {
    const keys = ownKeys(prototype)
    for (let keyIndex = 0; keyIndex < keys.length; keyIndex++) {
      const key = keys[keyIndex]
      if (typeof key !== "string" || hasOwn(v, key)) continue
      const descriptor = getOwnPropertyDescriptor(prototype, key)
      if (!descriptor || !descriptor.enumerable) continue
      if (!("value" in descriptor) || typeof descriptor.value !== "function") {
        throw new ErrorCtor("redact-secrets: inherited enumerable data")
      }
    }
  }
  if (isArray(v)) {
    for (let index = 0; index < v.length; index++) {
      if (!hasOwn(v, index)) throw new ErrorCtor("redact-secrets: sparse array")
    }
  }
  const ownDescriptors = getOwnPropertyDescriptors(v)
  const __items8 = ownKeys(ownDescriptors)
  for (let __i8 = 0; __i8 < __items8.length; __i8++) {
    const key = __items8[__i8]
    if (isArray(v) && key === "length") continue
    const descriptor = ownDescriptors[key]
    if (isArray(v) && (
      typeof key === "symbol" ||
      (!(regexpTest(/^(?:0|[1-9]\d*)$/, key) && NumberCtor(key) < 4_294_967_295) && !(key === "toJSON" && typeof descriptor.value === "function")) ||
      !("value" in descriptor)
    )) {
      throw new ErrorCtor("redact-secrets: unsupported array property")
    }
    if (!descriptor.enumerable && (
      !("value" in descriptor) || typeof descriptor.value !== "function"
    )) {
      throw new ErrorCtor("redact-secrets: non-enumerable data")
    }
  }
  let prototype = getPrototypeOf(v)
  while (prototype && prototype !== OBJECT_PROTOTYPE && prototype !== ARRAY_PROTOTYPE) {
    if (isProxy(prototype)) throw new ErrorCtor("redact-secrets: inherited accessor or Proxy prototype")
    const __items9 = ownKeys(prototype)
    for (let __i9 = 0; __i9 < __items9.length; __i9++) {
      const key = __items9[__i9]
      const descriptor = getOwnPropertyDescriptor(prototype, key)
      if (descriptor && "value" in descriptor && typeof descriptor.value !== "function") {
        throw new ErrorCtor("redact-secrets: inherited data")
      }
      if (descriptor && !("value" in descriptor)) {
        if (prototype === OBJECT_PROTOTYPE && key === "__proto__" && descriptor.get === OBJECT_PROTO_ACCESSOR?.get && descriptor.set === OBJECT_PROTO_ACCESSOR?.set) continue
        if (typeof key === "string" && stringStartsWith(key, "~effect/")) continue
        throw new ErrorCtor("redact-secrets: inherited accessor")
      }
    }
    prototype = getPrototypeOf(prototype)
  }
  const objectProtoAccessor = getOwnPropertyDescriptor(OBJECT_PROTOTYPE, "__proto__")
  if (objectProtoAccessor?.get !== OBJECT_PROTO_ACCESSOR?.get || objectProtoAccessor?.set !== OBJECT_PROTO_ACCESSOR?.set) {
    throw new ErrorCtor("redact-secrets: inherited accessor")
  }
}

const assertNoProxyPrototype = (v: object) => {
  let current: object | null = v
  while (current) {
    if (isProxy(current)) throw new ErrorCtor("redact-secrets: Proxy prototype")
    current = getPrototypeOf(current)
  }
}

const serializerFor = (v: object, allowToolAccessor = false): (() => unknown) | undefined => {
  let current: object | null = v
  while (current) {
    const descriptor = getOwnPropertyDescriptor(current, "toJSON")
    if (descriptor) {
      if (!("value" in descriptor)) {
        if (allowToolAccessor && current === v && descriptor.enumerable) return undefined
        throw new ErrorCtor("redact-secrets: toJSON accessor")
      }
      if (typeof descriptor.value === "function") {
        if (descriptor.value === BUFFER_TO_JSON && !isNativeBuffer(v)) {
          throw new ErrorCtor("redact-secrets: unsupported function or binary value")
        }
        assertNoProxyPrototype(descriptor.value)
        return descriptor.value as () => unknown
      }
      return undefined
    }
    current = getPrototypeOf(current)
  }
  return undefined
}

/** The string branch of redact(), factored out so the final verify pass applies the identical rules. */
const redactStringValue = (v: string, hits: Hits, context: RedactContext): string => {
  const dataURL = regexpExec(DATA_URL, v)
  if (dataURL) {
    const header = dataURL[0]
    const payload = stringSlice(v, header.length)
    if (hasWholeSecret(payload) || hasPrependedSecret(payload) || hasAppendedSecret(payload)) {
      throw new ErrorCtor("redact-secrets: data URL contains a secret")
    }
    if (regexpTest(BASE64_PAYLOAD, payload)) return redactString(header, hits, context) + payload
  }
  if (context.opaque) {
    if (hasWholeSecret(v) || hasPrependedSecret(v) || hasAppendedSecret(v)) {
      throw new ErrorCtor("redact-secrets: opaque field contains a secret")
    }
    if (regexpTest(BASE64_PAYLOAD, v)) return v
    return redactString(v, hits, context)
  }
  if (context.media && (hasWholeSecret(v) || hasAppendedSecret(v) || hasPrependedSecret(v))) {
    throw new ErrorCtor("redact-secrets: media contains a secret")
  }
  if (context.media && regexpTest(BASE64_BLOB, v)) return v
  return redactString(v, hits, context)
}

/** Copy-on-write deep redaction; changed objects retain their prototype. */
export const redact = (v: unknown, hits: Hits, context: RedactContext = {}, skipToJSON = false, states?: FinalState[], owner?: object, emittedKeys?: Map<object, Set<PropertyKey>>): unknown => {
  if (isProxy(context)) throw new ErrorCtor("redact-secrets: proxy context")
  // Own booleans for every context flag: an inherited getter on
  // Object.prototype for opaque/provider/media/personal/message can never
  // influence classification.
  const ownFlag = (key: string) => {
    const descriptor = getOwnPropertyDescriptor(context, key)
    return descriptor !== undefined && "value" in descriptor && descriptor.value === true
  }
  context = {
    opaque: ownFlag("opaque"),
    provider: ownFlag("provider"),
    media: ownFlag("media"),
    personal: ownFlag("personal"),
    message: ownFlag("message"),
    preserveAuth: ownFlag("preserveAuth"),
  }
  if (typeof v === "string") return redactStringValue(v, hits, context)
  // bigint is the only primitive JSON.stringify consults a prototype for
  // (BigInt.prototype.toJSON), so passing one through would let a prototype
  // hook replace the value on the wire. Reject it instead.
  if (typeof v === "bigint") throw new ErrorCtor("redact-secrets: cannot safely redact a non-plain object")
  if (v !== null && (typeof v === "object" || typeof v === "function")) assertNoProxyPrototype(v)
  if (typeof v === "function") {
    if (isProxy(v)) throw new ErrorCtor("redact-secrets: unsupported function or binary value")
    const allowed = setFrom<PropertyKey>(["length", "name", "arguments", "caller", "prototype"])
    const __items10 = ownKeys(v)
    for (let __i10 = 0; __i10 < __items10.length; __i10++) {
      const key = __items10[__i10]
      if (!setHas(allowed, key)) throw new ErrorCtor("redact-secrets: unsupported function or binary value")
      const descriptor = getOwnPropertyDescriptor(v, key)
      if (!("value" in descriptor)) {
        throw new ErrorCtor("redact-secrets: unsupported function or binary value")
      }
      if (key === "length" && (
        !numberIsSafeInteger(descriptor.value) || descriptor.value < 0 || descriptor.writable !== false || descriptor.enumerable !== false
      )) {
        throw new ErrorCtor("redact-secrets: unsupported function or binary value")
      }
    }
    if ("toJSON" in v || serializerFor(v)) {
      throw new ErrorCtor("redact-secrets: unsupported function or binary value")
    }
    return v
  }
  if (v === null || typeof v !== "object") return v
  if (isProxy(v)) throw new ErrorCtor("redact-secrets: proxy values are unsupported")
  if ((jsonIsRawJSON && jsonIsRawJSON(v)) || isBoxedPrimitive(v)) {
    throw new ErrorCtor("redact-secrets: cannot safely redact a non-plain object")
  }
  if (isBinaryValue(v)) {
    if (isSharedArrayBuffer(v)) throw new ErrorCtor("redact-secrets: unsupported function or binary value")
    for (let prototype = getPrototypeOf(v); prototype && prototype !== OBJECT_PROTOTYPE; prototype = getPrototypeOf(prototype)) {
      if (prototype !== TYPED_ARRAY_PROTOTYPE && hasOwn(prototype, "length")) {
        throw new ErrorCtor("redact-secrets: unsupported function or binary value")
      }
    }
    const serialize = serializerFor(v)
    const __items11 = ["buffer", "byteOffset", "byteLength"]
    for (let __i11 = 0; __i11 < __items11.length; __i11++) {
      const key = __items11[__i11]
      if (hasOwn(v, key)) throw new ErrorCtor("redact-secrets: unsupported function or binary value")
      for (let prototype = getPrototypeOf(v); prototype && prototype !== OBJECT_PROTOTYPE; prototype = getPrototypeOf(prototype)) {
        if (hasOwn(prototype, key) && !setHas(INTRINSIC_RANGE_GETTERS, getOwnPropertyDescriptor(prototype, key)?.get)) {
          throw new ErrorCtor("redact-secrets: unsupported function or binary value")
        }
      }
    }
    validateBinaryHooks(v)
    const binaryBuffer = (isAnyArrayBuffer(v) ? v : (isDataView(v) ? applyOptional(DATAVIEW_BUFFER, v) : applyOptional(TYPED_ARRAY_BUFFER, v))) as ArrayBuffer
    if (isSharedArrayBuffer(binaryBuffer)) throw new ErrorCtor("redact-secrets: unsupported function or binary value")
    validateBinaryHooks(binaryBuffer)
    let length = 0
    try {
      length = applyOptional(TYPED_ARRAY_LENGTH, v) ?? 0
    } catch {
      // ArrayBuffer and DataView have no indexed length.
    }
    let byteLength = 0
    try {
      byteLength = isAnyArrayBuffer(v) ? applyOptional(ARRAY_BUFFER_BYTE_LENGTH, v) ?? 0 : applyOptional(TYPED_ARRAY_BYTE_LENGTH, v) ?? 0
    } catch {
      byteLength = isDataView(v) ? applyOptional(DATAVIEW_BYTE_LENGTH, v) ?? 0 : applyOptional(ARRAY_BUFFER_BYTE_LENGTH, v) ?? 0
    }
    if (byteLength > 65536) {
      if (hasOwn(v, "length") || getOwnPropertySymbols(v).length > 0) {
        throw new ErrorCtor("redact-secrets: unsupported function or binary value")
      }
      if (isAnyArrayBuffer(v) || isDataView(v)) {
        const __items12 = ownKeys(v)
        for (let __i12 = 0; __i12 < __items12.length; __i12++) {
          const key = __items12[__i12]
          const descriptor = getOwnPropertyDescriptor(v, key)
          if (descriptor && !("value" in descriptor)) throw new ErrorCtor("redact-secrets: unsupported function or binary value")
          if (typeof key === "string" && regexpTest(/^(?:0|[1-9]\d*)$/, key)) {
            throw new ErrorCtor("redact-secrets: unsupported function or binary value")
          }
        }
      }
      if (isAnyArrayBuffer(v)) {
        if ("toJSON" in v && serialize !== BUFFER_TO_JSON) {
          throw new ErrorCtor("redact-secrets: unsupported function or binary value")
        }
        const bytes = new Uint8ArrayCtor(new Uint8ArrayCtor(binaryBuffer))
        return withLargeBinaryBaseline(applyOptional(TYPED_ARRAY_BUFFER, bytes) as ArrayBuffer)
      }
      if (arrayBufferIsView(v)) {
        const offset = (isDataView(v) ? applyOptional(DATAVIEW_BYTE_OFFSET, v) : applyOptional(TYPED_ARRAY_BYTE_OFFSET, v)) as number
        const byteLength = (isDataView(v) ? applyOptional(DATAVIEW_BYTE_LENGTH, v) : applyOptional(TYPED_ARRAY_BYTE_LENGTH, v)) as number
        const bytes = new Uint8ArrayCtor(new Uint8ArrayCtor(binaryBuffer, offset, byteLength))

        if (isNativeBuffer(v) && serialize === BUFFER_TO_JSON) return withLargeBinaryBaseline(bufferFrom(bytes))
        if ("toJSON" in v) throw new ErrorCtor("redact-secrets: unsupported function or binary value")
        if (isDataView(v)) return withLargeBinaryBaseline(new DataViewCtor(applyOptional(TYPED_ARRAY_BUFFER, bytes) as ArrayBuffer))
        let Constructor: (new (buffer: ArrayBuffer) => ArrayBufferView) | undefined
        for (let index = 0; index < TYPED_ARRAY_CONSTRUCTORS.length; index++) {
          const entry = TYPED_ARRAY_CONSTRUCTORS[index]
          if (entry[0](v)) { Constructor = entry[1]; break }
        }
        if (!Constructor) throw new ErrorCtor("redact-secrets: unsupported function or binary value")
        return withLargeBinaryBaseline(new Constructor(applyOptional(TYPED_ARRAY_BUFFER, bytes) as ArrayBuffer))
      }
      return v
    }
    const keys = ownKeys(v)
    const __items13 = keys
    for (let __i13 = 0; __i13 < __items13.length; __i13++) {
      const key = __items13[__i13]
      if (key === "toJSON") continue
      if (typeof key === "symbol" || !regexpTest(/^(?:0|[1-9]\d*)$/, key)) {
        throw new ErrorCtor("redact-secrets: unsupported function or binary value")
      }
      const descriptor = getOwnPropertyDescriptor(v, key)
      if (!("value" in descriptor)) {
        throw new ErrorCtor("redact-secrets: unsupported function or binary value")
      }
    }
    let outOfRange = false
    for (let index = 0; index < keys.length; index++) {
      const key = keys[index]
      if (key !== "toJSON" && NumberCtor(key) >= length) { outOfRange = true; break }
    }
    if (outOfRange || ("toJSON" in v && serialize !== BUFFER_TO_JSON)) {
      throw new ErrorCtor("redact-secrets: unsupported function or binary value")
    }
    return withBinaryBaseline(v)
  }
  // Brand detection via the captured toString only: instanceof would run a
  // payload-defined Symbol.hasInstance.
  let urlValue = false
  try {
    reflectApply(URL_TO_STRING, v, [])
    urlValue = true
  } catch {
    // Not a URL with the required internal slots.
  }
  if (isMap(v) || isSet(v) || urlValue) {
    throw new ErrorCtor("redact-secrets: cannot safely redact a non-plain object")
  }
  const expectedKeys = states ? setFrom(ownKeys(v)) : undefined
  const ownToJSON = getOwnPropertyDescriptor(v, "toJSON")
  const nonCallableToJSON = ownToJSON && "value" in ownToJSON && typeof ownToJSON.value !== "function"
    ? { enumerable: ownToJSON.enumerable, value: ownToJSON.value }
    : undefined
  const hadSerializer = states ? serializerFor(v) !== undefined : false
  const originalSerializer = states ? serializerFor(v) : undefined
  const originalPrototype = getPrototypeOf(v)
  const objectOwner = owner ?? v
  const record = <T>(result: T, serializedSnapshot?: { value: unknown }): T => {
    if (states && expectedKeys && result !== null && typeof result === "object") {
      const snapshot = snapshotFor(result)
      const committedNonCallable = nonCallableToJSON ? {
        enumerable: mapGet(snapshot, "toJSON")?.enumerable ?? nonCallableToJSON.enumerable,
        value: mapHas(snapshot, "toJSON") ? mapGet(snapshot, "toJSON")!.value : nonCallableToJSON.value,
      } : undefined
      appendItem(states, {
        value: result,
        expectedKeys,
        hadSerializer,
        serializer: originalSerializer,
        owner: objectOwner,
        prototype: originalPrototype,
        context,
        snapshot,
        nonCallableToJSON: committedNonCallable,
        serializedSnapshot,
        // Every field exists from creation so later assignments hit own data
        // properties, never an inherited setter.
        committedSerializer: undefined,
        committedSerializerDescriptors: undefined,
      })
    }
    return result
  }
  validateContainer(v)
  if (isArray(v) && getPrototypeOf(v) !== ARRAY_PROTOTYPE) {
    throw new ErrorCtor("redact-secrets: unsupported array prototype")
  }
  const serialize = skipToJSON ? undefined : serializerFor(v)
  if (serialize) {
    const stateIndex = states?.length
    record(v)
    const json = reflectApply(serialize, v, [])
    if (json === v) throw new ErrorCtor("redact-secrets: cannot safely redact a toJSON value")
    const serialized = redact(json, hits, isArray(v) ? { ...context, message: false } : context, skipToJSON, states, objectOwner, emittedKeys)
    if (states && stateIndex !== undefined) states[stateIndex].serializedSnapshot = { value: serialized }
    return serialized
  }
  if (isArray(v)) {
    // Snapshot every index descriptor before recursing: a serializer invoked
    // below could install an accessor mid-loop, and live reads would fire it.
    const length = v.length
    const indexDescriptors = getOwnPropertyDescriptors(v)
    const elements: { value: unknown }[] = new ArrayCtor(length)
    for (let index = 0; index < length; index++) {
      const descriptor = indexDescriptors[index]
      if (!descriptor || !("value" in descriptor)) throw new ErrorCtor("redact-secrets: array index accessor")
      defineProperty(elements, StringCtor(index), { value: { value: descriptor.value }, writable: true, enumerable: true, configurable: true })
    }
    let changed = false
    const out = new ArrayCtor(length)
    for (let index = 0; index < length; index++) {
      const y = redact(elements[index].value, hits, context, false, states, objectOwner, emittedKeys)
      if (y !== elements[index].value) changed = true
      defineProperty(out, StringCtor(index), { value: y, writable: true, enumerable: true, configurable: true })
    }
    return changed ? record(out) : record(v)
  }
  const descs = getOwnPropertyDescriptors(v) as Record<PropertyKey, PropertyDescriptor>
  const ownData = (key: string) => {
    const descriptor = descs[key]
    if (descriptor && !("value" in descriptor)) throw new ErrorCtor("redact-secrets: classification accessor")
    return descriptor?.value
  }
  const type = ownData("type")
  const provider = context.provider || type === "reasoning" || (typeof type === "string" && stringStartsWith(type, "reasoning."))
  const mediaPart = context.media ||
    (typeof type === "string" && setHas(MEDIA_TYPES, type)) ||
    typeof ownData("mime") === "string" ||
    typeof ownData("mimeType") === "string" ||
    typeof ownData("mediaType") === "string"
  const outDescs = objectCreate(null) as Record<PropertyKey, PropertyDescriptor>
  const collisionCounts = new MapCtor<string, number>()
  let changed = false
  const __items14 = ownKeys(descs)
  for (let __i14 = 0; __i14 < __items14.length; __i14++) {
    const key = __items14[__i14]
    const d = descs[key as string]
    // Read descriptor fields through own descriptors: an inherited get/value
    // on Object.prototype must not run or stand in for the accessor.
    const getter = getOwnPropertyDescriptor(d, "get")?.value as (() => unknown) | undefined
    const hasValue = hasOwn(d, "value")
    if (!hasValue && typeof getter !== "function") {
      throw new ErrorCtor("redact-secrets: accessor without a callable getter")
    }
    if (!d.enumerable) {
      outDescs[key] = d
      continue
    }
    // Provider credential fields authenticate the provider, not the model's
    // content; preserve them verbatim so provider auth keeps working.
    if (context.preserveAuth && typeof key === "string" && setHas(PROVIDER_CREDENTIAL_FIELDS, key)) {
      outDescs[key] = d
      continue
    }
    const outKey = typeof key === "string" ? redactString(key, hits, context) : key
    const opaque = context.opaque || (typeof key === "string" && provider &&
      (setHas(OPAQUE_FIELDS, key) || (type === "reasoning.encrypted" && key === "data")))
    const childContext: RedactContext = {
      opaque,
      provider: provider || key === "providerMetadata" || key === "native",
      media: context.media || (mediaPart && (key === "data" || key === "uri" || key === "media" || key === "url")),
      personal: context.personal && !(context.message && key === "metadata"),
      message: false,
      preserveAuth: context.preserveAuth,
    }
    const raw = hasValue ? getOwnPropertyDescriptor(d, "value")?.value : (() => {
      assertNoProxyPrototype(getter as () => unknown)
      return reflectApply(getter as () => unknown, v, [])
    })()
    const y = redact(raw, hits, childContext, false, states, objectOwner, emittedKeys)
    if (outKey !== key || y !== raw || typeof getter === "function") changed = true
    let outDesc = d
    if (y !== raw || typeof getter === "function") {
      const data: PropertyDescriptor = {}
      const dataKeys = ownKeys(d)
      for (let dataIndex = 0; dataIndex < dataKeys.length; dataIndex++) {
        const dataKey = dataKeys[dataIndex]
        if (dataKey === "get" || dataKey === "set") continue
        defineProperty(data, dataKey, getOwnPropertyDescriptor(d, dataKey)!)
      }
      outDesc = { ...data, value: y, writable: true }
    }
    let uniqueKey = outKey
    if (typeof outKey === "string") {
      let n = mapGet(collisionCounts, outKey) ?? 1
      while (hasOwn(outDescs, uniqueKey)) {
        n++
        uniqueKey = stringEndsWith(outKey, "]") ? `${stringSlice(outKey, 0, -1)}#${n}]` : `${outKey}#${n}`
      }
      if (uniqueKey !== outKey) mapSet(collisionCounts, outKey, n)
    }
    outDescs[uniqueKey] = outDesc
    // Only renamed keys are scrub-emitted: recording every traversed key would
    // let a serializer-added plain key pass final validation whenever the
    // serialized output happens to contain the same name.
    if (emittedKeys && uniqueKey !== key) {
      let emitted = mapGet(emittedKeys, objectOwner)
      if (!emitted) {
        emitted = new SetCtor<PropertyKey>()
        mapSet(emittedKeys, objectOwner, emitted)
      }
      setAdd(emitted, uniqueKey)
    }
  }
  return changed ? record(objectCreate(originalPrototype, outDescs)) : record(v)
}

const isRecord = (v: unknown): v is Record<string, unknown> => {
  if (v === null || typeof v !== "object" || isArray(v)) return false
  const prototype = getPrototypeOf(v)
  return prototype === OBJECT_PROTOTYPE || prototype === null
}

const syncRecord = (target: Record<string, unknown>, source: Record<string, unknown>) => {
  const targetKeys = objectKeys(target)
  for (let index = 0; index < targetKeys.length; index++) {
    if (!hasOwn(source, targetKeys[index])) delete target[targetKeys[index]]
  }
  const __items15 = objectEntries(source)
  for (let __i15 = 0; __i15 < __items15.length; __i15++) {
    const sourceEntry = __items15[__i15]
    const key = sourceEntry[0]
    const value = sourceEntry[1]
    defineProperty(target, key, { value, writable: true, enumerable: true, configurable: true })
  }
  const targetSymbols = getOwnPropertySymbols(target)
  for (let index = 0; index < targetSymbols.length; index++) {
    if (!hasOwn(source, targetSymbols[index])) delete target[targetSymbols[index]]
  }
  const __items16 = getOwnPropertySymbols(source)
  for (let __i16 = 0; __i16 < __items16.length; __i16++) {
    const key = __items16[__i16]
    defineProperty(target, key, { value: source[key], writable: true, enumerable: true, configurable: true })
  }
}

const isExpectedRedactedKey = (key: PropertyKey, expected: Set<PropertyKey>) => {
  if (setHas(expected, key)) return true
  if (typeof key !== "string") return false
  const __items17 = setItems(expected)
  for (let __i17 = 0; __i17 < __items17.length; __i17++) {
    const original = __items17[__i17]
    if (typeof original !== "string") continue
    const candidate = redactString(original, new MapCtor(), {})
    if (key === candidate) return true
  }
  return false
}
const assertNoNewKeys = (value: object, expected: Set<PropertyKey>, emitted = new SetCtor<PropertyKey>()) => {
  const __items18 = ownKeys(value)
  for (let __i18 = 0; __i18 < __items18.length; __i18++) {
    const key = __items18[__i18]
    if (!setHas(expected, key) && !setHas(emitted, key) && !isExpectedRedactedKey(key, expected)) {
      throw new ErrorCtor("redact-secrets: property added during scrub")
    }
  }
}

const assertExactKeys = (value: object, expected: Set<PropertyKey>) => {
  const __items19 = ownKeys(value)
  for (let __i19 = 0; __i19 < __items19.length; __i19++) {
    const key = __items19[__i19]
    if (!setHas(expected, key)) throw new ErrorCtor("redact-secrets: property added during scrub")
  }
  const __items20 = setItems(expected)
  for (let __i20 = 0; __i20 < __items20.length; __i20++) {
    const key = __items20[__i20]
    if (!hasOwn(value, key)) throw new ErrorCtor("redact-secrets: property removed during scrub")
  }
}

const assertNoRemovedKeys = (state: FinalState, emitted = new SetCtor<PropertyKey>()) => {
  const __items21 = setItems(state.expectedKeys)
  for (let __i21 = 0; __i21 < __items21.length; __i21++) {
    const original = __items21[__i21]
    if (hasOwn(state.value, original)) continue
    if (typeof original !== "string") throw new ErrorCtor("redact-secrets: property removed during scrub")
    const candidate = redactString(original, new MapCtor(), state.context)
    if (hasOwn(state.value, candidate)) continue
    const prefix = stringEndsWith(candidate, "]") ? `${stringSlice(candidate, 0, -1)}#` : `${candidate}#`
    let found = false
    const __items22 = setItems(emitted)
    for (let __i22 = 0; __i22 < __items22.length; __i22++) {
      const key = __items22[__i22]
      if (stringStartsWith(key, prefix) && regexpTest(/^\d+\]$/, stringSlice(key, prefix.length)) && hasOwn(state.value, key)) {
        found = true
        break
      }
    }
    if (!found) throw new ErrorCtor("redact-secrets: property removed during scrub")
  }
}

const assertFinalSpecialValue = (value: unknown) => {
  if (value === null || (typeof value !== "object" && typeof value !== "function")) return
  if ((jsonIsRawJSON && jsonIsRawJSON(value)) || isBoxedPrimitive(value)) {
    throw new ErrorCtor("redact-secrets: final non-plain object")
  }
  assertNoProxyPrototype(value)
  if (typeof value === "function") {
    if (redact(value, new MapCtor(), {}) !== value) throw new ErrorCtor("redact-secrets: final function changed")
    return
  }
  if (!isBinaryValue(value)) return
  validateBinaryHooks(value)
  const { buffer } = binaryRange(value)
  validateBinaryHooks(buffer)
  const baseline = weakMapGet(binaryBaselines, value)
  if (weakSetHas(cleanLargeBinaries, value)) {
    if (isExtensible(value) || hasOwn(value, "length") || hasOwn(value, "slice") || getOwnPropertySymbols(value).length > 0) {
      throw new ErrorCtor("redact-secrets: final binary changed")
    }
    const __items23 = ["buffer", "byteOffset", "byteLength"]
    for (let __i23 = 0; __i23 < __items23.length; __i23++) {
      const key = __items23[__i23]
      if (hasOwn(value, key)) throw new ErrorCtor("redact-secrets: final binary changed")
      for (let prototype = getPrototypeOf(value); prototype && prototype !== OBJECT_PROTOTYPE; prototype = getPrototypeOf(prototype)) {
        if (hasOwn(prototype, key) && !setHas(INTRINSIC_RANGE_GETTERS, getOwnPropertyDescriptor(prototype, key)?.get)) {
          throw new ErrorCtor("redact-secrets: final binary changed")
        }
      }
    }
    if ("toJSON" in value && serializerFor(value) !== BUFFER_TO_JSON) {
      throw new ErrorCtor("redact-secrets: final binary changed")
    }
    assertBinaryBaseline(value, baseline)
    return
  }
  if (redact(value, new MapCtor(), {}) !== value) throw new ErrorCtor("redact-secrets: final binary changed")
  assertBinaryBaseline(value, baseline)
}

const assertFinalValues = (state: FinalState) => {
  const descriptors = getOwnPropertyDescriptors(state.value)
  const __items24 = ownKeys(descriptors)
  for (let __i24 = 0; __i24 < __items24.length; __i24++) {
    const key = __items24[__i24]
    const current = descriptors[key]
    if (key === "toJSON" && state.nonCallableToJSON) {
      if (!("value" in current) || current.enumerable !== state.nonCallableToJSON.enumerable || !objectIs(current.value, state.nonCallableToJSON.value)) {
        throw new ErrorCtor("redact-secrets: final toJSON value changed")
      }
      assertFinalSpecialValue(current.value)
      continue
    }
    if (key === "toJSON" && "value" in current && current.value === state.committedSerializer) {
      assertFunctionSnapshot(current.value, state.committedSerializerDescriptors)
      assertFinalSpecialValue(current.value)
      continue
    }
    const expected = mapGet(state.snapshot, key)
    if (!expected) throw new ErrorCtor("redact-secrets: final property added")
    const descriptor = descriptors[key]
    if (descriptor.enumerable !== expected.enumerable || !("value" in descriptor) || !objectIs(descriptor.value, expected.value)) {
      throw new ErrorCtor("redact-secrets: final value changed")
    }
    assertFinalSpecialValue(descriptor.value)
  }
  const __snapshotEntries = mapEntries(state.snapshot)
  const __items25: PropertyKey[] = []
  for (let __e = 0; __e < __snapshotEntries.length; __e++) {
    defineProperty(__items25, StringCtor(__items25.length), { value: __snapshotEntries[__e][0], writable: true, enumerable: true, configurable: true })
  }
  for (let __i25 = 0; __i25 < __items25.length; __i25++) {
    const key = __items25[__i25]
    if (!hasOwn(state.value, key)) throw new ErrorCtor("redact-secrets: final property removed")
  }
}

/**
 * Final no-payload-code pass: re-apply the redaction rules to every committed
 * string (values and enumerable keys) using own data descriptors only. This
 * closes patch-and-restore attacks where a serializer swaps a String or RegExp
 * prototype method during the scrub and restores it before the prototype
 * baseline check: anything that slipped through unredacted is caught here.
 */
const verifyCommitted = (
  value: unknown,
  context: RedactContext,
  verbatimKeys = false,
  hits: Hits = new MapCtor(),
  allowedSerializers?: Map<object, Set<() => unknown>>,
): void => {
  const ownFlag = (key: string) => {
    const descriptor = getOwnPropertyDescriptor(context, key)
    return descriptor !== undefined && "value" in descriptor && descriptor.value === true
  }
  context = {
    opaque: ownFlag("opaque"),
    provider: ownFlag("provider"),
    media: ownFlag("media"),
    personal: ownFlag("personal"),
    message: ownFlag("message"),
    preserveAuth: ownFlag("preserveAuth"),
  }
  if (typeof value === "string") {
    if (redactStringValue(value, hits, context) !== value) {
      throw new ErrorCtor("redact-secrets: final string unredacted")
    }
    return
  }
  if (value === null || typeof value !== "object") return
  // No Proxy may survive into the committed graph, and no serializer other
  // than the exact original or committed callable may remain.
  assertNoProxyPrototype(value)
  if (isProxy(value)) throw new ErrorCtor("redact-secrets: final Proxy value")
  if ((jsonIsRawJSON && jsonIsRawJSON(value)) || isBoxedPrimitive(value)) {
    throw new ErrorCtor("redact-secrets: final non-plain object")
  }
  if (isMap(value) || isSet(value)) throw new ErrorCtor("redact-secrets: final non-plain object")
  if (isBinaryValue(value)) {
    validateBinaryHooks(value)
    // The byte baseline is compared in assertFinalSpecialValue; re-walking
    // every index here would be quadratic and stall large binaries.
    return
  }
  const effectiveSerializer = serializerFor(value)
  // The captured Buffer built-in toJSON is part of the native binary contract,
  // not a payload serializer; anything else must be original or committed.
  if (effectiveSerializer !== undefined && !(effectiveSerializer === BUFFER_TO_JSON && isNativeBuffer(value))) {
    const allowed = allowedSerializers ? mapGet(allowedSerializers, value) : undefined
    if (!allowed || !setHas(allowed, effectiveSerializer)) {
      throw new ErrorCtor("redact-secrets: final serializer changed")
    }
  }
  const descs = getOwnPropertyDescriptors(value) as Record<PropertyKey, PropertyDescriptor>
  const ownData = (key: string) => {
    const descriptor = descs[key]
    if (descriptor && !("value" in descriptor)) throw new ErrorCtor("redact-secrets: classification accessor")
    return descriptor?.value
  }
  const type = ownData("type")
  const provider = context.provider || type === "reasoning" || (typeof type === "string" && stringStartsWith(type, "reasoning."))
  const mediaPart = context.media ||
    (typeof type === "string" && setHas(MEDIA_TYPES, type)) ||
    typeof ownData("mime") === "string" ||
    typeof ownData("mimeType") === "string" ||
    typeof ownData("mediaType") === "string"
  const __items26 = ownKeys(descs)
  for (let __i26 = 0; __i26 < __items26.length; __i26++) {
    const key = __items26[__i26]
    if (isArray(value) && key === "length") continue
    const d = descs[key]
    if (!("value" in d)) throw new ErrorCtor("redact-secrets: final accessor")
    if (!d.enumerable) continue
    if (context.preserveAuth && typeof key === "string" && setHas(PROVIDER_CREDENTIAL_FIELDS, key)) continue
    if (!verbatimKeys && typeof key === "string" && redactString(key, hits, context) !== key) {
      throw new ErrorCtor("redact-secrets: final key unredacted")
    }
    // The committed snapshot serializer is validated separately; invoking it
    // here would run code inside the final pass, which must stay payload-free.
    if (key === "toJSON" && typeof d.value === "function") continue
    // Mirror redact(): array elements inherit the array's context unchanged,
    // and the tools root's values (definitions) inherit its context too;
    // only object children get a derived context.
    if (isArray(value) || verbatimKeys) {
      verifyCommitted(d.value, context, false, hits, allowedSerializers)
      continue
    }
    const opaque = context.opaque || (typeof key === "string" && provider &&
      (setHas(OPAQUE_FIELDS, key) || (type === "reasoning.encrypted" && key === "data")))
    const childContext: RedactContext = {
      opaque,
      provider: provider || key === "providerMetadata" || key === "native",
      media: context.media || (mediaPart && (key === "data" || key === "uri" || key === "media" || key === "url")),
      personal: context.personal && !(context.message && key === "metadata"),
      message: false,
      preserveAuth: context.preserveAuth,
    }
    verifyCommitted(d.value, childContext, false, hits, allowedSerializers)
  }
}

const replaceToJSON = (target: object, serialized: unknown, states?: FinalState[], owner = target, lookup?: (value: object) => FinalState[]) => {
  const install = (value: object, snapshot: unknown) => {
    assertNoProxyPrototype(value)
    const descriptor = getOwnPropertyDescriptor(value, "toJSON")
    const serializer = () => snapshot
    defineProperty(value, "toJSON", {
      value: serializer,
      writable: true,
      enumerable: descriptor?.enumerable ?? false,
      configurable: true,
    })
    const descriptors = functionSnapshot(serializer)
    const __items27 = lookup ? lookup(value) : (states ?? [])
    for (let __i27 = 0; __i27 < __items27.length; __i27++) {
      const state = __items27[__i27]
      if (state.value === value && state.owner === owner) {
        state.committedSerializer = serializer
        state.committedSerializerDescriptors = descriptors
      }
    }
  }
  install(target, serialized)
}

const replaceArrayContents = (target: unknown[], source: unknown[]) => {
  const originalLength = target.length
  for (let index = 0; index < source.length; index++) {
    if (!hasOwn(source, index)) continue
    const descriptor = getOwnPropertyDescriptor(target, StringCtor(index))
    defineProperty(target, StringCtor(index), {
      value: source[index],
      writable: descriptor?.writable ?? true,
      enumerable: descriptor?.enumerable ?? true,
      configurable: descriptor?.configurable ?? true,
    })
  }
  for (let index = originalLength - 1; index >= source.length; index--) delete target[index]
  const length = getOwnPropertyDescriptor(target, "length")
  defineProperty(target, "length", {
    value: source.length,
    writable: length?.writable ?? true,
    enumerable: false,
    configurable: false,
  })
}

type ContextEvent = {
  sessionID?: string
  messages?: unknown[]
  system?: unknown[]
  tools?: Record<string, unknown>
  options?: Record<string, unknown>
}

// Resolved at write time so each node --test worker process (and each bun
// test file) can point REDACT_SECRETS_LOG at its own file.
const logPath = () => {
  const configured = getOwnPropertyDescriptor(PROCESS_ENV, "REDACT_SECRETS_LOG")
  return configured && "value" in configured && typeof configured.value === "string" && configured.value.length > 0
    ? configured.value
    : pathJoin(osHomedir(), ".local/share/opencode/redact-secrets.log")
}
const LOG_FIELDS = setFrom(["registered", "warning", "error", "hits", "hook", "refused", "label"])
const LOG_HOOKS = setFrom(["context", "compaction", "generate", "title", "execute.before"])
const LOG_MESSAGES = setFrom([
  "context event has no messages array; refusing model dispatch",
  "context event shape rejected",
  "redaction failed",
  "invalid options",
  "unserializable tool input",
])
const LOG_HIT_IDS = setFrom([
  "openai-legacy-api-key",
  "session-id",
  "absolute-home-path",
  "email",
  "ssn",
])
for (let patternIndex = 0; patternIndex < PATTERN_LIST.length; patternIndex++) {
  setAdd(LOG_HIT_IDS, PATTERN_LIST[patternIndex][0])
}
const LOG_LABEL = new RegExpCtor(`^\\[(?:SECRET:(?:${setItems(LOG_HIT_IDS).join("|")})(?:#\\d+)?|PRIVATE:(?:session-id|absolute-home-path|email)(?:#\\d+)?|SSN(?:#\\d+)?)\\]$`)

export const log = (entry: Record<string, unknown>) => {
  // logging must never break a session, whatever the host has done
  try {
    // Dirty natives mean ordinary object and JSON machinery cannot be trusted:
    // emit a fixed, payload-free line rather than building a log record.
    try {
      assertNativePrototypesIntact()
    } catch {
      fsAppendFileSync(logPath(), '{"error":"redaction failed"}\n')
      return
    }
    // Null-prototype records and own-descriptor reads keep inherited getters,
    // setters, and toJSON hooks out of the log path.
    const safe = objectCreate(null) as Record<string, unknown>
    const write = (key: PropertyKey, value: unknown) => {
      defineProperty(safe, key, { value, writable: true, enumerable: true, configurable: true })
    }
    const fields = setItems(LOG_FIELDS)
    for (let fieldIndex = 0; fieldIndex < fields.length; fieldIndex++) {
      const key = fields[fieldIndex]
      const descriptor = getOwnPropertyDescriptor(entry, key)
      if (!descriptor || !("value" in descriptor)) continue
      const value = descriptor.value
      switch (key) {
        case "registered":
          if (value === "gengwg.redact-secrets") write(key, value)
          break
        case "warning":
        case "error":
          if (typeof value === "string" && setHas(LOG_MESSAGES, value)) write(key, value)
          break
        case "hook":
          if (typeof value === "string" && setHas(LOG_HOOKS, value)) write(key, value)
          break
        case "refused":
          if (value === true) write(key, true)
          break
        case "label":
          if (typeof value === "string" && regexpTest(LOG_LABEL, value)) write(key, value)
          break
        case "hits": {
          if (value === null || typeof value !== "object" || isArray(value)) break
          const counts = objectCreate(null) as Record<string, number>
          const entries = objectEntries(value)
          for (let entryIndex = 0; entryIndex < entries.length; entryIndex++) {
            const hitEntry = entries[entryIndex]
            const id = hitEntry[0]
            const count = hitEntry[1]
            if (setHas(LOG_HIT_IDS, id) && numberIsSafeInteger(count) && count >= 0) {
              defineProperty(counts, id, { value: count, writable: true, enumerable: true, configurable: true })
            }
          }
          if (objectKeys(counts).length > 0) write(key, counts)
          break
        }
      }
    }
    write("time", reflectApply(DATE_TO_ISO_STRING, new DateCtor(), []))
    fsAppendFileSync(logPath(), jsonStringify(safe) + "\n")
  } catch {
    // swallow
  }
}

const assertNoInheritedFields = (event: ContextEvent) => {
  for (let prototype = getPrototypeOf(event); prototype; prototype = getPrototypeOf(prototype)) {
    const keys = ownKeys(prototype)
    for (let keyIndex = 0; keyIndex < keys.length; keyIndex++) {
      const key = keys[keyIndex]
      if (typeof key !== "string" || hasOwn(event, key)) continue
      const descriptor = getOwnPropertyDescriptor(prototype, key)
      if (descriptor && descriptor.enumerable) throw new ErrorCtor("redact-secrets: inherited event field")
    }
  }
}
const shapeWarned = new SetCtor<string>()
const contextShapeErrors = new WeakSetCtor<object>()

export const scrub = (event: ContextEvent, kind = "context", personalIdentifiers = false) => {
  // Nested scrub() calls get their own baseline map; restore the caller's map
  // afterwards so a nested call can never overwrite the outer call's baselines.
  const previousBaselines = binaryBaselines
  binaryBaselines = new WeakMapCtor<object, BinaryBaseline>()
  try {
    assertNoProxyPrototype(event)
    if (isProxy(event)) throw new ErrorCtor("redact-secrets: proxy event")
    assertNoInheritedFields(event)
    if (serializerFor(event) !== undefined) throw new ErrorCtor("redact-secrets: event serializer unsupported")
    assertNativePrototypesIntact()
    const readField = (key: keyof ContextEvent): unknown => {
      const descriptor = getOwnPropertyDescriptor(event, key)
      if (!descriptor) {
        if (key in event) throw new ErrorCtor("redact-secrets: inherited event field")
        return undefined
      }
      if (!("value" in descriptor)) throw new ErrorCtor("redact-secrets: event field accessor")
      if (descriptor.value !== null && (typeof descriptor.value === "object" || typeof descriptor.value === "function")) {
        assertNoProxyPrototype(descriptor.value)
      }
      return descriptor.value
    }
    const messages = readField("messages")
    const system = readField("system")
    const tools = readField("tools")
    const options = readField("options")
    const sessionID = readField("sessionID")
    if (sessionID !== undefined && typeof sessionID !== "string") {
      throw new ErrorCtor("redact-secrets: sessionID must be a string")
    }
    if (messages !== undefined && !isArray(messages)) {
      throw new ErrorCtor("redact-secrets: messages must be an array")
    }
    if (kind === "context" && !isArray(messages)) {
      const session = typeof sessionID === "string" ? sessionID : "unknown"
      if (reflectApply(SET_SIZE_GET, shapeWarned, []) >= 1000) reflectApply(SET_CLEAR, shapeWarned, [])
      if (!setHas(shapeWarned, session)) {
        setAdd(shapeWarned, session)
        log({ warning: "context event has no messages array; refusing model dispatch" })
      }
      const error = new ErrorCtor("redact-secrets: context event has no messages array; refusing model dispatch")
      weakSetAdd(contextShapeErrors, error)
      throw error
    }
    if (system !== undefined && !isArray(system)) {
      throw new ErrorCtor("redact-secrets: system must be an array")
    }
    if (tools !== undefined && !isRecord(tools)) {
      throw new ErrorCtor("redact-secrets: tools must be an object")
    }
    if (options !== undefined && !isRecord(options)) {
      throw new ErrorCtor("redact-secrets: options must be an object")
    }
    const expectedEventKeys = setFrom(ownKeys(event))
    const originalEventPrototype = getPrototypeOf(event)
    const hits: Hits = new MapCtor()
    const finalStates: FinalState[] = []
    const emittedKeys = new MapCtor<object, Set<PropertyKey>>()
    const committedToolValues = new MapCtor<string, unknown>()
    const verifyTargets: { value: unknown; context: RedactContext; verbatimKeys?: boolean }[] = []
    // States are append-only; index them incrementally by value so trackFinal
    // and replaceToJSON stay linear in the total number of states.
    const finalStatesByValue = new MapCtor<object, FinalState[]>()
    let finalStatesIndexed = 0
    const statesFor = (value: object) => {
      for (; finalStatesIndexed < finalStates.length; finalStatesIndexed++) {
        const state = finalStates[finalStatesIndexed]
        const list = mapGet(finalStatesByValue, state.value)
        if (list) appendItem(list, state)
        else mapSet(finalStatesByValue, state.value, [state])
      }
      return mapGet(finalStatesByValue, value) ?? []
    }
    const trackFinal = (
      value: object,
      hadSerializer: boolean,
      serializer: (() => unknown) | undefined,
      owner: object,
      serializedSnapshot?: { value: unknown },
      originalPrototype?: object | null,
    ) => {
      let found = false
      const __items30 = statesFor(value)
      for (let __i30 = 0; __i30 < __items30.length; __i30++) {
        const state = __items30[__i30]
        if (state.owner !== owner) continue
        found = true
        state.hadSerializer = hadSerializer
        state.serializer = serializer
        state.snapshot = snapshotFor(value)
        state.serializedSnapshot = serializedSnapshot
        state.committedSerializer = hadSerializer ? serializerFor(value) : undefined
        state.committedSerializerDescriptors = hadSerializer ? functionSnapshot(state.committedSerializer as Function) : undefined
      }
      if (!found) {
        appendItem(finalStates, {
          value,
          expectedKeys: setFrom(ownKeys(value)),
          hadSerializer,
          serializer,
          owner,
          prototype: originalPrototype === undefined ? getPrototypeOf(value) : originalPrototype,
          context: {},
          snapshot: snapshotFor(value),
          nonCallableToJSON: (() => {
            const descriptor = getOwnPropertyDescriptor(value, "toJSON")
            return descriptor && "value" in descriptor && typeof descriptor.value !== "function"
              ? { enumerable: descriptor.enumerable, value: descriptor.value }
              : undefined
          })(),
          serializedSnapshot,
          committedSerializer: hadSerializer ? serializerFor(value) : undefined,
          committedSerializerDescriptors: hadSerializer ? functionSnapshot(serializerFor(value) as Function) : undefined,
        })
      }
    }
    const processArrayRoot = (arr: unknown[], messageContext: boolean) => {
      const context: RedactContext = { opaque: false, provider: false, media: false, personal: personalIdentifiers, message: messageContext }
      const root = arr as unknown[] & { toJSON?: () => unknown }
      const expectedKeys = setFrom(ownKeys(root))
      validateContainer(root)
      if (getPrototypeOf(root) !== ARRAY_PROTOTYPE) throw new ErrorCtor("redact-secrets: unsupported array prototype")
      const originalSerializer = serializerFor(root)
      const hasToJSON = originalSerializer !== undefined
      const serialized = hasToJSON ? redact(root, new MapCtor(), context, false, finalStates, root, emittedKeys) : undefined
      const out = redact(root, hits, context, true, finalStates, root, emittedKeys) as unknown[]
      assertNoProxyPrototype(root)
      if (out !== arr) replaceArrayContents(arr, out)
      if (getPrototypeOf(root) !== ARRAY_PROTOTYPE) throw new ErrorCtor("redact-secrets: prototype changed during scrub")
      validateContainer(root)
      assertNoNewKeys(root, expectedKeys, mapGet(emittedKeys, root))
      if (hasToJSON !== (serializerFor(root) !== undefined)) throw new ErrorCtor("redact-secrets: root serializer presence changed")
      if (hasToJSON && serializerFor(root) !== originalSerializer) {
        throw new ErrorCtor("redact-secrets: root serializer changed")
      }
      if (hasToJSON) replaceToJSON(root, serialized, finalStates, root, statesFor)
      trackFinal(root, hasToJSON, originalSerializer, root, hasToJSON ? { value: serialized } : undefined, ARRAY_PROTOTYPE)
      appendItem(verifyTargets, { value: root, context: { opaque: false, provider: false, media: false, personal: personalIdentifiers, message: messageContext } })
      if (hasToJSON) appendItem(verifyTargets, { value: serialized, context: { opaque: false, provider: false, media: false, personal: personalIdentifiers, message: false } })
    }
    const rootFields = ["messages", "system"] as const
    for (let fieldIndex = 0; fieldIndex < rootFields.length; fieldIndex++) {
      const field = rootFields[fieldIndex]
      const arr = field === "messages" ? messages : system
      if (!isArray(arr)) continue
      processArrayRoot(arr, field === "messages")
    }
    if (tools !== undefined) {
      if (!isRecord(tools)) throw new ErrorCtor("redact-secrets: tools must be an object")
      const toolsPrototype = getPrototypeOf(tools)
      validateContainer(tools)
      const __items32 = ownKeys(tools)
      for (let __i32 = 0; __i32 < __items32.length; __i32++) {
        const key = __items32[__i32]
        if (typeof key === "symbol") throw new ErrorCtor("redact-secrets: symbol tool names are unsupported")
      }
      const ownToJSON = getOwnPropertyDescriptor(tools, "toJSON")
      const originalToolsSerializer = ownToJSON?.enumerable ? undefined : serializerFor(tools, true)
      const hasToJSON = originalToolsSerializer !== undefined
      const serialized = hasToJSON ? redact(tools, new MapCtor(), { personal: personalIdentifiers }, false, finalStates, tools, emittedKeys) : undefined
      const setTool = (name: string, value: unknown) => {
        assertNoProxyPrototype(tools)
        const descriptor = getOwnPropertyDescriptor(tools, name)
        defineProperty(tools, name, {
          value,
          writable: descriptor?.writable ?? true,
          enumerable: descriptor?.enumerable ?? true,
          configurable: descriptor?.configurable ?? true,
        })
      }
      const definitions = getOwnPropertyDescriptors(tools)
      const __items33 = objectKeys(definitions)
      for (let __i33 = 0; __i33 < __items33.length; __i33++) {
        const name = __items33[__i33]
        const property = definitions[name]
        if (!property.enumerable) continue
        const propertyGetter = getOwnPropertyDescriptor(property, "get")?.value as (() => unknown) | undefined
        if (!hasOwn(property, "value") && typeof propertyGetter !== "function") {
          throw new ErrorCtor("redact-secrets: tool accessor without a callable getter")
        }
        if (propertyGetter) assertNoProxyPrototype(propertyGetter)
        const definition = propertyGetter ? reflectApply(propertyGetter, tools, []) : getOwnPropertyDescriptor(property, "value")?.value
        if (definition !== null && (typeof definition === "object" || typeof definition === "function")) {
          assertNoProxyPrototype(definition)
        }
        if (isRecord(definition)) {
          const expectedKeys = setFrom(ownKeys(definition))
          const definitionPrototype = getPrototypeOf(definition)
          validateContainer(definition)
          const originalDefinitionSerializer = serializerFor(definition)
          const hasDefinitionToJSON = originalDefinitionSerializer !== undefined
          const serialized = hasDefinitionToJSON ? redact(definition, new MapCtor(), { personal: personalIdentifiers }, false, finalStates, definition, emittedKeys) : undefined
          const out = redact(definition, hits, { personal: personalIdentifiers }, true, finalStates, definition, emittedKeys) as Record<string, unknown>
          if (!isRecord(out)) throw new ErrorCtor("redact-secrets: tool definition must remain an object")
          let target = definition
          if (out !== definition) {
            try {
              syncRecord(definition, out)
            } catch {
              target = out
            }
          }
          if (getPrototypeOf(definition) !== definitionPrototype) {
            throw new ErrorCtor("redact-secrets: prototype changed during scrub")
          }
          validateContainer(target)
          assertNoNewKeys(target, expectedKeys, mapGet(emittedKeys, definition))
          if (hasDefinitionToJSON !== (serializerFor(target) !== undefined)) {
            throw new ErrorCtor("redact-secrets: serializer changed during scrub")
          }
          if (hasDefinitionToJSON && serializerFor(target) !== originalDefinitionSerializer) {
            throw new ErrorCtor("redact-secrets: serializer changed during scrub")
          }
          if (hasDefinitionToJSON) {
          try {
            replaceToJSON(target, serialized, finalStates, definition, statesFor)
          } catch (error) {
            // A proxy thrown by payload code must not drive the fallback:
            // instanceof would walk its traps. Treat it as a hard failure.
            const isFrozenTypeError = (typeof error === "object" || typeof error === "function") && error !== null &&
              !isProxy(error) && getPrototypeOf(error) === TypeErrorCtor.prototype
            if (!isFrozenTypeError) throw error
            const source = isRecord(out) ? out : definition
            const descriptors = getOwnPropertyDescriptors(source)
            if (descriptors.toJSON) {
              defineProperty(descriptors.toJSON, "writable", { value: true, writable: true, enumerable: true, configurable: true })
              defineProperty(descriptors.toJSON, "configurable", { value: true, writable: true, enumerable: true, configurable: true })
            }
            target = objectCreate(getPrototypeOf(source), descriptors)
            replaceToJSON(target, serialized, finalStates, definition, statesFor)
          }
          }
          setTool(name, target)
          mapSet(committedToolValues, name, target)
          trackFinal(target, hasDefinitionToJSON, originalDefinitionSerializer, definition, hasDefinitionToJSON ? { value: serialized } : undefined, definitionPrototype)
          if (hasDefinitionToJSON) appendItem(verifyTargets, { value: serialized, context: { opaque: false, provider: false, media: false, personal: personalIdentifiers, message: false } })
          continue
        }
        if (typeof definition === "function") throw new ErrorCtor("redact-secrets: function tool definitions are unsupported")
        const out = redact(definition, hits, { personal: personalIdentifiers }, false, finalStates, definition, emittedKeys)
        const target = out === definition ? definition : out
        setTool(name, target)
        mapSet(committedToolValues, name, target)
      }
      if (!isRecord(tools)) throw new ErrorCtor("redact-secrets: tools must remain an object")
      if (getPrototypeOf(tools) !== toolsPrototype) {
        throw new ErrorCtor("redact-secrets: prototype changed during scrub")
      }
      validateContainer(tools)
      assertExactKeys(tools, setFrom(objectKeys(definitions)))
      const currentHasToJSON = getOwnPropertyDescriptor(tools, "toJSON")?.enumerable ? false : serializerFor(tools, true) !== undefined
      if (hasToJSON !== currentHasToJSON) throw new ErrorCtor("redact-secrets: serializer changed during scrub")
      if (hasToJSON && serializerFor(tools, true) !== originalToolsSerializer) throw new ErrorCtor("redact-secrets: serializer changed during scrub")
      if (hasToJSON) replaceToJSON(tools, serialized, finalStates, tools, statesFor)
      const __items34 = mapEntries(committedToolValues)
      for (let __i34 = 0; __i34 < __items34.length; __i34++) {
        const committedEntry = __items34[__i34]
        const name = committedEntry[0]
        const expected = committedEntry[1]
        const descriptor = getOwnPropertyDescriptor(tools, name)
        if (!descriptor || !("value" in descriptor) || descriptor.value !== expected) {
          throw new ErrorCtor("redact-secrets: tool definition changed during scrub")
        }
      }
      trackFinal(tools, hasToJSON, originalToolsSerializer, tools, hasToJSON ? { value: serialized } : undefined, toolsPrototype)
      appendItem(verifyTargets, { value: tools, context: { opaque: false, provider: false, media: false, personal: personalIdentifiers, message: false }, verbatimKeys: true })
      if (hasToJSON) appendItem(verifyTargets, { value: serialized, context: { opaque: false, provider: false, media: false, personal: personalIdentifiers, message: false } })
    }
    const processOptionsRoot = (options: Record<string, unknown>, preserveAuth: boolean) => {
      if (!isRecord(options)) throw new ErrorCtor("redact-secrets: options must be an object")
      const expectedKeys = setFrom(ownKeys(options))
      const optionsPrototype = getPrototypeOf(options)
      validateContainer(options)
      const originalOptionsSerializer = serializerFor(options)
      const hasToJSON = originalOptionsSerializer !== undefined
      const serialized = hasToJSON ? redact(options, new MapCtor(), { personal: personalIdentifiers, preserveAuth }, false, finalStates, options, emittedKeys) : undefined
      const out = redact(options, hits, { personal: personalIdentifiers, preserveAuth }, true, finalStates, options, emittedKeys)
      if (out !== options) {
        if (!isRecord(out)) throw new ErrorCtor("redact-secrets: options must remain an object")
        syncRecord(options, out)
      }
      if (getPrototypeOf(options) !== optionsPrototype) {
        throw new ErrorCtor("redact-secrets: prototype changed during scrub")
      }
      validateContainer(options)
      assertNoNewKeys(options, expectedKeys, mapGet(emittedKeys, options))
      if (hasToJSON !== (serializerFor(options) !== undefined)) throw new ErrorCtor("redact-secrets: serializer changed during scrub")
      if (hasToJSON && serializerFor(options) !== originalOptionsSerializer) throw new ErrorCtor("redact-secrets: options serializer changed")
      if (hasToJSON) replaceToJSON(options, serialized, finalStates, options, statesFor)
      trackFinal(options, hasToJSON, originalOptionsSerializer, options, hasToJSON ? { value: serialized } : undefined, optionsPrototype)
      appendItem(verifyTargets, { value: options, context: { opaque: false, provider: false, media: false, personal: personalIdentifiers, message: false, preserveAuth } })
      if (hasToJSON) appendItem(verifyTargets, { value: serialized, context: { opaque: false, provider: false, media: false, personal: personalIdentifiers, message: false } })
    }
    if (options !== undefined) processOptionsRoot(options, true)
    // Every other own event field is covered too: an extra field on a hook
    // event must not reach the model unredacted. Accessor and inherited fields
    // fail closed like the known fields, and every field's final value is
    // re-checked so a later toJSON cannot write a raw value back.
    const extraObjectFields: [PropertyKey, unknown][] = []
    const extraFinalValues = new MapCtor<PropertyKey, unknown>()
    const eventKeys = ownKeys(event)
    for (let keyIndex = 0; keyIndex < eventKeys.length; keyIndex++) {
      const key = eventKeys[keyIndex]
      if (key === "messages" || key === "system" || key === "tools" || key === "options" || key === "sessionID") continue
      const descriptor = getOwnPropertyDescriptor(event, key)
      if (!descriptor) {
        if (key in event) throw new ErrorCtor("redact-secrets: inherited event field")
        continue
      }
      if (!("value" in descriptor)) throw new ErrorCtor("redact-secrets: event field accessor")
      const value = descriptor.value
      if (typeof value === "bigint") throw new ErrorCtor("redact-secrets: cannot safely redact a non-plain object")
      if (value === null || typeof value !== "object") {
        if (typeof value === "function") {
          const out = redact(value, hits, { personal: personalIdentifiers }, false, finalStates, value, emittedKeys)
          if (out !== value) defineProperty(event, key, { value: out, writable: descriptor.writable ?? true, enumerable: descriptor.enumerable, configurable: descriptor.configurable ?? true })
          mapSet(extraFinalValues, key, out)
          appendItem(verifyTargets, { value: out, context: { personal: personalIdentifiers } })
          continue
        }
        if (typeof value === "string") {
          const out = redact(value, hits, { personal: personalIdentifiers }, false, finalStates, value, emittedKeys)
          if (out !== value) {
            defineProperty(event, key, { value: out, writable: descriptor.writable ?? true, enumerable: descriptor.enumerable, configurable: descriptor.configurable ?? true })
          }
          mapSet(extraFinalValues, key, out)
          appendItem(verifyTargets, { value: out, context: { personal: personalIdentifiers } })
        } else {
          mapSet(extraFinalValues, key, value)
        }
        continue
      }
      if (isArray(value)) {
        appendItem(extraObjectFields, [key, value])
        processArrayRoot(value, false)
        mapSet(extraFinalValues, key, getOwnPropertyDescriptor(event, key)?.value)
      } else if (isRecord(value)) {
        appendItem(extraObjectFields, [key, value])
        processOptionsRoot(value, false)
        mapSet(extraFinalValues, key, getOwnPropertyDescriptor(event, key)?.value)
      } else {
        // Non-plain objects are replaced by their redacted copy, never left
        // on the event with the original secret in place.
        const out = redact(value, hits, { personal: personalIdentifiers }, false, finalStates, value, emittedKeys)
        defineProperty(event, key, { value: out, writable: descriptor.writable ?? true, enumerable: descriptor.enumerable, configurable: descriptor.configurable ?? true })
        mapSet(extraFinalValues, key, out)
        appendItem(verifyTargets, { value: out, context: { personal: personalIdentifiers } })
      }
    }
    const fieldChecks: (readonly [PropertyKey, unknown])[] = [["messages", messages], ["system", system], ["tools", tools], ["options", options], ["sessionID", sessionID]]
    for (let extraIndex = 0; extraIndex < extraObjectFields.length; extraIndex++) {
      appendItem(fieldChecks, extraObjectFields[extraIndex])
    }
    for (let fieldIndex = 0; fieldIndex < fieldChecks.length; fieldIndex++) {
      const fieldCheck = fieldChecks[fieldIndex]
      const key = fieldCheck[0]
      const initial = fieldCheck[1]
      const descriptor = getOwnPropertyDescriptor(event, key)
      if ((descriptor && !("value" in descriptor)) || descriptor?.value !== initial) {
        throw new ErrorCtor("redact-secrets: event field changed during scrub")
      }
    }
    if (reflectApply(MAP_SIZE_GET, hits, [])) {
      const hitCounts = objectCreate(null) as Record<string, unknown>
      const hitEntries = mapEntries(hits)
      for (let hitIndex = 0; hitIndex < hitEntries.length; hitIndex++) {
        defineProperty(hitCounts, hitEntries[hitIndex][0] as string, { value: hitEntries[hitIndex][1], writable: true, enumerable: true, configurable: true })
      }
      log({ hook: kind, hits: hitCounts })
    }
    const committedByValue = new MapCtor<object, FinalState>()
    const __items35 = finalStates
    for (let __i35 = 0; __i35 < __items35.length; __i35++) {
      const state = __items35[__i35]
      if (state.committedSerializer !== undefined) mapSet(committedByValue, state.value, state)
    }
    // A serializer may have polluted a native prototype mid-scrub; re-check
    // before trusting any final state. No inherited accessor can have fired:
    // every value read above goes through own data descriptors.
    assertNativePrototypesIntact()
    const __items36 = finalStates
    for (let __i36 = 0; __i36 < __items36.length; __i36++) {
      const state = __items36[__i36]
      assertNoProxyPrototype(state.value)
      if (state.hadSerializer && state.committedSerializer === undefined) {
        const shared = mapGet(committedByValue, state.value)
        if (shared) {
          state.committedSerializer = shared.committedSerializer
          state.committedSerializerDescriptors = shared.committedSerializerDescriptors
        } else {
          const current = serializerFor(state.value)
          if (current !== undefined && current !== state.serializer) throw new ErrorCtor("redact-secrets: intermediate serializer changed")
          continue
        }
      }
      validateContainer(state.value)
      if (getPrototypeOf(state.value) !== state.prototype) {
        throw new ErrorCtor("redact-secrets: prototype changed during scrub")
      }
      if (state.value === tools) {
        assertExactKeys(state.value, state.expectedKeys)
      } else {
        assertNoNewKeys(state.value, state.expectedKeys, mapGet(emittedKeys, state.owner))
        assertNoRemovedKeys(state, mapGet(emittedKeys, state.owner))
      }
      assertFinalValues(state)
      if (state.serializedSnapshot) assertFinalSpecialValue(state.serializedSnapshot.value)
      const serializer = serializerFor(state.value)
      if ((serializer !== undefined) !== state.hadSerializer) {
        throw new ErrorCtor("redact-secrets: final serializer presence changed")
      }
      if (state.hadSerializer && serializer !== state.committedSerializer) {
        throw new ErrorCtor("redact-secrets: final serializer changed")
      }
    }
    // Serializers allowed to remain in the committed graph: each object's own
    // original callable and the exact committed snapshot installed for it.
    const allowedSerializers = new MapCtor<object, Set<() => unknown>>()
    for (let stateIndex = 0; stateIndex < finalStates.length; stateIndex++) {
      const state = finalStates[stateIndex]
      let allowed = mapGet(allowedSerializers, state.value)
      if (!allowed) {
        allowed = new SetCtor<() => unknown>()
        mapSet(allowedSerializers, state.value, allowed)
      }
      if (state.committedSerializer) setAdd(allowed, state.committedSerializer)
      else if (state.serializer) setAdd(allowed, state.serializer)
    }
    // Final no-payload-code pass: re-verify every committed root once (the
    // root walks reach every committed descendant, so per-state re-walks
    // would be quadratic in depth).
    for (let targetIndex = 0; targetIndex < verifyTargets.length; targetIndex++) {
      const target = verifyTargets[targetIndex]
      verifyCommitted(target.value, target.context, target.verbatimKeys ?? false, new MapCtor(), allowedSerializers)
    }
    for (let fieldIndex = 0; fieldIndex < fieldChecks.length; fieldIndex++) {
      const fieldCheck = fieldChecks[fieldIndex]
      const key = fieldCheck[0]
      const initial = fieldCheck[1]
      const descriptor = getOwnPropertyDescriptor(event, key)
      if ((descriptor && !("value" in descriptor)) || descriptor?.value !== initial) {
        throw new ErrorCtor("redact-secrets: event field changed during scrub")
      }
    }
    assertExactKeys(event, expectedEventKeys)
    assertNoInheritedFields(event)
    if (getPrototypeOf(event) !== originalEventPrototype) {
      throw new ErrorCtor("redact-secrets: prototype changed during scrub")
    }
    const finalValueEntries = mapEntries(extraFinalValues)
    for (let valueIndex = 0; valueIndex < finalValueEntries.length; valueIndex++) {
      const entry = finalValueEntries[valueIndex]
      const key = entry[0]
      const finalValue = entry[1]
      const descriptor = getOwnPropertyDescriptor(event, key)
      if (!descriptor || !("value" in descriptor) || !objectIs(descriptor.value, finalValue)) {
        throw new ErrorCtor("redact-secrets: event field changed during scrub")
      }
    }
    assertNativePrototypesIntact()
  } catch (err) {
    if (weakSetHas(contextShapeErrors, err)) {
      log({ error: "context event shape rejected" })
      throw err
    }
    log({ error: "redaction failed" })
    throw new ErrorCtor("redact-secrets: redaction failed; refusing model dispatch")
  } finally {
    binaryBaselines = previousBaselines
  }
}
