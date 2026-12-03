import { Buffer } from "node:buffer"
import { types as utilTypes } from "node:util"
import { appendFileSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"

// Captured at module initialization: the real process.env object (accessors on
// it are not supported by either runtime, so payload code cannot plant a getter
// here) and the fs/path/os functions, which Node can re-point after
// syncBuiltinESMExports. Later replacement of process.env, globalThis.process,
// or the builtin module objects therefore cannot affect the log path or writes.
export const PROCESS_ENV = process.env
export const fsAppendFileSync = appendFileSync
export const pathJoin = join
export const osHomedir = homedir
export const ErrorCtor = Error
export const RegExpCtor = RegExp
export const OBJECT_PROTOTYPE = Object.prototype
export const ARRAY_PROTOTYPE = Array.prototype
export const ArrayBufferCtor = ArrayBuffer
export const MAP_SIZE_GET = Object.getOwnPropertyDescriptor(Map.prototype, "size")?.get
export const SET_SIZE_GET = Object.getOwnPropertyDescriptor(Set.prototype, "size")?.get
export const SET_CLEAR = Set.prototype.clear

// Captured at module initialization: every standalone built-in this plugin
// calls while scrubbing. A payload serializer can replace these functions on
// their namespace objects mid-scrub (`process.getBuiltinModule` reaches util
// without an import), and a live lookup would then corrupt the validation
// machinery itself. Only the captured references below are ever called.
// Instance methods are covered separately: the native prototype baselines in
// redact.ts detect mid-session swaps at check boundaries, and the final
// verify pass re-scans committed strings with restored engines. Module-init
// derivations (pattern tables, prototype baselines) are safe from mid-scrub
// replacement because payload serializers can only run after every module
// has been evaluated.

export const {
  getPrototypeOf,
  getOwnPropertyDescriptor,
  getOwnPropertyDescriptors,
  getOwnPropertySymbols,
  hasOwn,
  defineProperty,
  preventExtensions,
  isExtensible,
} = Object
export const objectKeys = Object.keys
export const objectEntries = Object.entries
export const objectCreate = Object.create
export const objectIs = Object.is
export const { ownKeys, apply: reflectApply } = Reflect
export const { isArray } = Array
export const { stringify: jsonStringify } = JSON
// rawJSON and boxed primitives serialize through hooks the scrub cannot see:
// rawJSON writes escaped text verbatim, and Number/String/Boolean wrappers run
// valueOf/Symbol.toPrimitive during JSON.stringify. Both must be rejected.
export const jsonIsRawJSON = typeof JSON.isRawJSON === "function" ? JSON.isRawJSON : undefined
export const isBoxedPrimitive = utilTypes.isBoxedPrimitive
export const { isView: arrayBufferIsView } = ArrayBuffer
export const { isBuffer, from: bufferFrom } = Buffer
export const { isSafeInteger: numberIsSafeInteger } = Number
export const {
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
} = utilTypes
export const isFloat16Array = typeof utilTypes.isFloat16Array === "function" ? utilTypes.isFloat16Array : undefined
export const MapCtor = Map
export const SetCtor = Set
export const WeakMapCtor = WeakMap
export const WeakSetCtor = WeakSet
export const ArrayCtor = Array
export const NumberCtor = Number
export const StringCtor = String
export const DateCtor = Date
export const DATE_TO_ISO_STRING = Date.prototype.toISOString
export const URL_TO_STRING = URL.prototype.toString
export const URLCtor = URL
export const TypeErrorCtor = TypeError
export const Uint8ArrayCtor = Uint8Array
export const DataViewCtor = DataView

// Instance methods used at runtime, invoked only via Reflect.apply so a
// swapped prototype method or an own `call` shadow can never run payload code
// or hand private objects (regexes, internal Maps) to a payload.
export const STRING_REPLACE = String.prototype.replace
export const STRING_REPLACE_ALL = String.prototype.replaceAll
export const STRING_MATCH = String.prototype.match
export const STRING_INCLUDES = String.prototype.includes
export const STRING_STARTS_WITH = String.prototype.startsWith
export const STRING_ENDS_WITH = String.prototype.endsWith
export const STRING_SLICE = String.prototype.slice
export const STRING_CHAR_CODE_AT = String.prototype.charCodeAt
export const STRING_LAST_INDEX_OF = String.prototype.lastIndexOf
export const STRING_TO_UPPER_CASE = String.prototype.toUpperCase
export const REGEXP_TEST = RegExp.prototype.test
export const REGEXP_EXEC = RegExp.prototype.exec
export const MAP_GET = Map.prototype.get
export const MAP_SET = Map.prototype.set
export const MAP_HAS = Map.prototype.has
export const MAP_FOR_EACH = Map.prototype.forEach
export const SET_HAS = Set.prototype.has
export const SET_ADD = Set.prototype.add
export const SET_FOR_EACH = Set.prototype.forEach
export const WEAK_MAP_GET = WeakMap.prototype.get
export const WEAK_MAP_SET = WeakMap.prototype.set
export const WEAK_MAP_HAS = WeakMap.prototype.has
export const WEAK_SET_ADD = WeakSet.prototype.add
export const WEAK_SET_HAS = WeakSet.prototype.has

/**
 * Global replacement via the captured RegExp.prototype.exec only. Native
 * String.prototype.replace consults RegExp[Symbol.replace], which a payload
 * can swap to corrupt output or poison private regexes; this loop never
 * consults any replace/match hook and never hands a regex to payload code.
 */
export const replaceGlobal = (s: string, re: RegExp, replacement: () => string): string => {
  re.lastIndex = 0
  let out = ""
  let cursor = 0
  for (;;) {
    const match = reflectApply(REGEXP_EXEC, re, [s]) as RegExpExecArray | null
    if (!match) break
    out += (reflectApply(STRING_SLICE, s, [cursor, match.index]) as string) + replacement()
    cursor = match.index + match[0].length
    if (match[0].length === 0) re.lastIndex++
  }
  return out + (reflectApply(STRING_SLICE, s, [cursor]) as string)
}
