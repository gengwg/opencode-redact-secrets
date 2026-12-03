import { reflectApply, STRING_INCLUDES, MAP_GET, MAP_SET, replaceGlobal, preventExtensions } from "./intrinsics.ts"

const SESSION_ID = preventExtensions(/\bses_[A-Za-z0-9]{8,}\b/g)
const ABSOLUTE_HOME = preventExtensions(/(?<!\w)(?:\/var)?\/(?:home|Users)\/[^\s"'}\]),;]+(?:\/[^\s"'}\]),;]+)*/g)
const EMAIL = preventExtensions(/\b[A-Z0-9._%+-]{1,64}@[A-Z0-9.-]{1,253}\.[A-Z]{2,63}\b/gi)

type Hits = Map<string, number>

/** Redact only the structural personal classes covered by the public contract. */
export const redactPersonalIdentifiers = (text: string, hits: Hits): string => {
  const sub = (id: string) => () => {
    reflectApply(MAP_SET, hits, [id, (reflectApply(MAP_GET, hits, [id]) as number | undefined ?? 0) + 1])
    return `[PRIVATE:${id}]`
  }
  const out = replaceGlobal(
    replaceGlobal(text, SESSION_ID, sub("session-id")),
    ABSOLUTE_HOME,
    sub("absolute-home-path"),
  )
  return reflectApply(STRING_INCLUDES, out, ["@"])
    ? replaceGlobal(out, EMAIL, sub("email"))
    : out
}
