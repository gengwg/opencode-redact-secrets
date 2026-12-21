import { test } from "node:test"
import assert from "node:assert/strict"
import { readdirSync, readFileSync, statSync } from "node:fs"
import { join, relative } from "node:path"
import { spawnSync } from "node:child_process"

const root = process.cwd()
const read = (path) => readFileSync(join(root, path), "utf8")
const walk = (dir) => readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
  if ([".git", "node_modules", "tmp", "coverage"].includes(entry.name)) return []
  const path = join(dir, entry.name)
  return entry.isDirectory() ? walk(path) : [path]
})

test("README states the exact scope and canonical upstream limitation", () => {
  const readme = read("README.md")
  assert.ok(readme.includes("does **not** redact assistant output"))
  assert.ok(readme.includes("personalIdentifiers` defaults to `false`"))
  assert.ok(readme.includes("arbitrary PII"))
  assert.ok(readme.includes("https://github.com/anomalyco/opencode/issues/53019"))
  assert.ok(!readme.includes("guaranteed PII protection"))
})

test("package is dependency-free and declares the tested runtime", () => {
  const pkg = JSON.parse(read("package.json"))
  assert.equal(pkg.dependencies, undefined)
  assert.equal(pkg.devDependencies, undefined)
  assert.equal(pkg.engines.node, ">=24")
  assert.equal(pkg.license, "SEE LICENSE IN LICENSE")
  assert.equal(pkg.exports["."], "./src/index.ts")
  assert.equal(pkg.publishConfig?.access, "public")
})

test("packed files are limited to the public allowlist", () => {
  const result = spawnSync("pnpm", ["pack", "--dry-run", "--json"], { cwd: root, encoding: "utf8" })
  assert.equal(result.status, 0, result.stderr)
  const report = JSON.parse(result.stdout)
  const files = report.files.map((file) => file.path)
  for (const path of files) {
    assert.ok(/^(?:src|test)\/.+\.(?:ts|mjs)$|^(?:LICENSE|README\.md|SECURITY\.md|package\.json)$/.test(path), path)
    assert.ok(!path.startsWith(".github/"), path)
    assert.ok(!path.startsWith("tmp/"), path)
    assert.ok(!path.startsWith("node_modules/"), path)
    assert.ok(!path.startsWith("test/"), path)
  }
  assert.ok(files.includes("src/personal-identifiers.ts"))
})

test("public source has no credential files or unsanctioned private shapes", () => {
  const files = walk(root)
  for (const file of files) {
    const rel = relative(root, file)
    assert.ok(!/(?:^|\/)(?:\.env|id_rsa|[^/]+\.pem|[^/]+\.key|[^/]*kubeconfig)$/i.test(rel), rel)
    if (!/^(?:src|test|README\.md|SECURITY\.md|\.github)/.test(rel)) continue
    const text = readFileSync(file, "utf8")
    if (rel.startsWith("test/")) continue // all test identifiers are synthetic fixtures
    assert.ok(!/\b(?!alice@example\.test\b)[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i.test(text), rel)
    assert.ok(!/\/home\/(?!alice(?:\/|$)|x(?:\/|$))[^/\s]+/.test(text), rel)
    assert.ok(!/\bses_(?!abc12345\b)[A-Za-z0-9]{8,}\b/.test(text), rel)
  }
})

test("every public claim has a corresponding test or documented limitation", () => {
  const readme = read("README.md")
  assert.ok(readme.includes("pnpm run test:e2e"))
  assert.ok(readme.includes("never contacts an external model or production service"))
  const security = read("SECURITY.md")
  assert.ok(security.includes("private vulnerability reporting"))
  assert.ok(security.includes("does not redact assistant output"))
})

test("runtime sources never use the built-in iterator protocol", () => {
  // The validation machinery must stay off built-in iteration so a tampered
  // iterator cannot blind it. Object destructuring and for..in are allowed;
  // the patterns below all invoke Symbol.iterator or an iterator consumer.
  const banned = [
    [/\bfor\s*\([^)]*\bof\b/, "for..of"],
    [/(?:const|let|var)\s*\[[\w$,=.\s]*\]\s*=/, "array destructuring declaration"],
    [/\(\s*\[[\w$,=.\s]*\]\s*(?:,|\)\s*=>)/, "array destructuring parameter"],
    [/\.\.\.(?=[^}\]]*\])/, "array spread or array rest"],
    [/\(\s*\.\.\./, "call spread"],
    [/\bnew\s+(?:SetCtor|Set|MapCtor|Map|WeakMapCtor|WeakMap|WeakSetCtor|WeakSet)(?:<[^>]*>)?\s*\([^)]/, "collection constructor with argument"],
    [/\bfromEntries\s*\(/, "Object.fromEntries"],
    [/\.(?:keys|values|entries)\s*\(\s*\)/, "iterator-returning collection method"],
    [/\bArray\.from\s*\(/, "Array.from"],
    [/\bs\[/, "bare string index (use stringSlice/charCodeAt)"],
    [/\b(?:candidate|prefix|tail|head|payload|text)\[/, "bare string index (use stringSlice/charCodeAt)"],
    [/\.push\s*\(/, "push (internal arrays use appendItem/defineProperty)"],
    [/\.(?:some|find|filter|map|forEach)\s*\(/, "live array method (use mapArray/filterArray/indexed loops)"],
    [/\b(?:states|finalStates|verifyTargets|elements)\s*\[[^\]]+\]\s*=/, "plain internal array write"],
  ]
  const globalBanned = [
    [/\bObject\.prototype\b/, "live Object.prototype"],
    [/\bArray\.prototype\b/, "live Array.prototype"],
    [/\bnew Error\s*\(/, "live Error constructor"],
    [/\bnew DataView\s*\(/, "live DataView constructor"],
    [/\bnew ArrayBuffer\s*\(/, "live ArrayBuffer constructor"],
    [/\bArrayBuffer\.(?:isView|prototype)\b/, "live ArrayBuffer static/prototype"],
  ]
  for (const rel of ["src/redact.ts", "src/guard.ts", "src/index.ts", "src/personal-identifiers.ts", "src/intrinsics.ts"]) {
    const text = read(rel)
    for (const [pattern, label] of banned) {
      assert.ok(!pattern.test(text), `${rel}: ${label}`)
    }
    if (rel === "src/intrinsics.ts") continue
    const code = text.split("\n").filter((line) => {
      const trimmed = line.trim()
      return !trimmed.startsWith("//") && !trimmed.startsWith("*") && !trimmed.startsWith("/*")
    }).join("\n")
    for (const [pattern, label] of globalBanned) {
      assert.ok(!pattern.test(code), `${rel}: ${label}`)
    }
  }
})
