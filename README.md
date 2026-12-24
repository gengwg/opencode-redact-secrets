# opencode-redact-secrets

A dependency-free OpenCode 2.x plugin that redacts secret-shaped strings before model dispatch. An optional profile also redacts structural personal identifiers from other agents' messages.

**Scope:** model inputs only, at this plugin's session-hook point. Content added **after** that point — by other plugins' `context` hooks or by OpenCode's later `model.request` stage (headers, raw body/query overlays) — is outside this plugin's coverage. Load this plugin **last** so its scrub sees the final context. This plugin does **not** redact assistant output, does not modify stored transcripts, and does not detect arbitrary PII. The separate upstream output-hook request is [anomalyco/opencode#53019](https://github.com/anomalyco/opencode/issues/53019).

## Requirements

- OpenCode 2.x (verified against 2.3.0)
- Node.js 24+ for the test and packaging commands; the plugin loads directly as TypeScript inside OpenCode's runtime. Installing with an older Node prints an engine warning; the plugin itself runs inside OpenCode's runtime, not the system Node. `prepublishOnly` runs the test suite by default at publish time from the source checkout; pnpm drops it from the packed manifest.
- No runtime dependencies, accounts, network service, or model calls required by the plugin itself

## Install

From a package tarball (built from a source checkout with `pnpm pack`), unpack into a project-local plugin directory:

```sh
mkdir -p .opencode/plugins/opencode-redact-secrets
tar -xzf gengwg-opencode-redact-secrets-0.1.0.tgz \
  -C .opencode/plugins/opencode-redact-secrets --strip-components=1
```

Reference it in `opencode.json(c)` as `"plugins": ["./.opencode/plugins/opencode-redact-secrets"]`.

After an npm release:

```sh
opencode plugin add @gengwg/opencode-redact-secrets
```

Verify installation:

```sh
opencode plugin list
```

`gengwg.redact-secrets` should appear in the plugin list.

## Default behavior: secret redaction

The default profile recursively redacts every own event field except the session identifier — messages, system instructions, tool definitions, request options, and any extra fields a hook event carries — before `context`, `compaction`, `generate`, and `title` requests. Tool names are preserved verbatim while their definitions are scrubbed. It preserves stored messages, provider/reasoning opaque fields, and media bytes. Existing tool and object identities are preserved where OpenCode requires them. Base64 payloads are not decoded or recursively scanned, and binary attachment bytes are not inspected. Binaries over 64 KiB are cloned into clean, non-extensible byte copies that preserve the JSON shape of the native view used at scrub time, so custom properties and later metadata or serializers cannot survive, while custom `length`, range, symbol, and `toJSON` descriptors are rejected. SharedArrayBuffer values are rejected rather than cloned. Ordinary named extra data and accessor properties on large typed arrays are discarded without invocation. Data-URL headers are redacted separately from payload bytes. Valid data-URL media is preserved in any string field, while data URLs, opaque fields, or media with a recognized prepended or appended secret fail closed instead of being rewritten. Nested `toJSON` values are replaced by their scrubbed serialized form. The secret profile also recognizes the SSN-shaped `ddd-dd-dddd` pattern as a sensitive identifier.

Provider credential fields in `options` — `apiKey`, `api_key`, `apikey`, `api-key`, `authorization`, `Authorization`, `x-api-key`, `X-Api-Key`, `x-goog-api-key`, `X-Goog-Api-Key`, `openaiApiKey`, `anthropicApiKey` — are preserved verbatim, because they authenticate the provider rather than form part of the model's content. Redacting them would break provider auth.

### Which secrets are covered

Covered classes: private-key blocks, JWTs, AWS access key IDs (`AKIA`/`ASIA`/`ABIA`/`ACCA`/`A3T`), GitHub fine-grained PATs and `gh[pousr]_` tokens, GitLab `glpat-` tokens, Anthropic API/OAuth keys, OpenRouter keys, OpenAI keys, Google API keys and OAuth client secrets, Stripe secret keys, Slack webhook URLs and tokens, npm tokens, SendGrid keys, Hugging Face tokens, Databricks tokens, Atlassian tokens, Doppler tokens, Linear keys, Shopify tokens, Telegram bot tokens, age secret keys, Bitcoin extended private keys and WIF, Ethereum private keys, PyPI upload tokens, DigitalOcean tokens, and the SSN-shaped `ddd-dd-dddd` pattern.

Named gaps, by design: AWS **secret access key values** (the `AKIA` access key ID is covered, but the 40-character secret value has no distinctive pattern), connection strings with embedded passwords (for example `postgres://user:pass@host`), generic `Bearer` tokens, and `password=` assignments. These are not distinctive enough to detect without unacceptable false positives. If you need them covered, add a provider-specific gateway rule rather than relying on this plugin.

An unterminated private-key `END` line with no `BEGIN` redacts everything in the string up to that line (deliberate over-redaction for a truncated key block). In the same way, a `BEGIN` line with no `END`, even one quoted in documentation, redacts everything after it.

If the model sees a placeholder, any tool call containing it is refused. This prevents a placeholder from being written over, or sent in place of, a real value the model never saw.

## Optional personal-identifier profile

Enable this profile only when you want other agents' structural identifiers hidden from the model:

```jsonc
{
  "plugins": [
    {
      "package": "@gengwg/opencode-redact-secrets",
      "options": { "personalIdentifiers": true }
    }
  ]
}
```

`personalIdentifiers` defaults to `false` and must be a boolean when provided. Unknown option keys, `null`, arrays, and other non-object options are also refused: invalid options install dispatch-refusing hooks so OpenCode cannot continue unprotected.

When enabled, individual strings carrying the `[agent message` envelope marker are checked for:

- OpenCode session IDs such as `ses_abc12345`
- absolute home paths such as `/home/alice/project` and `/Users/alice/project`
- email addresses such as `alice@example.test`

These values become `[PRIVATE:<class>]` placeholders. Human-originated per-item disclosures without that marker are not changed by this profile. OpenCode's own system prompt is not marker-enveloped either, so identifiers the host itself includes — such as your home path — are still sent.

Coverage is deliberately narrow: names, addresses, personal circumstances, and arbitrary PII are **not** generally detected. Other agent formats without the envelope marker are outside deterministic coverage.

## Failure behavior

- Unexpected `context` shapes and redaction errors fail closed instead of sending partially scrubbed requests. A refusal repeats while the offending part remains in history; remove that part or start a new session.
- Invalid option values install dispatch-refusing hooks so OpenCode cannot continue unprotected.
- If OpenCode rejects a hook registration, setup throws; whether the host continues without that hook is outside the plugin's control.
- bigint primitive values fail closed. (BigInt64Array and BigUint64Array attachments are accepted as opaque bytes, but OpenCode's own JSON serialization cannot represent them either.)
- The own descriptors of the Object, Array, String, Number, Boolean, Symbol, BigInt, RegExp, Function, Map, Set, WeakMap, and WeakSet prototypes (and the iterator prototypes) are compared against module-initialization baselines, as are the TypedArray/ArrayBuffer/DataView/Buffer prototypes and the Buffer, URL, TypeError, Uint8Array, and %TypedArray% constructors. A later change to one of them — including a legitimate polyfill loaded after this plugin or a dependency tuning `Buffer.poolSize` — makes every dispatch and tool call refuse while the change is in place. If a change also raised `Array.prototype.length`, deleting the added index is not enough: the length must be restored too, or the process restarted.
- A final pass that runs no payload code re-verifies every committed string against the redaction rules, so a native-method swap that is restored before the check boundaries is still caught.
- String redaction runs to a fixpoint so tokens hidden behind a glued neighbour are caught in the same call; a chain that still moves after sixteen passes is treated as adversarial and fails closed.
- Any tool call containing a placeholder is refused.
- Logging failures never break a session.
- Logs contain only timestamps, plugin registration, hook names, class names, hit counts, and fixed refusal classes—never session IDs, matched values, paths, tool names, or payloads. The default log is `~/.local/share/opencode/redact-secrets.log`; set `REDACT_SECRETS_LOG` to override it.

## What this plugin does not do

- No assistant-output redaction or rejection
- No arbitrary PII detection or guarantee of complete privacy
- No provider-specific HTTP/WebSocket stream rewriting
- No stored-transcript or canonical user-message mutation
- No telemetry, remote calls, production deployment, or credentials required for redaction
- Detection is pattern-based: a secret glued directly to preceding letters, digits, or underscores (for example `x` immediately before a token, with no space or delimiter) may not match the anchored patterns; unanchored shapes such as JWTs and GitLab tokens are still caught
- Base64 payloads are not decoded: a token embedded in the middle of a data-URL or opaque-field base64 payload is not detected; only whole-payload secrets and secrets prepended or appended at the payload edges are

## Development

```sh
pnpm install --frozen-lockfile
pnpm test
pnpm pack --dry-run
pnpm run test:e2e
```

The test suite runs from a source checkout. The packed tarball ships only runtime files (`src/`, README, SECURITY, LICENSE), so the `test`, `test:e2e`, and `pack:check` scripts that remain in the packed `package.json` do not resolve inside an installed copy. `prepublishOnly` runs the test suite by default at publish time from the source checkout; pnpm drops it from the packed manifest.

The E2E harness creates a disposable `HOME` under the package's `tmp/`, installs the packed plugin with the real OpenCode CLI, verifies registration, and checks both profiles through synthetic requests plus a real `read` tool call that the guard must refuse. It also proves invalid options refuse dispatch with the plugin's logged cause and zero chat/completions requests. It makes model requests only to a loopback OpenAI-compatible stub and never contacts an external model or production service. Set `OPENCODE_COMMAND` to override the CLI command used by the harness.

## Exports

The package's default export is the plugin object (`id` and `setup`). It also exports these helpers, primarily for the hooks' own use and for testing:

- `PATTERNS`: a frozen informational list of `[id, RegExp]` pairs (without the global flag, so they remain callable). The redaction engine iterates a private list, so mutating this export cannot weaken redaction.
- `redact(value, hits, context?)`: recursive copy-on-write redaction of one value. `hits` is a `Map<string, number>` used for hit counts, not optional. The remaining parameters are internal to the plugin's validation pipeline and should be left at their defaults.
- `scrub(event, kind?, personalIdentifiers?)`: the session-hook behavior (`kind` defaults to `"context"`; other kinds are `"compaction"`, `"generate"`, and `"title"`).
- `guard(event)`: the tool-call placeholder guard.
- `log(entry)`: the allowlisted logger used by the plugin.

These helpers throw on any value they cannot safely handle; that is intentional fail-closed behavior, not a usage error to catch and ignore.

## Security

Read [SECURITY.md](SECURITY.md) for private reporting instructions and the complete response limitations.

## License

First-party code and documentation are available under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE), a source-available license. Third-party components retain their own licenses. Earlier versions released under MIT remain under MIT.
