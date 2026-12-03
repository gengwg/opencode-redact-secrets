# Security policy

## Supported versions

The latest published minor release is supported with fixes; see `package.json` for the current version.

## Private vulnerability reporting

Report suspected vulnerabilities through the repository's **private vulnerability reporting** page:

https://github.com/gengwg/opencode-redact-secrets/security/advisories/new

Do not include real secrets, credentials, personal information, customer data, private infrastructure details, or identifying session/path values in a public issue. Use synthetic reproduction fixtures only.

## Response limitations

This plugin redacts model inputs before dispatch, at its session-hook point. Content added after that point — by other plugins' `context` hooks or by OpenCode's later `model.request` stage (headers, raw body/query overlays) — is outside its coverage; load it last. It does not redact assistant output, stored transcripts, canonical user messages, or arbitrary PII. The optional personal profile covers only session IDs, absolute home paths, and email addresses in individual strings carrying the `[agent message` marker across messages, system instructions, tool definitions, and request options. Direct message metadata is preserved.

Own enumerable getters on payload objects are invoked once and the resulting graph is revalidated; accessor-installed changes after validation fail closed. Provider credential fields in `options` (the `apiKey`/`authorization` family) are preserved verbatim because they authenticate the provider rather than form part of the model's content.

Unexpected `context` shapes and redaction errors fail closed. A failure can therefore prevent a model request from proceeding, which is intentional privacy behavior rather than an availability guarantee.

The own descriptors of the Object, Array, String, Number, Boolean, Symbol, BigInt, RegExp, Function, Map, Set, WeakMap, WeakSet, and iterator prototypes are captured at module initialization, as are the TypedArray/ArrayBuffer/DataView/Buffer prototypes and the Buffer, URL, TypeError, Uint8Array, and %TypedArray% constructors. Later mutations are rejected while the change is in place, including legitimate ones such as a later polyfill or a dependency tuning `Buffer.poolSize`. Recognized binary native prototypes are compared whenever a binary value is scrubbed and again at final validation. The standalone built-ins the scrub calls (Object/Reflect/JSON/util.types and friends) are captured at module initialization, and the validation machinery itself uses no built-in iterator protocol, so tampering with built-in iterators cannot blind the checks. String redaction runs to a fixpoint with a sixteen-pass cap, and a final no-payload-code pass re-verifies every committed string against the redaction rules, so a swap that is restored before the check boundaries is still caught. Tampering that happened before the plugin module initialized is outside the plugin's threat model.

Validation is synchronous. Work that a payload's `toJSON` or getter schedules to run after the scrub returns (timers, microtasks, async callbacks) executes outside the validated window and cannot be checked by the plugin.

The separate upstream assistant-output hook request is tracked at https://github.com/anomalyco/opencode/issues/53019.
