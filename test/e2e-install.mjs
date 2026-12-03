import assert from "node:assert/strict"
import { spawn, spawnSync } from "node:child_process"
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs"
import { createServer } from "node:http"
import { join } from "node:path"

const root = process.cwd()
mkdirSync(join(root, "tmp"), { recursive: true })
const scratch = mkdtempSync(join(root, "tmp", "e2e-"))
const cli = (process.env.OPENCODE_COMMAND ?? "opencode").split(" ")
const SESSION = "ses_abc12345"
const HOME_PATH = "/home/alice/project"
const EMAIL = "alice@example.test"
const SESSION_LABEL = "[PRIVATE:" + "session-id]"
const HOME_LABEL = "[PRIVATE:" + "absolute-home-path]"
const EMAIL_LABEL = "[PRIVATE:" + "email]"
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url")
const JWT = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: "123", name: "demo" })}.c2lnbmF0dXJl_x-Y`
const JWT_LABEL = "[SECRET:" + "json-web-token]"

const run = (args, env, log, command = cli, cwd = root) => {
  const result = spawnSync(command[0], [...command.slice(1), ...args], {
    cwd,
    env,
    stdio: ["ignore", "pipe", "pipe"],
    encoding: "utf8",
    timeout: 30_000,
    maxBuffer: 16 * 1024 * 1024,
  })
  appendFileSync(log, `$ ${[...command, ...args].join(" ")}\n${result.stdout ?? ""}${result.stderr ?? ""}\n`)
  if (result.error) throw result.error
  if (result.status !== 0) throw new Error(`command failed (${result.status}): ${[...command, ...args].join(" ")}; see ${log}`)
  return result
}

const runAsync = (args, env, log, command = cli, cwd = root) => new Promise((resolve, reject) => {
  const child = spawn(command[0], [...command.slice(1), ...args], {
    cwd,
    env,
    stdio: ["ignore", "pipe", "pipe"],
  })
  let stdout = ""
  let stderr = ""
  const timer = setTimeout(() => {
    child.kill("SIGTERM")
    reject(new Error(`command timed out: ${[...command, ...args].join(" ")}; see ${log}`))
  }, 30_000)
  child.stdout.on("data", (chunk) => { stdout += chunk })
  child.stderr.on("data", (chunk) => { stderr += chunk })
  child.on("error", (error) => {
    clearTimeout(timer)
    reject(error)
  })
  child.on("close", (code) => {
    clearTimeout(timer)
    appendFileSync(log, `$ ${[...command, ...args].join(" ")}\n${stdout}${stderr}\n`)
    if (code === 0) resolve({ stdout, stderr })
    else reject(new Error(`command failed (${code}): ${[...command, ...args].join(" ")}; see ${log}`))
  })
})

const startProvider = async (captured, log, guardMode = false) => {
  let completionCount = 0
  const server = createServer((req, res) => {
    let body = ""
    req.on("data", (chunk) => { body += chunk })
    req.on("end", () => {
      appendFileSync(log, `PROVIDER ${req.method} ${req.url} ${body}\n`)
      if (req.url?.endsWith("/models")) {
        res.writeHead(200, { "content-type": "application/json" })
        res.end(JSON.stringify({ object: "list", data: [{ id: "stub", object: "model", created: 0, owned_by: "acme" }] }))
        return
      }
      captured.push({ url: req.url, body })
      completionCount++
      res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache", connection: "keep-alive" })
      if (guardMode && completionCount === 1) {
        // First completion: ask for the read tool with a placeholder in its
        // arguments. The execute.before guard must refuse it.
        res.write(`data: ${JSON.stringify({
          id: "chatcmpl-stub",
          object: "chat.completion.chunk",
          created: 0,
          model: "stub",
          choices: [{ index: 0, delta: { role: "assistant", tool_calls: [{
            id: "call_1",
            type: "function",
            function: { name: "read", arguments: JSON.stringify({ path: "[SECRET:" + "json-web-token]" }) },
          }] }, finish_reason: null }],
        })}\n\n`)
      } else {
        res.write(`data: ${JSON.stringify({
          id: "chatcmpl-stub",
          object: "chat.completion.chunk",
          created: 0,
          model: "stub",
          choices: [{ index: 0, delta: { role: "assistant", content: "OK" }, finish_reason: null }],
        })}\n\n`)
      }
      res.write(`data: ${JSON.stringify({
        id: "chatcmpl-stub",
        object: "chat.completion.chunk",
        created: 0,
        model: "stub",
        choices: [{ index: 0, delta: {}, finish_reason: "stop" }],
        usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 },
      })}\n\n`)
      res.write("data: [DONE]\n\n")
      res.end()
    })
  })
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve))
  return { server, url: `http://127.0.0.1:${server.address().port}/v1` }
}

const freePort = async () => {
  const server = createServer()
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve))
  const port = server.address().port
  await new Promise((resolve) => server.close(resolve))
  return port
}

const startApi = async (home, env, log) => {
  const port = await freePort()
  const child = spawn(cli[0], [...cli.slice(1), "serve", "--hostname", "127.0.0.1", "--port", String(port)], { cwd: home, env })
  child.stdout.on("data", (chunk) => appendFileSync(log, chunk))
  child.stderr.on("data", (chunk) => appendFileSync(log, chunk))
  const url = `http://127.0.0.1:${port}`
  // A dlx-driven CLI may still be downloading the platform package on its
  // first case; allow up to two minutes for the server to come up.
  for (let attempt = 0; attempt < 600; attempt++) {
    try {
      const response = await fetch(`${url}/api/info`, {
        headers: { authorization: `Basic ${Buffer.from("opencode:fixture-password").toString("base64")}` },
        signal: AbortSignal.timeout(1000),
      })
      if (response.ok) return { child, url }
    } catch {
      // The private server is still starting.
    }
    await new Promise((resolve) => setTimeout(resolve, 200))
  }
  child.kill("SIGTERM")
  throw new Error(`private OpenCode API did not start; see ${log}`)
}

const discoverInherited = (env, log, home, apiUrl, pluginSpec) => {
  const result = run(["--server", apiUrl, "debug", "config"], env, log, cli, home)
  const documents = JSON.parse(result.stdout)
  const disablePlugins = new Set()
  const mcpServers = {}
  const active = run(["--server", apiUrl, "plugin", "list"], env, log, cli, home)
  for (const line of active.stdout.split("\n")) {
    const id = line.trim().split(/\s+/)[0]
    if (id && id !== "ID" && id !== "No" && id !== "gengwg.redact-secrets" && !id.startsWith("-")) {
      disablePlugins.add(`-${id}`)
    }
  }
  for (const document of documents) {
    const plugins = document.info?.plugins ?? []
    for (const plugin of plugins) {
      if (typeof plugin === "string" && !plugin.startsWith("-") && plugin !== pluginSpec) disablePlugins.add(`-${plugin}`)
      if (plugin && typeof plugin === "object" && typeof plugin.package === "string" && plugin.package !== pluginSpec) disablePlugins.add(`-${plugin.package}`)
    }
    for (const [name, server] of Object.entries(document.info?.mcp?.servers ?? {})) {
      mcpServers[name] = { ...server, disabled: true }
    }
  }
  return { disablePlugins: [...disablePlugins], mcpServers }
}

const runCase = async (enabled, contextMode = false, invalidOptions = false, guardMode = false) => {
  const home = join(scratch, guardMode ? "guard" : invalidOptions ? "invalid-options" : enabled ? "enabled" : contextMode ? "disabled-context" : "disabled")
  const configHome = join(home, ".config")
  mkdirSync(configHome, { recursive: true })
  const log = join(home, "commands.log")
  const env = {
    PATH: process.env.PATH,
    HOME: home,
    XDG_CONFIG_HOME: configHome,
    XDG_DATA_HOME: join(home, ".local", "share"),
    XDG_CACHE_HOME: process.env.E2E_SHARED_CACHE ?? join(home, ".cache"),
    TMPDIR: join(home, "tmp"),
    // Share the pnpm home across cases (and with any pre-warmed CI cache) so a
    // dlx-driven CLI downloads the ~250 MB platform package once, not per case.
    PNPM_HOME: process.env.PNPM_HOME ?? join(scratch, "pnpm-home"),
    LANG: "C.UTF-8",
    REDACT_SECRETS_LOG: join(home, "redact.log"),
    E2E_FAKE_API_KEY: "fixture-not-a-credential",
    OPENAI_API_KEY: "fixture-not-a-credential",
    OPENCODE_PASSWORD: "fixture-password",
    OPENCODE_DISABLE_PROJECT_CONFIG: "1",
    NO_COLOR: "1",
    CI: "1",
  }
  delete env.OPENCODE_SERVER
  delete env.HTTP_PROXY
  delete env.HTTPS_PROXY
  delete env.ALL_PROXY
  delete env.http_proxy
  delete env.https_proxy
  delete env.all_proxy
  env.NO_PROXY = "127.0.0.1,localhost"
  env.no_proxy = env.NO_PROXY

  const packDir = join(home, "pack")
  mkdirSync(packDir, { recursive: true })
  run(["pack", "--pack-destination", packDir], env, log, ["pnpm"])
  const { name: pkgName, version: pkgVersion } = JSON.parse(readFileSync(join(root, "package.json"), "utf8"))
  const tarball = join(packDir, `${pkgName.replace(/^@/, "").replace("/", "-")}-${pkgVersion}.tgz`)
  assert.ok(existsSync(tarball), `missing ${tarball}`)

  const pluginDir = join(home, ".opencode", "plugins", "opencode-redact-secrets")
  mkdirSync(pluginDir, { recursive: true })
  run(["-xzf", tarball, "-C", pluginDir, "--strip-components=1"], env, log, ["tar"])

  const configPath = join(configHome, "opencode", "opencode.jsonc")
  mkdirSync(join(configHome, "opencode"), { recursive: true })
  const pluginSpec = pluginDir
  const captured = []
  const { server, url } = await startProvider(captured, log, guardMode)
  try {
    const config = {
      $schema: "https://opencode.ai/config.json",
      update: "disable",
      model: "openai/stub",
      plugins: invalidOptions
        ? [{ package: pluginSpec, options: { personalIdentifiers: "yes" } }]
        : enabled ? [{ package: pluginSpec, options: { personalIdentifiers: true } }] : [pluginSpec],
      mcp: { servers: {} },
      ...(guardMode ? { permission: { read: "allow", bash: "allow" } } : {}),
      providers: {
        openai: {
          name: "Loopback fixture",
          env: ["E2E_FAKE_API_KEY", "OPENAI_API_KEY"],
          package: "@opencode/ai/providers/openai-compatible",
          settings: { baseURL: url, encoding: "none", transport: "http" },
          models: { stub: { modelID: "stub", name: "Stub", settings: { baseURL: url, encoding: "none", transport: "http" } } },
        },
      },
    }
    writeFileSync(configPath, JSON.stringify(config, null, 2) + "\n")
    env.OPENCODE_CONFIG_CONTENT = JSON.stringify(config)

    let { child: api, url: apiUrl } = await startApi(home, env, log)
    try {
      const inherited = discoverInherited(env, log, home, apiUrl, pluginSpec)
      config.plugins.push(...inherited.disablePlugins)
      config.mcp.servers = inherited.mcpServers
      writeFileSync(configPath, JSON.stringify(config, null, 2) + "\n")
      env.OPENCODE_CONFIG_CONTENT = JSON.stringify(config)
      api.kill("SIGTERM")
      ;({ child: api, url: apiUrl } = await startApi(home, env, log))

      let listed
      for (let attempt = 0; attempt < 100; attempt++) {
        listed = run(["--server", apiUrl, "plugin", "list"], env, log, cli, home)
        if (listed.stdout.includes("gengwg.redact-secrets")) break
        await new Promise((resolve) => setTimeout(resolve, 50))
      }
      assert.ok(listed.stdout.includes("gengwg.redact-secrets"), "installed plugin is not registered")
      const activePlugins = listed.stdout.split("\n").map((line) => line.trim()).filter((line) => line && !line.startsWith("ID ") && !line.startsWith("-") && !line.startsWith("No plugins"))
      for (const row of activePlugins) {
        assert.ok(row.startsWith("gengwg.redact-secrets"), `unexpected active plugin: ${row}`)
      }

      run(["--server", apiUrl, "models"], env, log, cli, home)

      const probe = await fetch(`${url}/models`, { signal: AbortSignal.timeout(2000) })
      assert.ok(probe.ok, "loopback provider probe failed")
      if (guardMode) {
        await runAsync(["--server", apiUrl, "run", "--model", "openai/stub", "--agent", "build", `read the file at ${JWT}`], env, log, cli, home)
        const wire = captured.map((entry) => entry.body).join("\n")
        assert.ok(wire.includes("Refused: this tool call contains"), "guard did not refuse the real tool call")
        assert.ok(wire.includes(JWT_LABEL), "guard refusal lost the placeholder")
        assert.ok(!wire.includes(JWT), "raw secret reached provider in guard mode")
        const guardLog = readFileSync(join(home, "redact.log"), "utf8")
        assert.ok(guardLog.includes('"refused":true'), "guard refusal log record missing")
        assert.ok(!guardLog.includes(JWT), "raw secret in guard log")
        return
      }
      if (invalidOptions) {
        const created = run(["--server", apiUrl, "api", "post", "/api/session", "--data", JSON.stringify({
          title: "invalid-option e2e",
          agent: "build",
          model: { providerID: "openai", id: "stub" },
        })], env, log, cli, home)
        const sessionID = JSON.parse(created.stdout).data.id
        let refused = false
        try {
          await runAsync(["--server", apiUrl, "api", "post", `/api/session/${sessionID}/generate`, "--data", JSON.stringify({ prompt: JWT })], env, log, cli, home)
        } catch {
          refused = true
        }
        assert.ok(refused, "invalid options did not refuse model dispatch")
        assert.ok(!captured.some((entry) => entry.url?.includes("chat/completions")), "invalid options allowed a provider request")
        let serverLog = ""
        for (let attempt = 0; attempt < 100; attempt++) {
          serverLog = readFileSync(join(home, ".local", "share", "opencode", "log", "opencode.log"), "utf8")
          if (serverLog.includes("Error: redact-secrets: invalid options; refusing model dispatch")) break
          await new Promise((resolve) => setTimeout(resolve, 50))
        }
        assert.ok(serverLog.includes("Error: redact-secrets: invalid options; refusing model dispatch"), "plugin refusal cause missing")
        const refusalLog = readFileSync(join(home, "redact.log"), "utf8")
        assert.ok(refusalLog.includes('"error":"invalid options"'), "plugin invalid-option log missing")
        return
      }
      const prompt = `[agent message · from fixture] ${SESSION} ${HOME_PATH} ${EMAIL} ${JWT}`
      let result
      if (enabled || contextMode) {
        result = await runAsync(["--server", apiUrl, "run", "--model", "openai/stub", "--agent", "build", prompt], env, log, cli, home)
      } else {
        const created = run(["--server", apiUrl, "api", "post", "/api/session", "--data", JSON.stringify({
          title: "redaction e2e",
          agent: "build",
          model: { providerID: "openai", id: "stub" },
        })], env, log, cli, home)
        const sessionID = JSON.parse(created.stdout).data.id
        const generated = await runAsync(["--server", apiUrl, "api", "post", `/api/session/${sessionID}/generate`, "--data", JSON.stringify({ prompt })], env, log, cli, home)
        result = { stdout: JSON.parse(generated.stdout).data.text }
      }
    assert.ok(result.stdout.includes("OK"), `no harmless completion; see ${log}`)
    assert.ok(captured.some((entry) => entry.url?.includes("chat/completions")), "no real provider request")
    const wire = captured.map((entry) => entry.body).join("\n")
    assert.ok(wire.includes(JWT_LABEL), "default secret placeholder missing")
    assert.ok(!wire.includes(JWT), "raw secret reached provider")
    if (enabled) {
      assert.ok(wire.includes(SESSION_LABEL), "session placeholder missing")
      assert.ok(wire.includes(HOME_LABEL), "home-path placeholder missing")
      assert.ok(wire.includes(EMAIL_LABEL), "email placeholder missing")
      assert.ok(!wire.includes(SESSION), "raw session ID reached provider")
      assert.ok(!wire.includes(HOME_PATH), "raw home path reached provider")
      assert.ok(!wire.includes(EMAIL), "raw email reached provider")
    } else {
      assert.ok(wire.includes(SESSION), "default-OFF control lost raw session ID")
      assert.ok(wire.includes(HOME_PATH), "default-OFF control lost raw home path")
      assert.ok(wire.includes(EMAIL), "default-OFF control lost raw email")
    }
    const redactLog = join(home, "redact.log")
    assert.ok(existsSync(redactLog), "redaction log missing")
    const logText = readFileSync(redactLog, "utf8")
    const logEntries = logText.trim().split("\n").filter(Boolean).map((line) => JSON.parse(line))
    const expectedHook = enabled || contextMode ? "context" : "generate"
    assert.ok(logEntries.some((entry) => entry.hook === expectedHook), `missing ${expectedHook} hook evidence`)
    assert.ok(!logText.includes(SESSION))
    assert.ok(!logText.includes(HOME_PATH))
    assert.ok(!logText.includes(EMAIL))
    assert.ok(!logText.includes(JWT))
    assert.ok(!logText.includes("sessionID"))
    } finally {
      api.kill("SIGTERM")
    }
  } finally {
    await new Promise((resolve) => server.close(resolve))
  }
}

try {
  await runCase(false)
  await runCase(true)
  await runCase(false, true)
  await runCase(false, false, true)
  await runCase(false, false, false, true)
  console.log(`E2E PASS: packed install, registration, default-OFF control, enabled redaction, invalid-option refusal, real tool-call guard refusal, and log privacy (${scratch})`)
  // Exit explicitly: any lingering CLI/server child would otherwise keep the
  // Node process alive after PASS (observed hanging a CI job for ~1 hour).
  process.exit(0)
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error))
  process.exitCode = 1
  // A failing run must not hang CI on a lingering child either.
  process.exit(1)
}
