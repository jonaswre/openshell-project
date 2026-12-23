// Runs in the sandbox. Plain T3 uses its normal profile. Tailcat uses a
// separate profile and the GPU host's temporary loopback forward.
const { execFileSync, spawn } = require("node:child_process");
const { once } = require("node:events");
const fs = require("node:fs");
const net = require("node:net");
const { setTimeout: delay } = require("node:timers/promises");

const { port, detached, resume, baseUrl, direct, probe } = JSON.parse(process.argv[1]);
const [binary, ...args] = process.argv.slice(2);
const profile = "/sandbox/.t3-tailcat";
const settings = profile + "/userdata/settings.json";
const origin = "http://127.0.0.1:" + (process.env.T3CODE_PORT || 3773);
const placeholder = "osbx-tailcat";

function write(path, content, mode = 0o600) {
    const temporary = path + ".tmp-" + process.pid;
    fs.writeFileSync(temporary, content, { mode, flag: "wx" });
    fs.renameSync(temporary, path);
}

// Antigravity only discovers gateway models over plain HTTP on loopback.
// The listener lives exactly as long as this T3 process.
async function localGateway() {
    const relay = net.createServer(client => {
        const upstream = net.connect(Number(port), "host.openshell.internal");
        client.on("error", () => upstream.destroy());
        upstream.on("error", () => client.destroy());
        client.on("close", () => upstream.destroy());
        upstream.on("close", hadError => { if (hadError) client.destroy(); });
        client.pipe(upstream).pipe(client);
    });
    relay.listen(0, "127.0.0.1");
    await once(relay, "listening");
    return "http://127.0.0.1:" + relay.address().port;
}

const antigravityExcluded = /(^tab_|[-_]image\b|nano[-_]banana|orchestrator)/i;

function filterModels(route, entries) {
    const seen = new Set();
    const selected = [];
    for (const entry of entries || []) {
        const id = typeof entry?.id === "string" ? entry.id : "";
        if (!id || seen.has(id)) continue;
        const owner = typeof entry?.owned_by === "string" ? entry.owned_by.toLowerCase() : "";
        let keep = false;
        if (route === "claude") {
            keep = owner === "anthropic" || (!owner && id.startsWith("claude-"));
        } else if (route === "codex") {
            keep = id.startsWith("gpt-") && !id.startsWith("gpt-image") && !id.includes("/") && (owner === "openai" || !owner);
        } else if (route === "antigravity") {
            keep = !antigravityExcluded.test(id) && (owner === "antigravity" || (!owner && id.startsWith("gemini-")));
        }
        if (keep) {
            seen.add(id);
            selected.push(id);
        }
    }
    return selected;
}

async function configure(base) {
    const data = fs.existsSync(settings) ? JSON.parse(fs.readFileSync(settings, "utf8")) : {};
    const instances = data.providerInstances ??= {};
    async function provider(driver, route, config, environment = {}, setCustomModels = true) {
        const response = await fetch(base + "/" + route + "/v1/models", {
            redirect: "error", signal: AbortSignal.timeout(20000),
        });
        if (!response.ok) throw new Error(route + " catalog returned HTTP " + response.status);
        const models = filterModels(route, (await response.json()).data);
        console.error("osbx: " + route + " through Tailcat (" + models.length + " models)");
        const instance = instances[driver] ??= {};
        instance.driver = driver;
        instance.enabled = true;
        instance.config = { ...instance.config, ...config };
        if (setCustomModels) {
            instance.config.customModels = models;
        } else {
            delete instance.config.customModels;
        }
        instance.environment = (instance.environment || []).filter(entry => !Object.hasOwn(environment, entry.name));
        for (const [name, value] of Object.entries(environment)) {
            instance.environment.push({ name, value, sensitive: false });
        }
    }

    // Some clients require nonempty keys. Only the trusted handler supplies
    // real authentication, replacing these public placeholder strings.
    await Promise.all([
        provider("claudeAgent", "claude", { homePath: profile + "/claude" }, {
            ANTHROPIC_BASE_URL: base + "/claude",
            ANTHROPIC_AUTH_TOKEN: placeholder,
            CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY: "1",
        }),
        provider("codex", "codex", {
            binaryPath: profile + "/codex", setupMode: "existing", homePath: profile + "/codex-home",
        }, { OSBX_PROXY_KEY: placeholder }),
        provider("antigravity", "antigravity", {
            binaryPath: profile + "/agy", authMethod: "gemini-api-key", apiKey: placeholder,
        }, {}, false),
    ]);

    for (const directory of ["userdata", "claude", "codex-home"]) {
        fs.mkdirSync(profile + "/" + directory, { recursive: true, mode: 0o700 });
    }
    for (const driver of ["claudeAgent", "codex", "antigravity"]) {
        fs.rmSync(profile + "/userdata/caches/" + driver + ".json", { force: true });
    }
    // These providers use isolated credential homes. Share only instructions
    // and skills with their ordinary sandbox profiles.
    for (const [source, target] of [
        [".claude/skills", "claude/skills"], [".claude/CLAUDE.md", "claude/CLAUDE.md"],
        [".codex/skills", "codex-home/skills"], [".codex/AGENTS.md", "codex-home/AGENTS.md"],
    ]) {
        const path = "/sandbox/" + source;
        if (!fs.existsSync(path)) continue;
        try {
            fs.symlinkSync(path, profile + "/" + target);
        } catch (error) {
            if (error.code !== "EEXIST") throw error;
        }
    }
    // T3 probes these binaries separately from starting sessions. Use the
    // same gateway settings for both, including Codex app-server probes.
    write(profile + "/codex", `#!/bin/sh
exec /usr/bin/codex -c 'model_provider="cliproxy"' \\
  -c 'model_providers.cliproxy.name="CLIProxyAPI"' \\
  -c 'model_providers.cliproxy.base_url="${base}/codex/v1"' \\
  -c 'model_providers.cliproxy.env_key="OSBX_PROXY_KEY"' \\
  -c 'model_providers.cliproxy.wire_api="responses"' \\
  -c 'model_providers.cliproxy.requires_openai_auth=false' \\
  -c 'model_providers.cliproxy.supports_websockets=false' "$@"
`, 0o700);
    write(profile + "/agy", `#!/bin/sh
unset AGY_LLM_GATEWAY_MODELS
export AGY_LLM_GATEWAY_URL=${base}/antigravity
export GOOGLE_GEMINI_BASE_URL=$AGY_LLM_GATEWAY_URL
export AGY_LLM_GATEWAY_WIRE_PROTOCOL=openai
export AGY_LLM_GATEWAY_API_KEY=${placeholder}
export GEMINI_API_KEY=${placeholder}
export AGY_CLI_DISABLE_AUTO_UPDATE=true
export AGY_ACP_FORCE_FILE_STORAGE=1
exec /usr/local/bin/agy "$@"
`, 0o700);
    write(settings, JSON.stringify(data, null, 2) + "\n");
}

// T3 can bind before it finishes migrations or answers discovery requests.
// Only a refused connection *before* launch means we should start a server.
async function waitForT3(starting) {
    const deadline = performance.now() + 90000;
    let lastStatus;
    while (performance.now() < deadline) {
        const signal = AbortSignal.timeout(10000);
        try {
            const response = await fetch(origin + "/.well-known/t3/environment", { redirect: "error", signal });
            if (response.status === 503) {
                await response.body?.cancel();
                lastStatus = "HTTP 503";
            } else {
                const info = await response.json();
                if (response.ok && info?.environmentId && info.serverVersion) return true;
                throw new Error("Expected a T3 environment on " + origin);
            }
        } catch (error) {
            const code = error.cause?.code;
            if (!starting && code === "ECONNREFUSED") return false;
            if (signal.aborted || error.name === "TimeoutError") {
                lastStatus = "discovery request timed out";
            } else if (["ECONNREFUSED", "ECONNRESET", "UND_ERR_SOCKET"].includes(code)) {
                lastStatus = code;
            } else {
                throw error;
            }
        }
        await delay(1000);
    }
    throw new Error("T3 discovery on " + origin + " did not become ready in 90 seconds (" + lastStatus + ")");
}

function reportReady() {
    // A direct launch can wrap the T3 command in the Codex auth setup shell.
    const pairing = execFileSync("t3", [
        "auth", "pairing", "create", "--base-url", baseUrl, "--json",
    ], { encoding: "utf8", timeout: 10000 });
    const link = JSON.parse(pairing).pairUrl;
    if (!link) throw new Error("T3 did not return a pairing link");
    console.log((detached ? "OSBX_T3_READY " : "T3 Code: ") + link);
}

// T3's installation probe alone leaves Antigravity waiting for a user to
// click Connect. Refresh the catalog through the local T3 control plane.
async function refreshAntigravity() {
    const token = execFileSync(binary, [
        "auth", "session", "issue", "--scope", "orchestration:read", "--ttl", "2m", "--token-only",
    ], { encoding: "utf8", timeout: 10000, stdio: ["ignore", "pipe", "ignore"] }).trim();
    const ws = new WebSocket(origin + "/ws?orchestrationProtocol=2", {
        headers: { Authorization: "Bearer " + token },
    });
    const timer = setTimeout(() => ws.close(), 95000);
    ws.onopen = () => ws.send(JSON.stringify({
        _tag: "Request", id: "1", tag: "server.refreshProviders", headers: [],
        payload: { instanceId: "antigravity", refreshModels: true },
    }));
    let ready = false;
    ws.onmessage = ({ data }) => {
        const result = JSON.parse(data).exit;
        if (!result) return;
        ready = result.value?.providers?.some(p => p.instanceId === "antigravity" && p.status === "ready");
        ws.close();
    };
    ws.onclose = () => {
        clearTimeout(timer);
        if (!ready && !detached) console.error("osbx: refresh Antigravity models in T3 provider settings");
    };
}

async function start() {
    if (probe) {
        console.log(await waitForT3(false) ? "running" : "free");
        return;
    }
    if (!direct) process.env.T3CODE_HOME = profile;
    if (await waitForT3(false)) {
        if (!resume) throw new Error("T3 already has a listener on " + origin);
        reportReady();
        return;
    }
    if (!direct) await configure(await localGateway());
    const server = spawn(binary, args, { stdio: detached ? "ignore" : "inherit" });
    process.on("exit", () => server.kill());
    server.on("error", error => { throw error; });
    server.on("exit", code => process.exit(code ?? 1));
    for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) {
        process.on(signal, () => server.kill(signal));
    }
    if (direct && !detached) return;
    await waitForT3(true);
    if (detached) reportReady();
    if (!direct) {
        refreshAntigravity().catch(() => {
            if (!detached) console.error("osbx: refresh Antigravity models in T3 provider settings");
        });
    }
}

start().catch(error => {
    console.error(direct || probe ? "osbx: T3 startup failed." : "osbx: T3 with Tailcat failed.", error.message);
    process.exit(1);
});
