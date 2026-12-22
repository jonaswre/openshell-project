// Runs in the sandbox. The only upstream address here is the GPU host's
// temporary loopback forward. T3 keeps this profile across reconnects.
const { execFileSync, spawn } = require("node:child_process");
const { once } = require("node:events");
const fs = require("node:fs");
const net = require("node:net");
const { setTimeout: delay } = require("node:timers/promises");

const { port, detached, resume, baseUrl } = JSON.parse(process.argv[1]);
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
        client.pipe(upstream).pipe(client);
    });
    relay.listen(0, "127.0.0.1");
    await once(relay, "listening");
    return "http://127.0.0.1:" + relay.address().port;
}

async function configure(base) {
    const data = fs.existsSync(settings) ? JSON.parse(fs.readFileSync(settings, "utf8")) : {};
    const instances = data.providerInstances ??= {};
    async function provider(driver, route, config, environment = {}) {
        const response = await fetch(base + "/" + route + "/v1/models", {
            redirect: "error", signal: AbortSignal.timeout(20000),
        });
        if (!response.ok) throw new Error(route + " catalog returned HTTP " + response.status);
        const models = (await response.json()).data.map(model => model.id);
        console.error("osbx: " + route + " through Tailcat (" + models.length + " models)");
        const instance = instances[driver] ??= {};
        instance.driver = driver;
        instance.enabled = true;
        instance.config = { ...instance.config, ...config, customModels: models };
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
        }),
    ]);

    for (const directory of ["userdata", "claude", "codex-home"]) {
        fs.mkdirSync(profile + "/" + directory, { recursive: true, mode: 0o700 });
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

async function listening() {
    const response = await fetch(origin, { signal: AbortSignal.timeout(2000) }).catch(() => null);
    await response?.body?.cancel();
    return response?.ok;
}

function reportReady() {
    const pairing = execFileSync(binary, [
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
    ], { encoding: "utf8", timeout: 10000 }).trim();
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
    process.env.T3CODE_HOME = profile;
    if ((detached || resume) && await listening()) {
        if (!resume) throw new Error("T3 already has a listener on " + origin);
        reportReady();
        return;
    }
    await configure(await localGateway());
    const server = spawn(binary, args, { stdio: detached ? "ignore" : "inherit" });
    server.on("error", error => { throw error; });
    server.on("exit", code => process.exit(code ?? 1));
    for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) {
        process.on(signal, () => server.kill(signal));
    }
    for (let attempt = 0; attempt < 30; attempt++) {
        if (await listening()) {
            if (detached) {
                try {
                    reportReady();
                } catch (error) {
                    server.kill();
                    throw error;
                }
            }
            refreshAntigravity().catch(() => {
                if (!detached) console.error("osbx: refresh Antigravity models in T3 provider settings");
            });
            return;
        }
        await delay(1000);
    }
    if (detached) {
        server.kill();
        throw new Error("T3 did not respond on " + origin);
    }
}

start().catch(error => {
    console.error("osbx: Tailcat setup failed. Check the trusted server and address.", error.message);
    process.exit(1);
});
