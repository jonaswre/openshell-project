const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { readFileSync } = require("node:fs");
const { test } = require("node:test");

const launcher = readFileSync(require.resolve("../assets/tailcat.cjs"), "utf8");

// Run the embedded launcher with a simulated server and clock. Direct and
// Tailcat launches share discovery and pairing after the server starts.
function launch(responses) {
    const setup = `
        const child = require("node:child_process");
        child.spawn = () => ({ on() {}, kill() {} });
        child.execFileSync = () => JSON.stringify({ pairUrl: "test-link" });
        let now = 0;
        global.performance = { now: () => now };
        require("node:timers/promises").setTimeout = async ms => { now += ms; };
        const responses = ${JSON.stringify(responses)};
        global.fetch = async () => {
            const next = responses.length > 1 ? responses.shift() : responses[0];
            if (next === "refused") throw new Error("offline", { cause: { code: "ECONNREFUSED" } });
            if (next === "timeout") throw new DOMException("timed out", "TimeoutError");
            if (next === 200) return Response.json({ environmentId: "test", serverVersion: "0.1.17" });
            return Response.json({}, { status: next });
        };
    `;
    const options = JSON.stringify({ direct: true, detached: true, resume: true });
    return spawnSync(process.execPath, ["-e", setup + launcher, options, "t3"], { encoding: "utf8", timeout: 5000 });
}

test("discovery tolerates a slow startup and migration before pairing", () => {
    const result = launch(["refused", "refused", "timeout", 503, 200]);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, "OSBX_T3_READY test-link\n");
});

test("discovery gives up on persistent timeouts and rejects unrelated listeners", () => {
    const result = launch(["refused", "timeout"]);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /T3 discovery.*90 seconds/);
    assert.equal(result.stdout, "");
    const other = launch([404]);
    assert.equal(other.status, 1);
    assert.match(other.stderr, /Expected a T3 environment/);
    assert.equal(other.stdout, "");
});

test("configure filters unfiltered catalogs per harness, drops antigravity customModels, and clears caches", () => {
    const fs = require("node:fs");
    const os = require("node:os");
    const path = require("node:path");
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "osbx-tailcat-"));
    try {
        const profileDir = path.join(tmp, ".t3-tailcat");
        fs.mkdirSync(path.join(profileDir, "userdata", "caches"), { recursive: true });
        fs.writeFileSync(path.join(profileDir, "userdata", "settings.json"), JSON.stringify({
            providerInstances: {
                antigravity: { driver: "antigravity", enabled: true, config: { customModels: ["gpt-6.2-sol"] } },
            },
        }));
        for (const driver of ["claudeAgent", "codex", "antigravity"]) {
            fs.writeFileSync(path.join(profileDir, "userdata", "caches", driver + ".json"), "{}");
        }
        const catalog = {
            object: "list",
            data: [
                { id: "claude-opus-5-5", owned_by: "anthropic" },
                { id: "gpt-6.3-astra", owned_by: "openai" },
                { id: "gpt-image-2.6", owned_by: "openai" },
                { id: "gemini-4-neon-xhigh", owned_by: "antigravity" },
                { id: "gemini-3.1-flash-image", owned_by: "antigravity" },
                { id: "tab_flash_lite_preview", owned_by: "antigravity" },
            ],
        };
        const setup = `
            const child = require("node:child_process");
            child.spawn = () => ({ on() {}, kill() {} });
            child.execFileSync = () => JSON.stringify({ pairUrl: "test-link" });
            const { EventEmitter } = require("node:events");
            require("node:net").createServer = () => {
                const srv = new EventEmitter();
                srv.listen = () => { queueMicrotask(() => srv.emit("listening")); };
                srv.address = () => ({ port: 44444 });
                return srv;
            };
            let firstCheck = true;
            global.fetch = async (url) => {
                if (url.endsWith("/.well-known/t3/environment")) {
                    if (firstCheck) { firstCheck = false; throw new Error("offline", { cause: { code: "ECONNREFUSED" } }); }
                    return Response.json({ environmentId: "test", serverVersion: "0.1.17" });
                }
                return Response.json(${JSON.stringify(catalog)});
            };
            global.WebSocket = class {
                constructor() { queueMicrotask(() => this.onclose?.()); }
                close() { this.onclose?.(); }
            };
        `;
        const rewritten = launcher.replace('const profile = "/sandbox/.t3-tailcat";', `const profile = ${JSON.stringify(profileDir)};`);
        const options = JSON.stringify({ port: 12345, direct: false, detached: true, resume: false, baseUrl: "http://127.0.0.1:3773" });
        const result = spawnSync(process.execPath, ["-e", setup + rewritten, options, "t3"], { encoding: "utf8", timeout: 5000 });
        assert.equal(result.status, 0, result.stderr);
        const saved = JSON.parse(fs.readFileSync(path.join(profileDir, "userdata", "settings.json"), "utf8"));
        assert.deepEqual(saved.providerInstances.claudeAgent.config.customModels, ["claude-opus-5-5"]);
        assert.deepEqual(saved.providerInstances.codex.config.customModels, ["gpt-6.3-astra"]);
        assert.equal("customModels" in saved.providerInstances.antigravity.config, false);
        for (const driver of ["claudeAgent", "codex", "antigravity"]) {
            assert.equal(fs.existsSync(path.join(profileDir, "userdata", "caches", driver + ".json")), false);
        }
        const agy = fs.readFileSync(path.join(profileDir, "agy"), "utf8");
        assert.match(agy, /unset AGY_LLM_GATEWAY_MODELS/);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});
