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
