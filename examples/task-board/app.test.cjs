const assert = require("node:assert/strict");
const { test } = require("node:test");
require("./app.js");

const { fetchContractFromRpc } = globalThis.__SIC_TASK_BOARD__;
const word = (value) => BigInt(value).toString(16).padStart(64, "0");
const version = "0x" + word(32) + word(3) + "763033".padEnd(64, "0");
const task = "0x" + [1, 2, 5000000, 1900000000, 1, 0, 50, 1, 0, 0, 0].map(word).join("");

function mockRpc(t, { chain = "0x2105", taskResult = task, omitTask = false } = {}) {
  const metadata = [chain, version, "0x" + word(2), ...Array(9).fill("0x" + word(0))];
  t.mock.method(globalThis, "fetch", async (_url, options) => {
    const calls = JSON.parse(options.body);
    const results = calls[0].method === "eth_chainId" ? metadata : omitTask ? [] : [taskResult];
    return new Response(JSON.stringify(results.map((result, i) => ({ id: calls[i].id, result })).reverse()));
  });
}

test("loads a complete Base mainnet response even when batch items arrive out of order", async (t) => {
  mockRpc(t);
  const result = await fetchContractFromRpc("https://example.test");
  assert.equal(result.tasks.length, 1);
  assert.equal(result.tasks[0].statusName, "Open");
});

test("rejects a non-Base endpoint before fetching tasks", async (t) => {
  mockRpc(t, { chain: "0x1" });
  await assert.rejects(fetchContractFromRpc("https://example.test"), /chain 1.*8453/i);
  assert.equal(fetch.mock.callCount(), 1);
});

test("rejects an incomplete task batch so the board can try its fallback", async (t) => {
  mockRpc(t, { omitTask: true });
  await assert.rejects(fetchContractFromRpc("https://example.test"), /getTask\(1\).*Missing batch/);
});

test("rejects a malformed task payload so the board cannot publish an invented row", async (t) => {
  mockRpc(t, { taskResult: "0x1234" });
  await assert.rejects(fetchContractFromRpc("https://example.test"), /Truncated getTask\(1\)/);
});
