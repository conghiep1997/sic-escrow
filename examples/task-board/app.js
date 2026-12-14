"use strict";

(() => {
  const CONTRACT_ADDRESS = "0x6a156bb17046cb941b79ac7691b242163f98a472";
  const DEFAULT_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const EXPECTED_CHAIN_ID = 8453;
  const BASESCAN_ORIGIN = "https://basescan.org";
  const USDC_DECIMALS = 6;
  const TASK_BATCH_SIZE = 25;
  const RPC_TIMEOUT_MS = 10000;
  const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
  const ZERO_HASH = "0x0000000000000000000000000000000000000000000000000000000000000000";
  const STORAGE_KEY_RPC = "sic_task_board_rpc_v1";

  const PUBLIC_RPCS = [
    "https://mainnet.base.org",
    "https://base.llamarpc.com",
    "https://1rpc.io/base",
  ];

  const STATUS_NAMES = [
    "None",
    "Open",
    "Assigned",
    "Submitted",
    "Disputed",
    "Accepted",
    "Refunded",
    "Resolved",
    "Cancelled",
  ];

  const FILTER_STATUSES = [
    "All",
    "Open",
    "Assigned",
    "Submitted",
    "Disputed",
    "Accepted",
    "Refunded",
    "Resolved",
    "Cancelled",
  ];

  const STATUS_ICONS = {
    None: "·",
    Open: "●",
    Assigned: "◐",
    Submitted: "◔",
    Disputed: "▲",
    Accepted: "✓",
    Refunded: "↺",
    Resolved: "⚖",
    Cancelled: "✕",
  };

  const TERMINAL_STATUSES = new Set(["Accepted", "Refunded", "Resolved", "Cancelled"]);

  // Verified 4-byte Keccak-256 function selectors for SICEscrow v0.3.0
  const SELECTORS = {
    VERSION: "0xffa1ad74",
    nextTaskId: "0xfdc3d8d7",
    totalEscrowed: "0xf9168231",
    feeBps: "0x24a9d853",
    maxTaskAmount: "0xb77a9548",
    maxTotalEscrowed: "0xc0456d65",
    newTasksPaused: "0xb9ab1187",
    reviewWindow: "0x9ca4218f",
    usdc: "0x3e413bee",
    arbiter: "0xfe25e00a",
    feeRecipient: "0x46904840",
    getTask: "0x1d65e77e",
  };

  // --- Pure JS Keccak-256 (FIPS-202 / Ethereum 0x01 padding) for EIP-55 address checksums ---
  const KECCAK_RC = [
    0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
    0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
    0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
    0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
    0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
    0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
  ];
  const KECCAK_RHO = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
  const KECCAK_PI = [0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4];
  const MASK_64 = (1n << 64n) - 1n;

  function rotl64(x, n) {
    return n === 0 ? x : ((x << BigInt(n)) | (x >> BigInt(64 - n))) & MASK_64;
  }

  function keccak256Hex(text) {
    const input = new TextEncoder().encode(text);
    const rate = 136;
    const padLen = rate - (input.length % rate);
    const padded = new Uint8Array(input.length + padLen);
    padded.set(input);
    padded[input.length] ^= 0x01;
    padded[padded.length - 1] ^= 0x80;

    const state = new Array(25).fill(0n);
    const view = new DataView(padded.buffer);
    for (let off = 0; off < padded.length; off += rate) {
      for (let i = 0; i < 17; i++) {
        state[i] ^= view.getBigUint64(off + i * 8, true);
      }
      for (let round = 0; round < 24; round++) {
        const c = new Array(5);
        for (let x = 0; x < 5; x++) {
          c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        const d = new Array(5);
        for (let x = 0; x < 5; x++) {
          d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
        }
        const b = new Array(25);
        for (let i = 0; i < 25; i++) {
          b[KECCAK_PI[i]] = rotl64(state[i] ^ d[i % 5], KECCAK_RHO[i]);
        }
        for (let y = 0; y < 25; y += 5) {
          for (let x = 0; x < 5; x++) {
            state[y + x] = b[y + x] ^ ((~b[y + ((x + 1) % 5)]) & b[y + ((x + 2) % 5)]);
          }
        }
        state[0] ^= KECCAK_RC[round];
      }
    }

    const out = new Uint8Array(32);
    const outView = new DataView(out.buffer);
    for (let i = 0; i < 4; i++) {
      outView.setBigUint64(i * 8, state[i], true);
    }
    return Array.from(out, (byte) => byte.toString(16).padStart(2, "0")).join("");
  }

  function toChecksumAddress(address) {
    const lower = address.toLowerCase().replace(/^0x/, "");
    if (!/^[0-9a-f]{40}$/.test(lower)) {
      throw new Error(`Invalid Ethereum address: ${address}`);
    }
    const hash = keccak256Hex(lower);
    let out = "0x";
    for (let i = 0; i < 40; i++) {
      out += parseInt(hash[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
    }
    return out;
  }

  // --- ABI Encoding & Decoding ---
  function stripHexPrefix(hex) {
    if (typeof hex !== "string" || !/^0x[0-9a-fA-F]*$/.test(hex)) {
      throw new Error("Invalid hex payload returned by RPC");
    }
    return hex.slice(2);
  }

  function encodeGetTaskCalldata(taskId) {
    const idHex = BigInt(taskId).toString(16).padStart(64, "0");
    return `${SELECTORS.getTask}${idHex}`;
  }

  function decodeUint256(hex) {
    const clean = stripHexPrefix(hex);
    if (clean.length < 64) {
      throw new Error("Empty or truncated uint256 ABI response");
    }
    return BigInt(`0x${clean.slice(0, 64)}`);
  }

  function decodeBool(hex) {
    return decodeUint256(hex) !== 0n;
  }

  function decodeAddress(hex) {
    const clean = stripHexPrefix(hex);
    if (clean.length < 64) {
      throw new Error("Empty or truncated address ABI response");
    }
    return toChecksumAddress(`0x${clean.slice(24, 64)}`);
  }

  function decodeString(hex) {
    const clean = stripHexPrefix(hex);
    if (clean.length < 128) {
      throw new Error("Empty or truncated string ABI response");
    }
    const offsetBytes = Number(BigInt(`0x${clean.slice(0, 64)}`));
    const offsetChars = offsetBytes * 2;
    if (offsetChars + 64 > clean.length) {
      throw new Error("Out-of-bounds string offset in ABI response");
    }
    const byteLength = Number(BigInt(`0x${clean.slice(offsetChars, offsetChars + 64)}`));
    const dataStart = offsetChars + 64;
    const dataEnd = dataStart + byteLength * 2;
    if (dataEnd > clean.length) {
      throw new Error("Truncated string bytes in ABI response");
    }
    const bytes = new Uint8Array(byteLength);
    for (let i = 0; i < byteLength; i++) {
      bytes[i] = parseInt(clean.slice(dataStart + i * 2, dataStart + i * 2 + 2), 16);
    }
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  }

  function decodeTask(taskId, hex) {
    const clean = stripHexPrefix(hex);
    // SICEscrow.Task contains 11 static fields => 11 * 32 bytes = 704 hex characters
    if (clean.length < 11 * 64) {
      throw new Error(`Truncated getTask(${taskId}) response (${clean.length / 2} bytes)`);
    }
    const word = (index) => clean.slice(index * 64, (index + 1) * 64);
    const status = Number(BigInt(`0x${word(7)}`));
    const statusName = STATUS_NAMES[status] ?? `Unknown(${status})`;
    const poster = toChecksumAddress(`0x${word(0).slice(24)}`);
    const worker = toChecksumAddress(`0x${word(1).slice(24)}`);

    return {
      id: BigInt(taskId),
      poster,
      worker,
      hasWorker: worker !== ZERO_ADDRESS,
      amount: BigInt(`0x${word(2)}`),
      deadline: BigInt(`0x${word(3)}`),
      postedAt: BigInt(`0x${word(4)}`),
      submittedAt: BigInt(`0x${word(5)}`),
      feeBpsSnapshot: Number(BigInt(`0x${word(6)}`)),
      status,
      statusName,
      specHash: `0x${word(8).toLowerCase()}`,
      resultHash: `0x${word(9).toLowerCase()}`,
      disputeReasonHash: `0x${word(10).toLowerCase()}`,
    };
  }

  // --- Formatting Helpers ---
  function formatUsdc(amount, decimals = USDC_DECIMALS) {
    const negative = amount < 0n;
    const abs = negative ? -amount : amount;
    const base = 10n ** BigInt(decimals);
    const whole = abs / base;
    const fraction = (abs % base).toString().padStart(decimals, "0");
    const wholeFormatted = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
    return `${negative ? "-" : ""}${wholeFormatted}.${fraction}`;
  }

  function formatUtcTimestamp(secondsBigInt) {
    if (secondsBigInt === 0n) return null;
    const ms = Number(secondsBigInt) * 1000;
    const date = new Date(ms);
    if (Number.isNaN(date.getTime())) return null;
    const pad2 = (n) => String(n).padStart(2, "0");
    const display =
      `${date.getUTCFullYear()}-${pad2(date.getUTCMonth() + 1)}-${pad2(date.getUTCDate())} ` +
      `${pad2(date.getUTCHours())}:${pad2(date.getUTCMinutes())}:${pad2(date.getUTCSeconds())} UTC`;
    return { iso: date.toISOString(), display };
  }

  const relativeTimeFormatter =
    typeof Intl !== "undefined" && typeof Intl.RelativeTimeFormat === "function"
      ? new Intl.RelativeTimeFormat("en", { numeric: "auto", style: "long" })
      : null;

  function formatRelativeSeconds(targetSecondsBigInt, nowSeconds = Math.floor(Date.now() / 1000)) {
    if (targetSecondsBigInt === 0n) return "";
    const diff = Number(targetSecondsBigInt) - nowSeconds;
    const abs = Math.abs(diff);

    const units = [
      ["year", 31536000],
      ["month", 2592000],
      ["day", 86400],
      ["hour", 3600],
      ["minute", 60],
      ["second", 1],
    ];

    for (const [unit, size] of units) {
      if (abs >= size || unit === "second") {
        const value = Math.trunc(diff / size);
        if (relativeTimeFormatter) {
          return relativeTimeFormatter.format(value, unit);
        }
        const count = Math.abs(value);
        const plural = count === 1 ? unit : `${unit}s`;
        return value >= 0 ? `in ${count} ${plural}` : `${count} ${plural} ago`;
      }
    }
    return "now";
  }

  function formatReviewDuration(secondsBigInt) {
    const total = Number(secondsBigInt);
    if (!Number.isFinite(total) || total <= 0) return `${secondsBigInt}s`;
    const days = Math.floor(total / 86400);
    const hours = Math.floor((total % 86400) / 3600);
    const minutes = Math.floor((total % 3600) / 60);
    const seconds = total % 60;

    if (typeof Intl !== "undefined" && typeof Intl.DurationFormat === "function") {
      return new Intl.DurationFormat("en", { style: "long" }).format({
        days: days || undefined,
        hours: hours || undefined,
        minutes: minutes || undefined,
        seconds: seconds && !days ? seconds : undefined,
      });
    }
    const parts = [];
    if (days) parts.push(`${days} ${days === 1 ? "day" : "days"}`);
    if (hours) parts.push(`${hours} ${hours === 1 ? "hour" : "hours"}`);
    if (minutes) parts.push(`${minutes} ${minutes === 1 ? "minute" : "minutes"}`);
    if (!parts.length) parts.push(`${seconds}s`);
    return parts.join(", ");
  }

  // --- JSON-RPC Batch Transport with Rate-Limit & Fallback Handling ---
  class RpcError extends Error {
    constructor(message, { status = null, code = null, rateLimited = false, retryAfterMs = null, cause } = {}) {
      super(message, cause ? { cause } : undefined);
      this.name = "RpcError";
      this.status = status;
      this.code = code;
      this.rateLimited = rateLimited;
      this.retryAfterMs = retryAfterMs;
    }
  }

  function isRateLimitMessage(message) {
    return typeof message === "string" && /rate|limit|too many|quota|throttl|exceeded/i.test(message);
  }

  function parseRetryAfterMs(headerValue) {
    if (!headerValue) return null;
    const seconds = Number(headerValue);
    if (Number.isFinite(seconds) && seconds >= 0) {
      return Math.min(seconds * 1000, 5000);
    }
    return null;
  }

  function createCombinedSignal(userSignal, timeoutMs) {
    const timeoutSignal =
      typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
        ? AbortSignal.timeout(timeoutMs)
        : null;

    if (userSignal && timeoutSignal && typeof AbortSignal.any === "function") {
      return { signal: AbortSignal.any([userSignal, timeoutSignal]), cleanup: () => {} };
    }
    if (!userSignal && timeoutSignal) {
      return { signal: timeoutSignal, cleanup: () => {} };
    }

    const controller = new AbortController();
    const onUserAbort = () => controller.abort(userSignal?.reason);
    if (userSignal) {
      if (userSignal.aborted) {
        controller.abort(userSignal.reason);
      } else {
        userSignal.addEventListener("abort", onUserAbort, { once: true });
      }
    }
    const timer = setTimeout(() => {
      controller.abort(new DOMException(`Timed out after ${timeoutMs}ms`, "TimeoutError"));
    }, timeoutMs);
    return {
      signal: controller.signal,
      cleanup: () => {
        clearTimeout(timer);
        if (userSignal) userSignal.removeEventListener("abort", onUserAbort);
      },
    };
  }

  async function sendRpcBatch(rpcUrl, calls, userSignal) {
    const payload = calls.map((call, index) => ({
      jsonrpc: "2.0",
      id: index + 1,
      method: call.method,
      params: call.params,
    }));

    const { signal, cleanup } = createCombinedSignal(userSignal, RPC_TIMEOUT_MS);
    try {
      const response = await fetch(rpcUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        signal,
      });

      const retryAfterMs = parseRetryAfterMs(response.headers.get("retry-after"));
      const rawText = await response.text();
      let parsed = null;
      try {
        parsed = JSON.parse(rawText);
      } catch {
        parsed = null;
      }

      if (!response.ok) {
        const rpcErrObj = parsed && !Array.isArray(parsed) ? parsed.error : null;
        const msg = rpcErrObj?.message || `HTTP ${response.status} ${response.statusText || ""}`.trim();
        const rateLimited =
          response.status === 429 ||
          rpcErrObj?.code === -32005 ||
          rpcErrObj?.code === -32011 ||
          isRateLimitMessage(msg);
        throw new RpcError(msg, {
          status: response.status,
          code: rpcErrObj?.code ?? null,
          rateLimited,
          retryAfterMs,
        });
      }

      if (!Array.isArray(parsed)) {
        if (parsed && typeof parsed === "object" && parsed.error) {
          const msg = parsed.error.message || `JSON-RPC error ${parsed.error.code ?? ""}`;
          throw new RpcError(msg, {
            code: parsed.error.code ?? null,
            rateLimited:
              parsed.error.code === -32005 ||
              parsed.error.code === -32011 ||
              isRateLimitMessage(msg),
            retryAfterMs,
          });
        }
        throw new RpcError("RPC did not return a JSON-RPC batch array");
      }

      const byId = new Map();
      for (const item of parsed) {
        if (item && item.id !== undefined) {
          byId.set(String(item.id), item);
        }
      }

      return payload.map((req) => {
        const item = byId.get(String(req.id));
        if (!item) {
          return { error: { code: -32000, message: `Missing batch response item id ${req.id}` } };
        }
        return item;
      });
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        throw err;
      }
      if (err instanceof DOMException && err.name === "TimeoutError") {
        throw new RpcError(`Request timed out after ${RPC_TIMEOUT_MS / 1000}s`, { cause: err });
      }
      if (err instanceof RpcError) {
        throw err;
      }
      throw new RpcError(err?.message || "Network or CORS error calling RPC", { cause: err });
    } finally {
      cleanup();
    }
  }

  function delay(ms, userSignal) {
    return new Promise((resolve, reject) => {
      if (userSignal?.aborted) {
        reject(userSignal.reason);
        return;
      }
      const timer = setTimeout(() => {
        if (userSignal) userSignal.removeEventListener("abort", onAbort);
        resolve();
      }, ms);
      const onAbort = () => {
        clearTimeout(timer);
        reject(userSignal.reason);
      };
      if (userSignal) userSignal.addEventListener("abort", onAbort, { once: true });
    });
  }

  async function sendBatchWithRetry(rpcUrl, calls, userSignal, allowSingleRetry) {
    try {
      return await sendRpcBatch(rpcUrl, calls, userSignal);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") throw err;
      if (allowSingleRetry && err instanceof RpcError && err.rateLimited) {
        await delay(err.retryAfterMs ?? 1200, userSignal);
        return sendRpcBatch(rpcUrl, calls, userSignal);
      }
      throw err;
    }
  }

  async function fetchContractFromRpc(rpcUrl, userSignal, allowSingleRetry) {
    let batchRequests = 0;

    // Batch 1: Contract metadata + chain verification in a single HTTP request
    const metaCalls = [
      { key: "chainId", method: "eth_chainId", params: [] },
      { key: "version", method: "eth_call", params: [{ to: CONTRACT_ADDRESS, data: SELECTORS.VERSION }, "latest"] },
      { key: "nextTaskId", method: "eth_call", params: [{ to: CONTRACT_ADDRESS, data: SELECTORS.nextTaskId }, "latest"] },
      { key: "totalEscrowed", method: "eth_call", params: [{ to: CONTRACT_ADDRESS, data: SELECTORS.totalEscrowed }, "latest"] },
      { key: "feeBps", method: "eth_call", params: [{ to: CONTRACT_ADDRESS, data: SELECTORS.feeBps }, "latest"] },
      { key: "maxTaskAmount", method: "eth_call", params: [{ to: CONTRACT_ADDRESS, data: SELECTORS.maxTaskAmount }, "latest"] },
      { key: "maxTotalEscrowed", method: "eth_call", params: [{ to: CONTRACT_ADDRESS, data: SELECTORS.maxTotalEscrowed }, "latest"] },
      { key: "newTasksPaused", method: "eth_call", params: [{ to: CONTRACT_ADDRESS, data: SELECTORS.newTasksPaused }, "latest"] },
      { key: "reviewWindow", method: "eth_call", params: [{ to: CONTRACT_ADDRESS, data: SELECTORS.reviewWindow }, "latest"] },
      { key: "usdc", method: "eth_call", params: [{ to: CONTRACT_ADDRESS, data: SELECTORS.usdc }, "latest"] },
      { key: "arbiter", method: "eth_call", params: [{ to: CONTRACT_ADDRESS, data: SELECTORS.arbiter }, "latest"] },
      { key: "feeRecipient", method: "eth_call", params: [{ to: CONTRACT_ADDRESS, data: SELECTORS.feeRecipient }, "latest"] },
    ];

    batchRequests += 1;
    const metaResults = await sendBatchWithRetry(rpcUrl, metaCalls, userSignal, allowSingleRetry);

    const byKey = new Map();
    metaCalls.forEach((call, idx) => byKey.set(call.key, metaResults[idx]));

    const requireResult = (key) => {
      const entry = byKey.get(key);
      if (entry.error) {
        const msg = entry.error.message || `RPC error on ${key}`;
        throw new RpcError(`${key}: ${msg}`, {
          code: entry.error.code ?? null,
          rateLimited: isRateLimitMessage(msg),
        });
      }
      if (!entry.result || entry.result === "0x") {
        throw new RpcError(
          `${key} returned empty bytes (0x). Check that this RPC points to Base mainnet (chain ${EXPECTED_CHAIN_ID}).`,
        );
      }
      return entry.result;
    };

    const chainId = Number(BigInt(requireResult("chainId")));
    const version = decodeString(requireResult("version"));
    const nextTaskId = decodeUint256(requireResult("nextTaskId"));
    const totalEscrowed = decodeUint256(requireResult("totalEscrowed"));
    const feeBps = Number(decodeUint256(requireResult("feeBps")));
    const maxTaskAmount = decodeUint256(requireResult("maxTaskAmount"));
    const maxTotalEscrowed = decodeUint256(requireResult("maxTotalEscrowed"));
    const newTasksPaused = decodeBool(requireResult("newTasksPaused"));
    const reviewWindow = decodeUint256(requireResult("reviewWindow"));
    const usdc = decodeAddress(requireResult("usdc"));
    const arbiter = decodeAddress(requireResult("arbiter"));
    const feeRecipient = decodeAddress(requireResult("feeRecipient"));

    const tasks = [];
    const totalTasks = nextTaskId > 1n ? Number(nextTaskId - 1n) : 0;

    // Batch 2+: Chunked getTask(1 .. nextTaskId - 1) batches
    for (let startId = 1; startId <= totalTasks; startId += TASK_BATCH_SIZE) {
      const endId = Math.min(totalTasks, startId + TASK_BATCH_SIZE - 1);
      const taskCalls = [];
      for (let id = startId; id <= endId; id++) {
        taskCalls.push({
          taskId: id,
          method: "eth_call",
          params: [{ to: CONTRACT_ADDRESS, data: encodeGetTaskCalldata(id) }, "latest"],
        });
      }

      batchRequests += 1;
      const taskResults = await sendBatchWithRetry(rpcUrl, taskCalls, userSignal, allowSingleRetry);
      taskCalls.forEach((call, idx) => {
        const entry = taskResults[idx];
        if (entry.error || !entry.result || entry.result === "0x") {
          tasks.push({
            id: BigInt(call.taskId),
            decodeError: entry.error?.message || "Empty task response",
            status: 0,
            statusName: "None",
            amount: 0n,
            deadline: 0n,
            postedAt: 0n,
            submittedAt: 0n,
            feeBpsSnapshot: 0,
            poster: ZERO_ADDRESS,
            worker: ZERO_ADDRESS,
            hasWorker: false,
            specHash: ZERO_HASH,
            resultHash: ZERO_HASH,
            disputeReasonHash: ZERO_HASH,
          });
          return;
        }
        try {
          tasks.push(decodeTask(call.taskId, entry.result));
        } catch (decodeErr) {
          tasks.push({
            id: BigInt(call.taskId),
            decodeError: decodeErr.message,
            status: 0,
            statusName: "None",
            amount: 0n,
            deadline: 0n,
            postedAt: 0n,
            submittedAt: 0n,
            feeBpsSnapshot: 0,
            poster: ZERO_ADDRESS,
            worker: ZERO_ADDRESS,
            hasWorker: false,
            specHash: ZERO_HASH,
            resultHash: ZERO_HASH,
            disputeReasonHash: ZERO_HASH,
          });
        }
      });
    }

    return {
      rpcUrl,
      batchRequests,
      meta: {
        chainId,
        version,
        nextTaskId,
        totalTasks,
        totalEscrowed,
        feeBps,
        maxTaskAmount,
        maxTotalEscrowed,
        newTasksPaused,
        reviewWindow,
        usdc,
        arbiter,
        feeRecipient,
      },
      tasks,
    };
  }

  function validateRpcUrl(rawUrl) {
    const trimmed = String(rawUrl || "").trim();
    if (!trimmed) {
      return { valid: false, error: "Enter an RPC URL." };
    }
    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch {
      return { valid: false, error: "Enter a valid URL starting with https://." };
    }
    const isLocalHttp =
      parsed.protocol === "http:" &&
      (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1" || parsed.hostname === "[::1]");
    if (parsed.protocol !== "https:" && !isLocalHttp) {
      return { valid: false, error: "Only https:// URLs (or localhost http://) are allowed." };
    }
    return { valid: true, url: parsed.toString() };
  }

  // --- DOM Helpers (no innerHTML anywhere) ---
  function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs)) {
      if (value === undefined || value === null || value === false) continue;
      if (key === "className") {
        node.className = value;
      } else if (key === "dataset") {
        for (const [dk, dv] of Object.entries(value)) {
          node.dataset[dk] = dv;
        }
      } else if (key === "text") {
        node.textContent = value;
      } else if (key === "hidden") {
        node.hidden = Boolean(value);
      } else {
        node.setAttribute(key, value === true ? "" : String(value));
      }
    }
    for (const child of children) {
      if (child === undefined || child === null || child === false) continue;
      node.append(typeof child === "string" ? document.createTextNode(child) : child);
    }
    return node;
  }

  function createTruncatedHexNode(hexString, tailChars = 8) {
    const str = String(hexString);
    if (str.length <= tailChars + 6) {
      return el("span", { className: "mono", text: str });
    }
    const splitAt = str.length - tailChars;
    return el(
      "span",
      { className: "hex-trunc" },
      el("span", { className: "hex-head", text: str.slice(0, splitAt) }),
      el("span", { className: "hex-tail", text: str.slice(splitAt) }),
    );
  }

  function createBaseScanAddressLink(address, labelPrefix = "") {
    const href = `${BASESCAN_ORIGIN}/address/${encodeURIComponent(address)}`;
    const link = el(
      "a",
      {
        className: "hex-link",
        href,
        target: "_blank",
        rel: "noopener noreferrer",
      },
      labelPrefix ? `${labelPrefix} ` : null,
      createTruncatedHexNode(address, 6),
    );
    return link;
  }

  function createCopyButton(value, ariaLabel) {
    return el("button", {
      type: "button",
      className: "btn-icon copy-btn",
      dataset: { copy: value },
      "aria-label": ariaLabel,
      text: "Copy",
    });
  }

  function createStatusBadge(statusName) {
    const icon = STATUS_ICONS[statusName] ?? "•";
    return el(
      "span",
      { className: "status-badge", dataset: { status: statusName } },
      el("span", { "aria-hidden": "true", text: icon }),
      el("span", { text: statusName }),
    );
  }

  // --- Application State & UI ---
  function initApp() {
    const state = {
      selectedPreset: PUBLIC_RPCS[0],
      customRpcUrl: "",
      autoFallback: true,
      activeFilter: "All",
      searchQuery: "",
      sortBy: "open-first",
      loading: false,
      board: null,
      inFlightController: null,
      lastDialogTrigger: null,
    };

    const dom = {
      contractVersion: document.getElementById("contract-version"),
      networkName: document.getElementById("network-name"),
      usdcLink: document.getElementById("usdc-basescan-link"),
      statOpenCount: document.getElementById("stat-open-count"),
      statTotalCount: document.getElementById("stat-total-count"),
      statNextId: document.getElementById("stat-next-id"),
      statTotalEscrowed: document.getElementById("stat-total-escrowed"),
      statCaps: document.getElementById("stat-caps"),
      statFee: document.getElementById("stat-fee"),
      statReviewWindow: document.getElementById("stat-review-window"),
      rpcForm: document.getElementById("rpc-form"),
      rpcSelect: document.getElementById("rpc-select"),
      customRpcField: document.getElementById("custom-rpc-field"),
      customRpcInput: document.getElementById("custom-rpc-input"),
      customRpcError: document.getElementById("custom-rpc-error"),
      customRpcActions: document.getElementById("custom-rpc-actions"),
      autoFallback: document.getElementById("auto-fallback"),
      refreshBtn: document.getElementById("refresh-btn"),
      rpcStatusBanner: document.getElementById("rpc-status-banner"),
      rpcStatusText: document.getElementById("rpc-status-text"),
      rpcErrorBanner: document.getElementById("rpc-error-banner"),
      rpcErrorTitle: document.getElementById("rpc-error-title"),
      rpcErrorDetail: document.getElementById("rpc-error-detail"),
      errorRetryBtn: document.getElementById("error-retry-btn"),
      statusFilters: document.querySelector(".status-filters"),
      taskSearch: document.getElementById("task-search"),
      taskSort: document.getElementById("task-sort"),
      tasksCountSummary: document.getElementById("tasks-count-summary"),
      tableRegion: document.getElementById("table-region"),
      tasksTbody: document.getElementById("tasks-tbody"),
      emptyState: document.getElementById("empty-state"),
      emptyStateMessage: document.getElementById("empty-state-message"),
      resetFiltersBtn: document.getElementById("reset-filters-btn"),
      taskDialog: document.getElementById("task-dialog"),
      dialogTitle: document.getElementById("dialog-title"),
      dialogBody: document.getElementById("dialog-body"),
      dialogCloseBtn: document.getElementById("dialog-close-btn"),
      liveAnnouncer: document.getElementById("live-announcer"),
    };

    function announce(message) {
      dom.liveAnnouncer.textContent = "";
      requestAnimationFrame(() => {
        dom.liveAnnouncer.textContent = message;
      });
    }

    function restorePreferences() {
      const params = new URLSearchParams(window.location.search);
      const statusParam = params.get("status");
      if (statusParam && FILTER_STATUSES.includes(statusParam)) {
        state.activeFilter = statusParam;
      }

      let initialRpc = params.get("rpc") || "";
      if (!initialRpc) {
        try {
          initialRpc = localStorage.getItem(STORAGE_KEY_RPC) || "";
        } catch {
          initialRpc = "";
        }
      }

      if (initialRpc) {
        if (PUBLIC_RPCS.includes(initialRpc)) {
          state.selectedPreset = initialRpc;
        } else {
          const check = validateRpcUrl(initialRpc);
          if (check.valid) {
            state.selectedPreset = "custom";
            state.customRpcUrl = check.url;
          }
        }
      }

      dom.rpcSelect.value = state.selectedPreset;
      dom.customRpcInput.value = state.customRpcUrl;
      syncCustomRpcVisibility();
    }

    function persistRpcPreference(url) {
      try {
        localStorage.setItem(STORAGE_KEY_RPC, url);
      } catch {
        // Ignore storage errors in private browsing or restricted contexts
      }
    }

    function syncCustomRpcVisibility() {
      const isCustom = dom.rpcSelect.value === "custom";
      dom.customRpcField.hidden = !isCustom;
      dom.customRpcActions.hidden = !isCustom;
    }

    function setCustomRpcValidationError(message) {
      if (message) {
        dom.customRpcInput.setAttribute("aria-invalid", "true");
        dom.customRpcError.textContent = message;
        dom.customRpcError.hidden = false;
      } else {
        dom.customRpcInput.removeAttribute("aria-invalid");
        dom.customRpcError.textContent = "";
        dom.customRpcError.hidden = true;
      }
    }

    function getCandidateRpcs() {
      if (state.selectedPreset === "custom") {
        const check = validateRpcUrl(state.customRpcUrl);
        if (!check.valid) return { error: check.error, candidates: [] };
        return { error: null, candidates: [check.url] };
      }

      if (!state.autoFallback) {
        return { error: null, candidates: [state.selectedPreset] };
      }
      const rest = PUBLIC_RPCS.filter((url) => url !== state.selectedPreset);
      return { error: null, candidates: [state.selectedPreset, ...rest] };
    }

    async function loadBoard() {
      const { error, candidates } = getCandidateRpcs();
      if (error) {
        setCustomRpcValidationError(error);
        dom.customRpcInput.focus();
        return;
      }
      setCustomRpcValidationError("");

      if (state.inFlightController) {
        state.inFlightController.abort();
      }
      const controller = new AbortController();
      state.inFlightController = controller;

      state.loading = true;
      dom.refreshBtn.disabled = true;
      dom.refreshBtn.textContent = "Refreshing…";
      dom.rpcErrorBanner.hidden = true;
      dom.rpcStatusBanner.dataset.state = "loading";
      dom.rpcStatusText.textContent = `Fetching contract state via JSON-RPC batch (${candidates[0]})…`;

      const failures = [];
      let loaded = null;

      try {
        for (let i = 0; i < candidates.length; i++) {
          const rpcUrl = candidates[i];
          const isOnlyCandidate = candidates.length === 1;
          try {
            loaded = await fetchContractFromRpc(rpcUrl, controller.signal, isOnlyCandidate);
            break;
          } catch (err) {
            if (err instanceof DOMException && err.name === "AbortError") {
              return;
            }
            failures.push({ rpcUrl, message: err.message });
          }
        }

        if (state.inFlightController !== controller) return;

        if (!loaded) {
          const summary = failures.map((f) => `${f.rpcUrl}: ${f.message}`).join(" | ");
          dom.rpcStatusBanner.dataset.state = "error";
          dom.rpcStatusText.textContent = "Unable to reach a Base mainnet RPC endpoint.";
          dom.rpcErrorTitle.textContent = "RPC request failed";
          dom.rpcErrorDetail.textContent =
            `${summary}. Public RPCs may be temporarily rate-limiting requests — wait a few seconds and retry or select a different RPC URL.`;
          dom.rpcErrorBanner.hidden = false;
          if (!state.board) {
            dom.tasksTbody.replaceChildren(
              el(
                "tr",
                { className: "placeholder-row" },
                el("td", { colspan: "7", text: "Failed to load tasks from Base RPC. Retry or switch endpoint above." }),
              ),
            );
            dom.tasksCountSummary.textContent = "Load failed";
          }
          return;
        }

        state.board = loaded;
        const nowUtc = formatUtcTimestamp(BigInt(Math.floor(Date.now() / 1000)))?.display ?? "just now";
        const chainWarn =
          loaded.meta.chainId !== EXPECTED_CHAIN_ID
            ? ` (Warning: RPC reported chain ${loaded.meta.chainId}, expected ${EXPECTED_CHAIN_ID})`
            : "";

        if (failures.length > 0) {
          const failNote = failures.map((f) => `${f.rpcUrl} (${f.message})`).join("; ");
          dom.rpcStatusBanner.dataset.state = "fallback";
          dom.rpcStatusText.textContent =
            `Connected via fallback ${loaded.rpcUrl} (${loaded.batchRequests} batch requests) · ` +
            `Updated ${nowUtc}${chainWarn} · Primary failed: ${failNote}`;
        } else {
          dom.rpcStatusBanner.dataset.state = "ok";
          dom.rpcStatusText.textContent =
            `Connected to ${loaded.rpcUrl} (${loaded.batchRequests} JSON-RPC batch${loaded.batchRequests === 1 ? "" : "es"}) · ` +
            `Updated ${nowUtc}${chainWarn}`;
        }

        renderBoard();
      } finally {
        if (state.inFlightController === controller) {
          state.loading = false;
          dom.refreshBtn.disabled = false;
          dom.refreshBtn.textContent = "Refresh On-Chain State";
        }
      }
    }

    function renderBoard() {
      if (!state.board) return;
      const { meta, tasks } = state.board;

      dom.contractVersion.textContent = meta.version;
      dom.networkName.textContent =
        meta.chainId === EXPECTED_CHAIN_ID
          ? `Base Mainnet (${meta.chainId})`
          : `Chain ${meta.chainId} (Expected ${EXPECTED_CHAIN_ID})`;

      const usdcAddr = meta.usdc || DEFAULT_USDC_ADDRESS;
      dom.usdcLink.href = `${BASESCAN_ORIGIN}/address/${encodeURIComponent(usdcAddr)}`;
      dom.usdcLink.replaceChildren("USDC ", createTruncatedHexNode(usdcAddr, 6));

      const openCount = tasks.filter((t) => t.statusName === "Open").length;
      dom.statOpenCount.textContent = String(openCount);
      dom.statTotalCount.textContent = String(meta.totalTasks);
      dom.statNextId.textContent = `nextTaskId: ${meta.nextTaskId}`;
      dom.statTotalEscrowed.textContent = `${formatUsdc(meta.totalEscrowed)} USDC`;
      dom.statCaps.textContent =
        `Caps: ${formatUsdc(meta.maxTaskAmount)} / task · ${formatUsdc(meta.maxTotalEscrowed)} TVL` +
        (meta.newTasksPaused ? " · PAUSED" : "");
      dom.statFee.textContent = `${meta.feeBps} bps (${(meta.feeBps / 100).toFixed(2)}%)`;
      dom.statReviewWindow.textContent = `Review window: ${formatReviewDuration(meta.reviewWindow)}`;

      renderFilterChips(tasks);
      renderTaskRows(tasks);
    }

    function renderFilterChips(tasks) {
      const counts = new Map();
      for (const statusName of FILTER_STATUSES) counts.set(statusName, 0);
      counts.set("All", tasks.length);
      for (const task of tasks) {
        counts.set(task.statusName, (counts.get(task.statusName) ?? 0) + 1);
      }

      const chips = FILTER_STATUSES.map((statusName) => {
        const count = counts.get(statusName) ?? 0;
        const isActive = state.activeFilter === statusName;
        const classNames = ["filter-chip"];
        if (statusName === "Open") classNames.push("filter-chip--open");

        return el(
          "button",
          {
            type: "button",
            className: classNames.join(" "),
            "aria-pressed": isActive ? "true" : "false",
            dataset: { statusFilter: statusName },
          },
          el("span", { text: statusName }),
          el("span", { className: "chip-count", text: String(count) }),
        );
      });

      dom.statusFilters.replaceChildren(...chips);
    }

    function getFilteredAndSortedTasks(tasks) {
      const query = state.searchQuery.trim().toLowerCase();

      const filtered = tasks.filter((task) => {
        if (state.activeFilter !== "All" && task.statusName !== state.activeFilter) {
          return false;
        }
        if (!query) return true;
        return (
          String(task.id).includes(query) ||
          `#${task.id}`.includes(query) ||
          task.poster.toLowerCase().includes(query) ||
          task.worker.toLowerCase().includes(query) ||
          task.specHash.toLowerCase().includes(query) ||
          task.statusName.toLowerCase().includes(query)
        );
      });

      const compareBigInt = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

      return filtered.toSorted((a, b) => {
        switch (state.sortBy) {
          case "id-asc":
            return compareBigInt(a.id, b.id);
          case "id-desc":
            return compareBigInt(b.id, a.id);
          case "amount-desc": {
            const amtCmp = compareBigInt(b.amount, a.amount);
            return amtCmp !== 0 ? amtCmp : compareBigInt(b.id, a.id);
          }
          case "deadline-asc": {
            const dlCmp = compareBigInt(a.deadline, b.deadline);
            return dlCmp !== 0 ? dlCmp : compareBigInt(b.id, a.id);
          }
          case "open-first":
          default: {
            const aOpen = a.statusName === "Open" ? 0 : 1;
            const bOpen = b.statusName === "Open" ? 0 : 1;
            if (aOpen !== bOpen) return aOpen - bOpen;
            return compareBigInt(b.id, a.id);
          }
        }
      });
    }

    function renderTaskRows(tasks) {
      const visible = getFilteredAndSortedTasks(tasks);
      const nowSeconds = Math.floor(Date.now() / 1000);

      dom.tasksCountSummary.textContent =
        `Showing ${visible.length} of ${tasks.length} ${tasks.length === 1 ? "task" : "tasks"}` +
        (state.activeFilter !== "All" ? ` · Status: ${state.activeFilter}` : "");

      if (tasks.length === 0) {
        dom.tableRegion.hidden = true;
        dom.emptyState.hidden = false;
        dom.emptyStateMessage.textContent = "No tasks have been posted to this contract yet.";
        dom.resetFiltersBtn.hidden = true;
        return;
      }

      if (visible.length === 0) {
        dom.tableRegion.hidden = true;
        dom.emptyState.hidden = false;
        dom.emptyStateMessage.textContent = `No tasks match the current filter (${state.activeFilter}${state.searchQuery.trim() ? ` + "${state.searchQuery.trim()}"` : ""}).`;
        dom.resetFiltersBtn.hidden = false;
        return;
      }

      dom.tableRegion.hidden = false;
      dom.emptyState.hidden = true;

      const rows = visible.map((task) => {
        const isOpen = task.statusName === "Open";
        const isTerminal = TERMINAL_STATUSES.has(task.statusName);
        const deadlineUtc = formatUtcTimestamp(task.deadline);
        const deadlineRel = formatRelativeSeconds(task.deadline, nowSeconds);
        const isPastDeadline = task.deadline > 0n && Number(task.deadline) <= nowSeconds;
        const deadlineExpiredActive = isPastDeadline && (task.statusName === "Open" || task.statusName === "Assigned");

        // Amount cell content
        let amountNote = `${task.feeBpsSnapshot} bps fee snapshot`;
        if (isTerminal && task.amount === 0n) {
          amountNote = "Escrow settled (0 remaining)";
        } else if (isOpen) {
          amountNote = `Claimable · ${task.feeBpsSnapshot} bps fee`;
        }

        // Deadline cell content
        const deadlineChildren = [];
        if (deadlineUtc) {
          deadlineChildren.push(
            el("time", { className: "mono", datetime: deadlineUtc.iso, text: deadlineUtc.display }),
          );
          const relNote = deadlineExpiredActive ? `${deadlineRel} · refundable` : deadlineRel;
          deadlineChildren.push(
            el("span", {
              className: `cell-sub${deadlineExpiredActive ? " cell-sub--warn" : ""}`,
              text: relNote,
            }),
          );
        } else {
          deadlineChildren.push(el("span", { text: "—" }));
        }

        // Worker cell content
        const workerCell = task.hasWorker
          ? el(
              "div",
              { className: "cell-stack" },
              createBaseScanAddressLink(task.worker),
              el("div", { className: "row-actions" }, createCopyButton(task.worker, `Copy worker address for task ${task.id}`)),
            )
          : el(
              "div",
              { className: "cell-stack" },
              el("span", {
                className: isOpen ? "cell-sub--open" : "cell-sub",
                text: isOpen ? "Unassigned (open)" : "Unassigned",
              }),
            );

        // Spec Hash + details cell
        const specCell = el(
          "div",
          { className: "cell-stack" },
          el("code", { className: "hex-link" }, createTruncatedHexNode(task.specHash, 8)),
          el(
            "div",
            { className: "row-actions" },
            createCopyButton(task.specHash, `Copy specHash for task ${task.id}`),
            el("button", {
              type: "button",
              className: "btn-icon details-btn",
              dataset: { taskId: String(task.id) },
              "aria-label": `Inspect full details for task ${task.id}`,
              text: "Details",
            }),
          ),
        );

        const rowAttrs = {
          className: isOpen ? "task-row task-row--open" : "task-row",
        };

        return el(
          "tr",
          rowAttrs,
          el(
            "th",
            { scope: "row" },
            el(
              "div",
              { className: "task-id-cell" },
              el("span", { className: "task-id-num", text: `#${task.id}` }),
              isOpen ? el("span", { className: "cell-sub cell-sub--open", text: "Open bounty" }) : null,
            ),
          ),
          el("td", {}, createStatusBadge(task.statusName)),
          el(
            "td",
            {},
            el(
              "div",
              { className: "cell-stack" },
              el("span", { className: "amount-main", text: `${formatUsdc(task.amount)} USDC` }),
              el("span", { className: "cell-sub", text: amountNote }),
            ),
          ),
          el("td", {}, el("div", { className: "cell-stack" }, ...deadlineChildren)),
          el(
            "td",
            {},
            el(
              "div",
              { className: "cell-stack" },
              createBaseScanAddressLink(task.poster),
              el("div", { className: "row-actions" }, createCopyButton(task.poster, `Copy poster address for task ${task.id}`)),
            ),
          ),
          el("td", {}, workerCell),
          el("td", {}, task.decodeError ? el("span", { className: "cell-sub--warn", text: task.decodeError }) : specCell),
        );
      });

      dom.tasksTbody.replaceChildren(...rows);
    }

    function openTaskDialog(taskIdStr, triggerElement) {
      if (!state.board) return;
      const task = state.board.tasks.find((t) => String(t.id) === String(taskIdStr));
      if (!task) return;

      state.lastDialogTrigger = triggerElement || null;
      const nowSeconds = Math.floor(Date.now() / 1000);
      const deadlineUtc = formatUtcTimestamp(task.deadline);
      const postedUtc = formatUtcTimestamp(task.postedAt);
      const submittedUtc = formatUtcTimestamp(task.submittedAt);

      dom.dialogTitle.textContent = `Task #${task.id} — ${task.statusName}`;

      const formatTimeField = (utcObj, rawSeconds) => {
        if (!utcObj) return "— (not yet set)";
        const rel = formatRelativeSeconds(rawSeconds, nowSeconds);
        return `${utcObj.display} (${rel}) · unix ${rawSeconds}`;
      };

      let reviewWindowNote = null;
      if (task.statusName === "Submitted" && task.submittedAt > 0n && state.board?.meta?.reviewWindow) {
        const finalizesAt = task.submittedAt + state.board.meta.reviewWindow;
        const finUtc = formatUtcTimestamp(finalizesAt);
        const rel = formatRelativeSeconds(finalizesAt, nowSeconds);
        reviewWindowNote = finUtc
          ? `${finUtc.display} (${rel})`
          : `unix ${finalizesAt}`;
      }

      const list = el(
        "dl",
        { className: "detail-list" },
        el("dt", { text: "Task ID" }),
        el("dd", { className: "mono", text: `#${task.id}` }),
        el("dt", { text: "Status" }),
        el("dd", {}, createStatusBadge(task.statusName), ` (enum ${task.status})`),
        el("dt", { text: "Escrowed Amount" }),
        el(
          "dd",
          { className: "mono" },
          `${formatUsdc(task.amount)} USDC (${task.amount} base units)`,
          TERMINAL_STATUSES.has(task.statusName) && task.amount === 0n
            ? " — contract zeroes task.amount when settled"
            : "",
        ),
        el("dt", { text: "Fee Snapshot" }),
        el("dd", { className: "mono", text: `${task.feeBpsSnapshot} bps (${(task.feeBpsSnapshot / 100).toFixed(2)}%)` }),
        el("dt", { text: "Deadline" }),
        el("dd", { className: "mono", text: formatTimeField(deadlineUtc, task.deadline) }),
        el("dt", { text: "Posted At" }),
        el("dd", { className: "mono", text: formatTimeField(postedUtc, task.postedAt) }),
        el("dt", { text: "Submitted At" }),
        el("dd", { className: "mono", text: formatTimeField(submittedUtc, task.submittedAt) }),
        reviewWindowNote ? el("dt", { text: "Review Ends" }) : null,
        reviewWindowNote ? el("dd", { className: "mono", text: reviewWindowNote }) : null,
        el("dt", { text: "Poster" }),
        el(
          "dd",
          { className: "mono-row" },
          el(
            "a",
            {
              href: `${BASESCAN_ORIGIN}/address/${encodeURIComponent(task.poster)}`,
              target: "_blank",
              rel: "noopener noreferrer",
              className: "mono",
              text: task.poster,
            },
          ),
          createCopyButton(task.poster, `Copy poster address for task ${task.id}`),
        ),
        el("dt", { text: "Worker" }),
        el(
          "dd",
          { className: "mono-row" },
          task.hasWorker
            ? el(
                "a",
                {
                  href: `${BASESCAN_ORIGIN}/address/${encodeURIComponent(task.worker)}`,
                  target: "_blank",
                  rel: "noopener noreferrer",
                  className: "mono",
                  text: task.worker,
                },
              )
            : el("span", { text: `Unassigned (${ZERO_ADDRESS})` }),
          task.hasWorker ? createCopyButton(task.worker, `Copy worker address for task ${task.id}`) : null,
        ),
        el("dt", { text: "specHash" }),
        el(
          "dd",
          { className: "mono-row" },
          el("code", { text: task.specHash }),
          createCopyButton(task.specHash, `Copy specHash for task ${task.id}`),
        ),
        el("dt", { text: "resultHash" }),
        el(
          "dd",
          { className: "mono-row" },
          el("code", { text: task.resultHash === ZERO_HASH ? "— (none)" : task.resultHash }),
          task.resultHash !== ZERO_HASH ? createCopyButton(task.resultHash, `Copy resultHash for task ${task.id}`) : null,
        ),
        el("dt", { text: "disputeReasonHash" }),
        el(
          "dd",
          { className: "mono-row" },
          el("code", { text: task.disputeReasonHash === ZERO_HASH ? "— (none)" : task.disputeReasonHash }),
          task.disputeReasonHash !== ZERO_HASH
            ? createCopyButton(task.disputeReasonHash, `Copy disputeReasonHash for task ${task.id}`)
            : null,
        ),
      );

      dom.dialogBody.replaceChildren(list);
      dom.taskDialog.showModal();
    }

    async function copyToClipboard(text, button) {
      let copied = false;
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        try {
          await navigator.clipboard.writeText(text);
          copied = true;
        } catch {
          copied = false;
        }
      }
      if (!copied) {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.setAttribute("readonly", "");
        ta.className = "visually-hidden";
        document.body.append(ta);
        ta.select();
        try {
          copied = document.execCommand("copy");
        } catch {
          copied = false;
        }
        ta.remove();
      }
      if (copied && button) {
        const previous = button.textContent;
        button.textContent = "Copied";
        announce(`Copied ${text} to clipboard.`);
        setTimeout(() => {
          button.textContent = previous;
        }, 1400);
      }
    }

    // --- Event Wiring ---
    dom.rpcSelect.addEventListener("change", () => {
      state.selectedPreset = dom.rpcSelect.value;
      syncCustomRpcVisibility();
      setCustomRpcValidationError("");

      if (state.selectedPreset !== "custom") {
        persistRpcPreference(state.selectedPreset);
        loadBoard();
      } else {
        dom.customRpcInput.focus();
      }
    });

    dom.customRpcInput.addEventListener("input", () => {
      setCustomRpcValidationError("");
    });

    dom.rpcForm.addEventListener("submit", (event) => {
      event.preventDefault();
      if (state.selectedPreset === "custom") {
        const check = validateRpcUrl(dom.customRpcInput.value);
        if (!check.valid) {
          setCustomRpcValidationError(check.error);
          dom.customRpcInput.focus();
          return;
        }
        state.customRpcUrl = check.url;
        dom.customRpcInput.value = check.url;
        persistRpcPreference(check.url);
      }
      loadBoard();
    });

    dom.autoFallback.addEventListener("change", () => {
      state.autoFallback = dom.autoFallback.checked;
    });

    dom.refreshBtn.addEventListener("click", () => loadBoard());
    dom.errorRetryBtn.addEventListener("click", () => loadBoard());

    dom.statusFilters.addEventListener("click", (event) => {
      const btn = event.target.closest("button[data-status-filter]");
      if (!btn || !state.board) return;
      state.activeFilter = btn.dataset.statusFilter;
      renderBoard();
      announce(`Filtered to ${state.activeFilter} tasks.`);
    });

    dom.taskSearch.addEventListener("input", () => {
      state.searchQuery = dom.taskSearch.value;
      if (state.board) renderTaskRows(state.board.tasks);
    });

    dom.taskSort.addEventListener("change", () => {
      state.sortBy = dom.taskSort.value;
      if (state.board) renderTaskRows(state.board.tasks);
    });

    dom.resetFiltersBtn.addEventListener("click", () => {
      state.activeFilter = "All";
      state.searchQuery = "";
      dom.taskSearch.value = "";
      if (state.board) renderBoard();
    });

    document.addEventListener("click", (event) => {
      const copyBtn = event.target.closest("button.copy-btn[data-copy]");
      if (copyBtn) {
        copyToClipboard(copyBtn.dataset.copy, copyBtn);
        return;
      }

      const detailsBtn = event.target.closest("button.details-btn[data-task-id]");
      if (detailsBtn) {
        openTaskDialog(detailsBtn.dataset.taskId, detailsBtn);
      }
    });

    dom.dialogCloseBtn.addEventListener("click", () => {
      dom.taskDialog.close();
    });

    dom.taskDialog.addEventListener("close", () => {
      if (state.lastDialogTrigger && state.lastDialogTrigger.isConnected) {
        state.lastDialogTrigger.focus();
      }
      state.lastDialogTrigger = null;
    });

    restorePreferences();
    loadBoard();
  }

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", initApp);
    } else {
      initApp();
    }
  }

  // Expose pure helpers safely for automated verification under Node without polluting browser globals
  if (typeof globalThis !== "undefined" && typeof window === "undefined") {
    globalThis.__SIC_TASK_BOARD__ = {
      CONTRACT_ADDRESS,
      PUBLIC_RPCS,
      SELECTORS,
      STATUS_NAMES,
      keccak256Hex,
      toChecksumAddress,
      encodeGetTaskCalldata,
      decodeUint256,
      decodeBool,
      decodeAddress,
      decodeString,
      decodeTask,
      formatUsdc,
      formatUtcTimestamp,
      formatRelativeSeconds,
      validateRpcUrl,
      sendRpcBatch,
      fetchContractFromRpc,
    };
  }
})();
