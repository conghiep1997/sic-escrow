# SIC Escrow Security & Logic Review (`src/SICEscrow.sol` & `contracts/SICEscrowV04.sol`)

**Scope & Context**
- **Primary Bounty #1 Target (`siccfo/sic-escrow#1`):** `src/SICEscrow.sol` (`SICEscrow-0.3.0`), deployed at `0x6a156bb17046cb941b79ac7691b242163f98a472` on Base mainnet (chain ID `8453`).
- **Workspace Prototype Target (`contracts/`):** `contracts/SICEscrowV04.sol` (`SICEscrow-0.4.0-draft`, un-deployed testnet prototype).
- **Supporting Contracts Reviewed:** `src/SicSupportedChain.sol`, `src/MockUSDC.sol`, `script/DeployBaseSepolia.s.sol`.
- **Methodology:** Manual line-by-line static security, state-machine, arithmetic, access-control, and ERC-20/Circle USDC integration review against `SECURITY_REVIEW.md`, `README.md`, `BOUNTY.md`, and `docs/design/v0.4.md`. *(Note: `forge` is not installed in this local environment and `lib/` dependencies are not fetched, so findings below are verified by static inspection rather than local Foundry execution.)*
- **On-Chain Bounty #1 Status Note:** Per issue `#1` comments, Bounty #1 (on-chain task ID `2`) has already received multiple external submissions (`0x93Be...e867` / `xiaogui917` on-chain, PR #9, PR #12). Prior disclosures in `SECURITY_REVIEW.md` and `README.md` ("Known limitations") are explicitly flagged below so novel vs. previously acknowledged risks are clear.

---

## Executive Summary & Findings Matrix

Overall, core accounting arithmetic (`_applyBps`, `_preview`, `_close`), fee-cap enforcement (`MAX_FEE_BPS = 99`), `feeBpsSnapshot` isolation, `SafeERC20` short-transfer balance verification (`AmountNotReceived`), and `nonReentrant` CEI ordering hold cleanly across both v0.3.0 and v0.4.0-draft.

However, significant **custody-cap, bounty state-machine, liveness, and ERC-20/smart-account compatibility** flaws exist—most notably **three new High-severity flaws introduced in `contracts/SICEscrowV04.sol`** alongside unresolved liveness/griefing gaps shared with `src/SICEscrow.sol`.

| ID | Severity | Affected Contract(s) | Summary | Prior Disclosure Status |
| --- | --- | --- | --- | --- |
| **H-01** | **High** | `contracts/SICEscrowV04.sol` | `ABSOLUTE_MAX_TVL` (`1,000 USDC`) cap bypassed because `claimableTotal` is excluded from cap checks | **New (v0.4)** |
| **H-02** | **High** | `contracts/SICEscrowV04.sol` | `selectSubmission` does not bind `expectedResultHash`, allowing worker proposal hash bait-and-switch | **New (v0.4)** |
| **H-03** | **High** | `contracts/SICEscrowV04.sol` | `selectSubmission` reverts after `task.deadline`, locking posters out of selecting deadline submissions | **New (v0.4)** |
| **H-04** | **High** | `src/SICEscrow.sol`, `contracts/SICEscrowV04.sol` | Permanent fund lock in `Status.Disputed` (no dispute timeout); amplified by arbitrary `taskArbiter` in v0.4 | Disclosed in `F-05` (v0.3); **unresolved in v0.4** |
| **H-05** | **High** | `src/SICEscrow.sol` | Blacklisted `poster` (undocumented), `worker`, or `feeRecipient` locks funds or breaks permissionless `finalizeTask` | Partially disclosed (`F-07`, PR #9/#12); fixed in v0.4 |
| **M-01** | **Medium** | `src/SICEscrow.sol`, `contracts/SICEscrowV04.sol` | `cancelTask` front-run + immediate dummy `submitResult` bypasses `refundTask` and starts early `reviewWindow` payout clock | Goes beyond `F-06` |
| **M-02** | **Medium** | `contracts/SICEscrowV04.sol` | `claimFor` rejects smart-contract wallets (missing ERC-1271), lacks nonce cancellation, and caches `DOMAIN_SEPARATOR` | **New (v0.4)** |
| **M-03** | **Medium** | `contracts/SICEscrowV04.sol` | Zero-stake bounty `cancelTask` griefing (`ProposalsPending`) and `taskArbiter == poster` early-refund bypass | **New (v0.4)** |
| **M-04** | **Medium** | `src/SICEscrow.sol`, `contracts/SICEscrowV04.sol` | Unbounded `deadline` (`uint64`) allows multi-century / permanent fund & TVL-cap lockup upon assignment | Partially noted in `F-06` |
| **L-01** | **Low** | `src/SICEscrow.sol`, `contracts/SICEscrowV04.sol` | Single-step `Ownable` and active `renounceOwnership()` risk permanent loss of `setFeeRecipient` and pause recovery | **Unnoted** |
| **L-02** | **Low** | `contracts/SICEscrowV04.sol` | `previewResolve` removed; `paymentChallenge` omits `feeBpsSnapshot`, `reviewWindow`, and `submittedAt` | **New (v0.4)** |
| **L-03** | **Low** | `src/SICEscrow.sol`, `contracts/SICEscrowV04.sol` | v0.3 misses `arbiter == address(this)` check; v0.4 `postAndAssign` permits `taskArbiter_ == worker_` | Minor validation gap |

---

## High-Severity Findings

### [H-01] `SICEscrowV04.sol`: `ABSOLUTE_MAX_TVL` (`1,000 USDC`) Custody Cap Is Bypassed via `claimableTotal`

- **Contract & Lines:** `contracts/SICEscrowV04.sol` — `ABSOLUTE_MAX_TVL` ([L27](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L27)), `totalEscrowed` / `claimableTotal` ([L169-L175](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L169-L175)), `setMaxTotalEscrowed` ([L433-L440](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L433-L440)), `_open` ([L504-L506](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L504-L506)), `_close` ([L564-L567](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L564-L567)).
- **Description:**
  In `SICEscrowV04`, settling, cancelling, or refunding a task no longer transfers USDC out of the contract. Instead, it decrements `totalEscrowed` and credits `claimableTotal` (`contracts/SICEscrowV04.sol#L174`: *"Together with `totalEscrowed` this is the contract's liability"*). However, `_open` and `setMaxTotalEscrowed` only check `totalEscrowed`, ignoring `claimableTotal`:
  ```solidity
  // contracts/SICEscrowV04.sol:504-506
  if (totalEscrowed + amount > maxTotalEscrowed) {
      revert AmountExceedsTvlCap(totalEscrowed + amount, maxTotalEscrowed);
  }
  ```
- **Step-by-Step Trace:**
  1. `maxTotalEscrowed` is `1_000e6` (1,000 USDC) and `maxTaskAmount` is `100e6` (100 USDC).
  2. A user calls `postTask(100e6, deadline, specHash, address(0))` 10 times. `totalEscrowed == 1_000e6`, `claimableTotal == 0`, USDC balance == `1_000e6`.
  3. The user immediately calls `cancelTask` on all 10 tasks without calling `claim()`.
  4. Now `totalEscrowed == 0`, `claimableTotal == 1_000e6`, and the contract **still holds `1,000e6` USDC**.
  5. Steps 2–3 can be repeated indefinitely. After 100 cycles, `totalEscrowed == 0` while `claimableTotal == 100_000e6` (**100,000 USDC** held in custody, 100x above `ABSOLUTE_MAX_TVL`).
- **Impact:** Breaks the protocol's core safety invariant that an unaudited deployment cannot custody more than `ABSOLUTE_MAX_TVL` (`1,000 USDC`). Any bug in `_claim` or `claimFor` would put unbounded USDC at risk.
- **Architectural Tradeoff & Recommended Fix:**
  Counting `claimableTotal` inside `maxTotalEscrowed` alone creates a secondary DoS vector: if blacklisted or lost-key creditors leave `1,000 USDC` unclaimed in `claimable`, new tasks could never be posted. To solve both cleanly:
  1. Enforce a hard **total custody ceiling** (`ABSOLUTE_MAX_CUSTODY`, e.g., `2_000e6` or `ABSOLUTE_MAX_TVL`) covering `totalEscrowed + claimableTotal` in `_open`, AND
  2. Either track `claimableTotal` in a separate bounded cap (`maxClaimableTotal`) with a permissionless or owner-invocable stale-claim expiry (e.g., 180+ days unclaimed -> configurable fallback or sweep only for expired credits), OR require `totalEscrowed + claimableTotal + amount <= maxTotalEscrowed` if the protocol strictly requires <= `1,000 USDC` total balance at risk.
  ```solidity
  uint256 public constant ABSOLUTE_MAX_TOTAL_CUSTODY = 2_000e6; // or enforce maxTotalEscrowed on sum

  function _open(...) internal returns (uint256 taskId) {
      ...
      uint256 nextLiability = totalEscrowed + claimableTotal + amount;
      if (nextLiability > ABSOLUTE_MAX_TOTAL_CUSTODY) {
          revert AmountExceedsCustodyCap(nextLiability, ABSOLUTE_MAX_TOTAL_CUSTODY);
      }
      if (totalEscrowed + amount > maxTotalEscrowed) {
          revert AmountExceedsTvlCap(totalEscrowed + amount, maxTotalEscrowed);
      }
  ```

---

### [H-02] `SICEscrowV04.sol`: `selectSubmission` Does Not Pin `expectedResultHash`, Enabling Proposal Bait-and-Switch Front-Running

- **Contract & Lines:** `contracts/SICEscrowV04.sol` — `submitProposal` ([L274-L284](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L274-L284)), `selectSubmission` ([L287-L301](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L287-L301)).
- **Description:**
  `submitProposal(taskId, resultHash)` allows a proposer to overwrite `proposals[taskId][msg.sender]` at any time while `task.status == Status.Open` and `block.timestamp <= task.deadline`. However, `selectSubmission(uint256 taskId, address worker_)` does not take or verify the specific `resultHash` that the poster evaluated:
  ```solidity
  // contracts/SICEscrowV04.sol:287-298
  function selectSubmission(uint256 taskId, address worker_) external nonReentrant {
      ...
      bytes32 resultHash = proposals[taskId][worker_];
      if (resultHash == bytes32(0)) revert NoProposal();
      task.worker = worker_;
      task.resultHash = resultHash;
  ```
- **Step-by-Step Trace:**
  1. Poster creates a 100 USDC bounty via `postBounty`.
  2. Proposer `W` calls `submitProposal(id, validResultHash)` and shares the valid off-chain deliverable.
  3. Poster inspects the deliverable, confirms `keccak256(work) == validResultHash`, and submits `selectSubmission(id, W)` (or a batched transaction `selectSubmission` + `acceptTask`).
  4. `W` observes `selectSubmission(id, W)` before inclusion (or races it) and submits `submitProposal(id, garbageHash)` with higher priority fee.
  5. `selectSubmission` reads `proposals[id][W] == garbageHash`, locks `task.resultHash = garbageHash`, and moves the task to `Status.Submitted`.
  6. If the poster immediately calls `acceptTask` or assumes the already-reviewed work was selected and misses the `reviewWindow`, `W` is paid 99.5 USDC while the on-chain `resultHash` points to unreviewed/invalid content (also undermining hash-anchored dispute evidence).
- **Recommended Fix:**
  Require the caller of `selectSubmission` to specify the exact `expectedResultHash` they reviewed:
  ```solidity
  error ProposalHashMismatch(bytes32 expected, bytes32 actual);

  function selectSubmission(uint256 taskId, address worker_, bytes32 expectedResultHash) external nonReentrant {
      Task storage task = _requireTask(taskId);
      if (!task.bounty) revert NotBounty();
      if (msg.sender != task.poster) revert NotPoster();
      if (task.status != Status.Open) revert InvalidStatus(task.status);
      if (block.timestamp > task.deadline) revert DeadlinePassed(); // see [H-03] for post-deadline selection window
      bytes32 resultHash = proposals[taskId][worker_];
      if (resultHash == bytes32(0)) revert NoProposal();
      if (resultHash != expectedResultHash) revert ProposalHashMismatch(expectedResultHash, resultHash);
      ...
  }
  ```

---

### [H-03] `SICEscrowV04.sol`: Bounty `selectSubmission` Reverts After `task.deadline`, Blocking Selection of Deadline Submissions

- **Contract & Lines:** `contracts/SICEscrowV04.sol` — `submitProposal` ([L279](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L279)), `selectSubmission` ([L292](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L292)), `refundTask` ([L359-L362](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L359-L362)).
- **Description:**
  Workers can legitimately submit proposals right up to `block.timestamp == task.deadline` (`L279`). Yet `selectSubmission` uses the exact same cutoff (`if (block.timestamp > task.deadline) revert DeadlinePassed();`, `L292`), and `refundTask` opens immediately at `block.timestamp > task.deadline` (`L362`).
- **Step-by-Step Trace:**
  1. Poster posts a bounty with `deadline = T + 7 days`.
  2. Workers spend 7 days completing the work and call `submitProposal` near `T + 7 days` (e.g., at `T + 7 days - 30 seconds`).
  3. Poster inspects proposals after the submission window closes at `T + 7 days + 1 hour` and calls `selectSubmission(taskId, winner)`.
  4. `selectSubmission` permanently reverts with `DeadlinePassed()`, even though `proposalCount[taskId] > 0` and valid proposals exist on-chain.
  5. Conversely, if the poster calls `selectSubmission` early (before `deadline`) to avoid `DeadlinePassed()`, workers still working within the advertised deadline are unfairly excluded.
- **Impact:** Breaks the bounty workflow whenever submissions arrive close to the deadline; forces valid bounties into `refundTask` and prevents paying winning workers via the escrow.
- **Recommended Fix:**
  Add a dedicated `selectionWindow` (immutable or constant, e.g., `uint64 public immutable selectionWindow`, or reuse `reviewWindow`) for bounties so proposals close at `task.deadline`, selection stays open until `task.deadline + selectionWindow`, and `refundTask` cannot run on an `Open` bounty until after `task.deadline + selectionWindow`:
  ```solidity
  // In selectSubmission:
  if (block.timestamp > uint256(task.deadline) + uint256(selectionWindow)) revert DeadlinePassed();

  // In refundTask:
  uint256 refundAt = (task.bounty && task.status == Status.Open && proposalCount[taskId] > 0)
      ? uint256(task.deadline) + uint256(selectionWindow)
      : uint256(task.deadline);
  if (block.timestamp <= refundAt) revert DeadlineNotReached();
  ```

---

### [H-04] `SICEscrow.sol` & `SICEscrowV04.sol`: Permanent Fund Lock in `Status.Disputed` (No Timeout or Arbiter Escape Hatch)

- **Contract & Lines:**
  - `src/SICEscrow.sol`: `disputeTask` ([L299-L310](file:///D:/Projects/earn-radar/workspaces/sic-escrow/src/SICEscrow.sol#L299-L310)), `resolveDispute` ([L315-L331](file:///D:/Projects/earn-radar/workspaces/sic-escrow/src/SICEscrow.sol#L315-L331)), `acceptTask` ([L279](file:///D:/Projects/earn-radar/workspaces/sic-escrow/src/SICEscrow.sol#L279)), `finalizeTask` ([L290](file:///D:/Projects/earn-radar/workspaces/sic-escrow/src/SICEscrow.sol#L290)), `refundTask` ([L337](file:///D:/Projects/earn-radar/workspaces/sic-escrow/src/SICEscrow.sol#L337)), `cancelTask` ([L354](file:///D:/Projects/earn-radar/workspaces/sic-escrow/src/SICEscrow.sol#L354)).
  - `contracts/SICEscrowV04.sol`: `disputeTask` ([L330-L339](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L330-L339)), `resolveDispute` ([L341-L357](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L341-L357)), `_arbiterOf` ([L586-L588](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L586-L588)).
- **Prior Disclosure:** Acknowledged as `F-05` ("Accepted") in `SECURITY_REVIEW.md` for v0.3.0; **still unfixed in `SICEscrowV04.sol`**, where optional per-task `taskArbiter_` significantly widens the blast radius (a mistyped, contract, or abandoned `taskArbiter_` bricks disputes on that task without affecting the global arbiter).
- **Step-by-Step Trace:**
  1. Task reaches `Status.Submitted` (any amount up to `100e6`).
  2. During `reviewWindow`, either `poster` or `worker` calls `disputeTask(taskId, reasonHash)` -> `status = Status.Disputed`.
  3. The immutable `arbiter` (or per-task `taskArbiter` in v0.4) loses its key, is a non-signing contract, or refuses to act.
  4. At all future timestamps: `acceptTask`, `finalizeTask`, `disputeTask` revert `InvalidStatus(Disputed)`, `refundTask` reverts `NotRefundable(Disputed)`, and `cancelTask` reverts `NotCancellable(Disputed)`.
  5. Funds are permanently locked and `totalEscrowed` permanently consumes TVL-cap headroom.
- **Recommended Fix:**
  Record `uint64 disputedAt` in `Task` inside `disputeTask`, introduce `DISPUTE_TIMEOUT` (e.g., `14 days` or `30 days`), and add a permissionless `expireDispute(uint256 taskId)` function that settles via a deterministic fallback rule (e.g., 50/50 split or refund to poster) if `arbiter` has not resolved by `disputedAt + DISPUTE_TIMEOUT`:
  ```solidity
  uint64 public constant DISPUTE_TIMEOUT = 14 days;

  function expireDispute(uint256 taskId) external nonReentrant {
      Task storage task = _requireTask(taskId);
      if (task.status != Status.Disputed) revert InvalidStatus(task.status);
      if (block.timestamp < uint256(task.disputedAt) + DISPUTE_TIMEOUT) revert DisputeTimeoutNotElapsed();
      uint256 amount = task.amount;
      uint256 workerGross = _applyBps(amount, 5_000); // or 0 / 10_000 per protocol policy
      _close(taskId, task, workerGross, workerGross == 0 ? Status.Refunded : Status.Resolved);
  }
  ```

---

### [H-05] `SICEscrow.sol` (v0.3.0): Push Transfers Lock Funds or Break Permissionless Settlement on Circle USDC Blacklists

- **Contract & Lines:** `src/SICEscrow.sol` — `refundTask` ([L347](file:///D:/Projects/earn-radar/workspaces/sic-escrow/src/SICEscrow.sol#L347)), `cancelTask` ([L363](file:///D:/Projects/earn-radar/workspaces/sic-escrow/src/SICEscrow.sol#L363)), `_pay` ([L512-L517](file:///D:/Projects/earn-radar/workspaces/sic-escrow/src/SICEscrow.sol#L512-L517)).
- **Prior Disclosure & New Unnoted Vectors:**
  `SECURITY_REVIEW.md` (`F-07`) and `README.md` (PR #9, PR #12) document blacklisted `feeRecipient` and blacklisted `worker` *after* `reviewWindow`. Two additional vectors in v0.3.0 are undocumented:
  1. **Blacklisted `poster`:** `cancelTask`, `refundTask`, and any `resolveDispute` split with `workerShareBps < 10_000` (`posterRefund > 0`) all push USDC directly to `poster` (`L347`, `L363`, `L515`). If `poster` is blacklisted by Circle USDC, the poster cannot cancel or recover refunds, `refundTask` cannot free `totalEscrowed` TVL headroom, and the arbiter cannot execute partial splits—only a 100% worker payout (`workerShareBps == 10_000`) succeeds.
  2. **Blacklisted `worker` *during* `reviewWindow`:** `README.md` notes the arbiter can refund the poster in full during the review window, which is true only for `workerShareBps == 0` (or `workerGross == 0`). Any partial split (`workerNet > 0`) reverts at `L514`.
  3. **Blacklisted `feeRecipient` breaks permissionless `finalizeTask`:** Relying on owner rotation (`setFeeRecipient`) fails whenever the owner is offline or shares the blacklisted key.
- **Recommended Fix:**
  Migrate settlement to pull accounting (`claimable` + `claim(to, amount)` / `claimFor`) as prototyped in `contracts/SICEscrowV04.sol` (with the ERC-1271 and cap fixes in `[H-01]` and `[M-02]`).

---

## Medium-Severity Findings

### [M-01] `SICEscrow.sol` & `SICEscrowV04.sol`: `claimTask` Front-Run + Immediate Dummy `submitResult` Trumps `deadline` and Arms Auto-Payout (`finalizeTask`)

- **Contract & Lines:**
  - `src/SICEscrow.sol`: `claimTask` ([L250-L252](file:///D:/Projects/earn-radar/workspaces/sic-escrow/src/SICEscrow.sol#L250-L252)), `submitResult` ([L261-L273](file:///D:/Projects/earn-radar/workspaces/sic-escrow/src/SICEscrow.sol#L261-L273)), `finalizeTask` ([L288-L296](file:///D:/Projects/earn-radar/workspaces/sic-escrow/src/SICEscrow.sol#L288-L296)), `refundTask` ([L335-L348](file:///D:/Projects/earn-radar/workspaces/sic-escrow/src/SICEscrow.sol#L335-L348)), `cancelTask` ([L351-L364](file:///D:/Projects/earn-radar/workspaces/sic-escrow/src/SICEscrow.sol#L351-L364)).
  - `contracts/SICEscrowV04.sol`: Non-bounty `postTask`/`claimTask`/`submitResult`/`cancelTask` path ([L261-L264](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L261-L264), [L303-L314](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L303-L314), [L372-L384](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L372-L384)).
- **Description:**
  `SECURITY_REVIEW.md` `F-06` notes only that a passive claimer can lock funds until `deadline` (`Status.Assigned`). In reality, a malicious claimer can immediately advance the task to `Status.Submitted` with an arbitrary `bytes32(uint256(1))` hash—including by front-running a poster's `cancelTask` transaction.
- **Step-by-Step Trace:**
  1. Poster creates an open task (`postTask`) with `deadline = T + 30 days` and `reviewWindow = 3 days` (or `60 seconds` if configured at `MIN_REVIEW_WINDOW`).
  2. Poster broadcasts `cancelTask(id)` (or simply leaves the open task unattended expecting no action until closer to the 30-day deadline).
  3. Attacker executes `claimTask(id)` followed immediately by `submitResult(id, bytes32(uint256(1)))`.
  4. Poster's `cancelTask(id)` reverts (`NotCancellable`).
  5. `refundTask(id)` is permanently disabled (`NotRefundable(Status.Submitted)`), even after `deadline`.
  6. At `T + reviewWindow` (**before** the 30-day `deadline` expires), if the poster has not spotted the dummy submission and spent gas on `disputeTask`, anyone can call `finalizeTask(id)` and pay the attacker 99.5%+ of the escrow for zero work.
- **Recommended Fix:**
  - Prefer `postBounty` (with `[H-02]`/`[H-03]` fixes) or `postAndAssign` for competitive/hired tasks instead of open `claimTask`.
  - If open `claimTask` is retained, consider removing `postTask` open claims or gating `finalizeTask` when `resultHash` was submitted without off-chain poster acknowledgment, and never deploy with near-`MIN_REVIEW_WINDOW` (`60` seconds) values in production.

---

### [M-02] `SICEscrowV04.sol`: `claimFor` Rejects Smart-Contract Creditors (Missing ERC-1271), Lacks Nonce Cancellation, and Uses Immutable `DOMAIN_SEPARATOR`

- **Contract & Lines:** `contracts/SICEscrowV04.sol` — `DOMAIN_SEPARATOR` ([L161](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L161), [L213-L221](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L213-L221)), `claimFor` ([L392-L402](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L392-L402)), `claimDigest` ([L483-L487](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L483-L487)).
- **Description:**
  1. `claimFor` validates signatures solely via `ECDSA.recover(digest, signature)` (`L398`). Smart-contract wallets (Gnosis Safe, Coinbase Smart Wallet, ERC-4337 agent accounts) cannot produce EOA signatures matching their contract address, so `claimFor` always reverts with `BadClaimSignature()` for contract creditors.
  2. There is no `invalidateNonce()` function and `claim()` does not increment `claimNonce[msg.sender]`. If a creditor signs a partial `claimFor` authorization (e.g., for `50 USDC` out of `100 USDC`) with a long `expiry`, they cannot revoke it without draining `claimable` below `50 USDC`.
  3. `DOMAIN_SEPARATOR` is cached as an `immutable` in the constructor and EIP-5267 (`eip712Domain()`) is not implemented, breaking cross-fork replay protection if `block.chainid` changes and hindering wallet EIP-712 introspection.
- **Recommended Fix:**
  Inherit OpenZeppelin `EIP712("SICEscrow", "0.4.0")`, use `SignatureChecker.isValidSignatureNow(creditor, digest, signature)` (keeping `nonReentrant` and incrementing `claimNonce[creditor]` before `_claim`), and add a nonce-bump helper:
  ```solidity
  import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
  import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";

  function claimFor(address creditor, address to, uint256 amount, uint64 expiry, bytes calldata signature)
      external
      nonReentrant
  {
      if (block.timestamp > expiry) revert ClaimExpired();
      bytes32 digest = claimDigest(creditor, to, amount, expiry);
      if (!SignatureChecker.isValidSignatureNow(creditor, digest, signature)) revert BadClaimSignature();
      claimNonce[creditor] += 1;
      _claim(creditor, to, amount);
  }

  function invalidateClaimNonce() external {
      claimNonce[msg.sender] += 1;
      emit ClaimNonceInvalidated(msg.sender, claimNonce[msg.sender]);
  }
  ```

---

### [M-03] `SICEscrowV04.sol`: Bounty `cancelTask` Griefing and `ProposalsPending` / `taskArbiter` Early-Refund Bypass

- **Contract & Lines:** `contracts/SICEscrowV04.sol` — `submitProposal` ([L274-L284](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L274-L284)), `cancelTask` ([L372-L384](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L372-L384)), `refundTask` ([L359-L370](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L359-L370)), `_open` ([L509](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L509)).
- **Description:**
  1. **Zero-stake cancel griefing:** Any non-poster address can call `submitProposal(taskId, keccak256("spam"))` on an open bounty at zero USDC cost, incrementing `proposalCount[taskId]` and blocking `cancelTask` (`ProposalsPending()`) until `deadline`.
  2. **Self-arbitrated `ProposalsPending` bypass & free-option risk:** `_open` allows `taskArbiter_ == msg.sender` (poster). A poster who sets `taskArbiter_ == poster` can bypass `ProposalsPending` before `deadline` via: `sybil.submitProposal` -> `poster.selectSubmission(id, sybil)` -> `poster.disputeTask` -> `poster.resolveDispute(id, 0)` -> immediate 100% refund with zero fee. Even without `ProposalsPending` bypass, a poster with a neutral arbiter can inspect all off-chain bounty work, ignore `selectSubmission`, wait until `deadline + 1`, and receive 100% back via `refundTask` with zero fee.
- **Recommended Fix:**
  - Disallow `taskArbiter_ == msg.sender` in `_open` (or explicitly flag self-arbitrated tasks in `Challenge` and refuse to enforce `ProposalsPending` asymmetrically against the poster if `taskArbiter_ == poster`).
  - Consider requiring a small anti-spam bond on `submitProposal` (refunded on selection or expiry) if open bounties allow permissionless proposals, or document that `ProposalsPending` only delays cancellation until `deadline`.

---

### [M-04] `SICEscrow.sol` & `SICEscrowV04.sol`: Unbounded `deadline` (`uint64`) Permits Multi-Century / Permanent Capital & TVL-Cap Lockup

- **Contract & Lines:**
  - `src/SICEscrow.sol`: `_open` ([L456](file:///D:/Projects/earn-radar/workspaces/sic-escrow/src/SICEscrow.sol#L456)), `_take` ([L483-L495](file:///D:/Projects/earn-radar/workspaces/sic-escrow/src/SICEscrow.sol#L483-L495)), `refundTask` ([L338](file:///D:/Projects/earn-radar/workspaces/sic-escrow/src/SICEscrow.sol#L338)).
  - `contracts/SICEscrowV04.sol`: `_open` ([L507](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L507)), `_take` ([L536-L546](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L536-L546)), `refundTask` ([L362](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L362)).
- **Description:**
  `_open` only enforces `deadline > block.timestamp` with no upper bound (`MAX_DEADLINE_DURATION`). Because an `Assigned` task cannot be cancelled by the poster, released by an honest worker who cannot finish, or refunded before `deadline`:
  - A poster who sets `deadline = type(uint64).max` (or decades in the future) on an open task and gets claimed by an inactive address has their USDC and TVL headroom locked until `deadline`.
  - A malicious actor willing to lock `1,000 USDC` can call `postAndAssign(100e6, type(uint64).max, specHash, address(0xdead))` 10 times to permanently exhaust the `ABSOLUTE_MAX_TVL` (`1,000e6`) cap on the contract.
- **Recommended Fix:**
  Add `uint64 public constant MAX_DEADLINE_DURATION = 180 days;` (or `365 days`) in `_open` (`if (deadline > block.timestamp + MAX_DEADLINE_DURATION) revert DeadlineTooFar();`), and add a `releaseClaim(uint256 taskId)` function callable by `task.worker` while `Status.Assigned` to return a task to `Status.Open` (setting `task.worker = address(0)`).

---

## Low-Severity & Informational Findings

### [L-01] `SICEscrow.sol` & `SICEscrowV04.sol`: Single-Step `Ownable` & Active `renounceOwnership()`

- **Contract & Lines:** `src/SICEscrow.sol` ([L35](file:///D:/Projects/earn-radar/workspaces/sic-escrow/src/SICEscrow.sol#L35), [L200](file:///D:/Projects/earn-radar/workspaces/sic-escrow/src/SICEscrow.sol#L200)), `contracts/SICEscrowV04.sol` ([L18](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L18), [L194](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L194)).
- **Description:** Both contracts inherit OpenZeppelin `Ownable` (not `Ownable2Step`) and leave `renounceOwnership()` enabled. On `SICEscrow.sol` (v0.3.0), `owner` is the sole address able to rotate a blacklisted `feeRecipient` (`F-07`) or pause new tasks (`setNewTasksPaused`). An erroneous `transferOwnership` address or accidental `renounceOwnership()` permanently disables both controls.
- **Fix:** Switch to `Ownable2Step` and override `renounceOwnership()` to revert (`error OwnershipRenunciationDisabled();`).

### [L-02] `SICEscrowV04.sol`: Missing `previewResolve` and Incomplete `Challenge` Metadata

- **Contract & Lines:** `contracts/SICEscrowV04.sol` — `Challenge` ([L61-L74](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L61-L74)), `paymentChallenge` ([L464-L480](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L464-L480)); compare `src/SICEscrow.sol` `previewResolve` ([L426-L435](file:///D:/Projects/earn-radar/workspaces/sic-escrow/src/SICEscrow.sol#L426-L435)).
- **Description:**
  1. `previewResolve(uint256 taskId, uint16 workerShareBps)` was dropped in `SICEscrowV04.sol` despite existing in `SICEscrow.sol` and `sdk/src/client.ts`.
  2. `paymentChallenge(taskId)` omits `feeBpsSnapshot`, `reviewWindow`, and `submittedAt`. An autonomous agent inspecting only `paymentChallenge` cannot tell what fee rate was locked on that task (since `feeBps()` may have changed since `postTask`) or how long the poster's review/dispute window lasts. Note also that `Challenge.amount` drops to `0` after `_close` clears `task.amount`.
- **Fix:** Restore `previewResolve` and add `feeBpsSnapshot`, `reviewWindow`, and `submittedAt` to `Challenge`.

### [L-03] `SICEscrow.sol` & `SICEscrowV04.sol`: Constructor / Assignment Role Sanity Checks

- **Contract & Lines:** `src/SICEscrow.sol` ([L203-L205](file:///D:/Projects/earn-radar/workspaces/sic-escrow/src/SICEscrow.sol#L203-L205)), `contracts/SICEscrowV04.sol` (`postAndAssign` [L240-L249](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L240-L249), `_open` [L509](file:///D:/Projects/earn-radar/workspaces/sic-escrow/contracts/SICEscrowV04.sol#L509)).
- **Description:**
  - `src/SICEscrow.sol` checks `feeRecipient_ == address(this)` but omits `arbiter_ == address(this)` (fixed in `contracts/SICEscrowV04.sol` L200/L509).
  - `contracts/SICEscrowV04.sol` `postAndAssign` allows passing `worker_ == taskArbiter_`, which lets the assigned worker act as their own dispute arbiter.
- **Fix:** Check `arbiter_ == address(this)` in v0.3-style constructors, and revert in `postAndAssign` (or `assignWorker`) if `taskArbiter_ == worker_` (or document clearly if intentional).

---

## Verified Invariants & Positive Security Properties

The following properties were verified by line-by-line review to hold in both `src/SICEscrow.sol` and `contracts/SICEscrowV04.sol`:
1. **Fee Ceiling Enforcement:** `MAX_FEE_BPS = 99` is constant; constructor and `setFeeBps` reject values `> 99`, and tasks snapshot `feeBps` at `_open` (`feeBpsSnapshot`), preventing retroactive fee increases.
2. **Exact Conservation & Dust Rounding:** In `_close` and `_preview`, `workerGross = (amount * workerShareBps) / 10_000`, `fee = (workerGross * feeBpsSnapshot) / 10_000`, `workerNet = workerGross - fee`, and `posterRefund = amount - workerGross`. Thus `workerNet + fee + posterRefund == amount` always holds, with zero fee on `refundTask`, `cancelTask`, or `workerGross == 0` disputes.
3. **Deposit Short-Transfer Protection:** `_open` measures `balanceBefore` / `balanceAfter` around `safeTransferFrom` and reverts with `AmountNotReceived` if `received != amount`.
4. **Reentrancy & CEI Ordering:** All state-mutating functions carry `nonReentrant`; `task.amount = 0`, `task.status = terminal`, `totalEscrowed -= amount`, and `claimable` updates occur strictly prior to external `safeTransfer` calls.
5. **No Admin Escrow Sweep / ETH Lock:** Neither contract exposes an admin withdrawal or token-sweep function, and both `receive()` and `fallback()` revert with `EthNotAccepted()`.
6. **Chain Gating:** `SicSupportedChain` keeps `MockUSDC` off Base mainnet (`8453`) and requires explicit `mainnetEnabled = true` on `SICEscrow` / `SICEscrowV04`.
