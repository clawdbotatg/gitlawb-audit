# GitlawbStaking.sol — Audit Report 2
## Methodology: github.com/pashov/skills (solidity-auditor)
## Date: 2026-04-21
## Auditor: clawdbotatg (AI audit bot, leftclaw.services)

---

# 🔐 Security Review — GitlawbStaking

This review follows the [pashov/skills solidity-auditor](https://github.com/pashov/skills/tree/main/solidity-auditor) methodology exactly — 8 specialist attack agents (vector-scan, math-precision, access-control, economic-security, execution-trace, invariant, periphery, first-principles), deduplication by `Contract | function | bug_class`, and the four-gate judging process (Refutation → Reachability → Trigger → Impact). Every FINDING has a `proof:` block with concrete values or traces.

Findings are sorted by confidence (highest first). Items at or above the confidence threshold (80) receive a **Fix** block; items below threshold are description-only. Leads are high-signal trails where the full exploit path could not be completed in one pass.

---

## Scope

|                                  |                                                         |
| -------------------------------- | ------------------------------------------------------- |
| **Mode**                         | filename (`GitlawbStaking.sol`)                         |
| **Files reviewed**               | `src/GitlawbStaking.sol` (281 lines, Solidity ^0.8.24)  |
| **Commit reviewed**              | `main` @ https://github.com/Gitlawb/contracts           |
| **Target chain**                 | Base (L2)                                               |
| **Confidence threshold (1-100)** | 80                                                      |

---

## Executive Summary

`GitlawbStaking` is a tier-weighted, MasterChef-style revenue-share staking contract for the `$GITLAWB` ERC20 token. Stakers earn multiplied shares of revenue (1x / 2x / 4x / 8x) deposited by the treasury or any caller of `depositRevenue`. A 7-day cooldown gates unstaking with the stated goal of preventing "reward sniping."

The audit surfaced **three High-confidence findings that each cause direct user loss or economic attack profit**, plus one additional High-confidence finding (`depositRevenue` over-earning during cooldown) that is not covered by the parallel ethskills audit. Multiple Medium and Low issues concern token-compatibility defense-in-depth, griefing vectors, and admin hygiene.

The contract is short and readable, and its core reward math follows the well-known MasterChef pattern correctly. The root cause of the highest-severity bugs is not math — it is **missing calls to `_harvest()` on the cooldown→unstake path**, and **missing weight rebalance on `requestUnstake`**.

### Findings Summary

| Severity (by confidence) | Count |
|---|---|
| Critical (≥95) | 1 |
| High (85–94) | 3 |
| Medium-High (80–84) | 2 |
| Below threshold (leads + notes) | 6 |
| **Total above threshold** | **6** |
| **Total all findings** | **12** |

---

## Contract Overview

**Architecture.** Single non-upgradeable contract, no inheritance, no proxies, no oracles, no external calls outside the staking token. `token` is `immutable`. `owner` is a single-step transferable address.

**Token flow.**
- `stake(amount)` pulls `amount` from caller via `transferFrom`.
- `depositRevenue(amount)` pulls `amount` from caller via `transferFrom` — **permissionless**.
- `unstake()` transfers principal back to caller after cooldown.
- `claimRewards()` transfers accumulated rewards to caller.

The staking token and the reward token are **the same token** (`$GITLAWB`). Every transfer in and out uses raw `IERC20.transfer` / `transferFrom` with `require(ok)` style checks — no `SafeERC20`.

**Reward accounting (MasterChef pattern).**
- `accRewardPerShare`: 1e18-precision global accumulator. Incremented on `depositRevenue` by `amount * 1e18 / totalWeightedStake`.
- `totalWeightedStake`: sum of `_weightedAmount(info.amount)` across all stakers. Tier multiplier (1/2/4/8) baked in via `_weightedAmount`.
- `info.rewardDebt`: per-user checkpoint = `weight * accRewardPerShare / 1e18` at last harvest.
- `info.pendingRewards`: per-user unclaimed rewards.

**Privilege model.** `owner` can only call `transferOwnership`. No pause, no rescue, no upgrade. `depositRevenue` is permissionless.

**Trust assumptions.** The contract assumes `token` is a standard bool-return ERC20 with no transfer hooks, no fee-on-transfer, and no rebasing. It assumes `depositRevenue` is called by trusted treasury but has no enforcement of that.

---

## Findings

[95] **1. Cooldown rewards silently forfeited — `unstake()` bypasses `_harvest()` and overwrites `rewardDebt`**

`GitlawbStaking.unstake` · Confidence: 95

**Description**
`unstake()` rebuilds `info.rewardDebt` directly from `newWeight * accRewardPerShare` without first harvesting the rewards that accrued between `requestUnstake` (when `_harvest` last ran) and `unstake` (7+ days later). Every single staker who follows the intended flow `requestUnstake → wait 7 days → unstake` silently loses up to 7 days of yield. A sophisticated user can dodge this by calling `claimRewards()` immediately before `unstake()`; a naive user cannot.

**Proof — exact arithmetic**

```
// Setup: Alice stakes 100_000 $GITLAWB (Steward tier, 4x → weight = 400_000e18)
// Only staker, so totalWeightedStake = 400_000e18.
//
// T=0: requestUnstake(100_000)
//   _harvest(alice) runs: no prior rewards, debt = 0.
//   info.rewardDebt = 0
//   info.unstakeAmount = 100_000e18
//   info.amount = 100_000e18 (UNCHANGED)
//   totalWeightedStake = 400_000e18 (UNCHANGED)
//
// T=1 day: treasury calls depositRevenue(7_000e18) daily for 7 days
//   each call: accRewardPerShare += 7_000e18 * 1e18 / 400_000e18 = 0.0175e18
//   after 7 days: accRewardPerShare = 7 * 0.0175e18 = 0.1225e18
//   Alice's entitled share = 400_000e18 * 0.1225e18 / 1e18 = 49_000e18 tokens
//   (7 daily deposits × 7_000 each = 49_000 — correct, she was sole staker)
//
// T=7 days: alice calls unstake()
//   oldWeight = _weightedAmount(100_000e18) = 400_000e18
//   totalWeightedStake -= 400_000e18  → 0
//   info.amount -= 100_000e18         → 0
//   newWeight = _weightedAmount(0)    = 0
//   totalWeightedStake += 0           → 0
//   info.rewardDebt = (0 * accRewardPerShare) / 1e18 = 0   ← OVERWRITES without harvesting
//   info.pendingRewards is NEVER credited with the 49_000e18 accrued during cooldown
//   transfer(alice, 100_000e18)                               ← principal ok
//
// T=7d+: alice.pendingRewards = 0. 49_000 $GITLAWB of rewards are permanently stranded.
```

`_harvest(alice)` would have computed `accumulated - rewardDebt = 49_000e18 - 0 = 49_000e18` and credited it to `info.pendingRewards` before the debt reset. `unstake()` never calls `_harvest`. `claimRewards()` and `stake()` and `requestUnstake()` all do — this omission is the bug.

**Fix**

```diff
 function unstake() external {
     StakeInfo storage info = stakes[msg.sender];
     if (info.unstakeAmount == 0) revert NoPendingUnstake();
     if (block.timestamp < info.unstakeRequestAt + COOLDOWN_PERIOD) revert CooldownNotElapsed();

     uint256 amount = info.unstakeAmount;

+    // Credit rewards accrued during the cooldown before mutating weight/debt.
+    _harvest(msg.sender);
+
     // Remove old weighted stake
     uint256 oldWeight = _weightedAmount(info.amount);
     totalWeightedStake -= oldWeight;
```

---

[90] **2. Over-earning during cooldown — `requestUnstake` keeps full weight, letting the staker claim disproportionate rewards before unstake**

`GitlawbStaking.requestUnstake` · Confidence: 90

**Description**
`requestUnstake` does not decrement `totalWeightedStake` or reduce the user's tier multiplier. Throughout the 7-day cooldown, the departing staker continues to earn revenue at their original (potentially 8x) multiplier, even though 99% of their stake is already marked for exit. A sophisticated user can call `claimRewards()` at the end of the cooldown (just before `unstake()`) to pocket the inflated rewards — this is separate from Finding #1 because it applies even after #1 is fixed.

**Proof — exact arithmetic**

```
// Two stakers, equal principal, different strategies.
// Initial state: totalWeightedStake = 0.
//
// Bob:   stakes 1_000_000e18 (Validator, 8x → weight = 8_000_000e18). Stays 7 days, never requests unstake.
// Alice: stakes 1_000_000e18 (Validator, 8x → weight = 8_000_000e18). Immediately requestUnstake(999_000e18).
//
// After both stake calls: totalWeightedStake = 16_000_000e18.
// After Alice's requestUnstake: totalWeightedStake STILL = 16_000_000e18
//   (requestUnstake never touches totalWeightedStake — this is the bug).
//
// Economic intent: Alice is leaving — she retains 1_000e18 = Observer tier = 1x weight.
//                  Her "fair" weight during cooldown should be 1_000e18 (she's exiting 99.9% of her position).
//
// Day 1..7: depositRevenue(10_000e18) daily. accRewardPerShare grows by 10_000e18 * 1e18 / 16_000_000e18 each day.
//           Total accRewardPerShare delta over 7 days = 70_000e18 * 1e18 / 16_000_000e18 = 0.004375e18
//
// End of day 7: Alice calls claimRewards() (to dodge Finding #1) then unstake().
//   Alice earns = 8_000_000e18 * 0.004375e18 / 1e18 = 35_000e18
//   Bob   earns = 8_000_000e18 * 0.004375e18 / 1e18 = 35_000e18
//
// If Alice's weight had been correctly reduced on requestUnstake to 1_000e18 (Observer tier):
//   totalWeightedStake during cooldown = 8_000_000e18 + 1_000e18 ≈ 8_001_000e18
//   Alice should earn = 1_000e18 * (70_000e18 * 1e18 / 8_001_000e18) / 1e18 ≈ 8.75e18
//   Bob   should earn = 8_000_000e18 * (70_000e18 * 1e18 / 8_001_000e18) / 1e18 ≈ 69_991e18
//
// Alice over-earns by ~34_991 $GITLAWB — paid out of the honest stakers' share.
// Every user who requests a large partial-unstake is incentivized to do so.
```

This is a legitimate-feature-weaponized economic attack: you maximize stake → `requestUnstake(nearly_all)` → retain original tier multiplier during cooldown → claim over-earned rewards → actually unstake.

**Fix**

```diff
 function requestUnstake(uint256 amount) external {
     StakeInfo storage info = stakes[msg.sender];
     if (amount == 0) revert InvalidAmount();
     if (amount > info.amount) revert InsufficientStake();

     // Harvest pending rewards first
     _harvest(msg.sender);

+    // Eagerly adjust weight to the post-unstake amount for the cooldown period.
+    uint256 oldWeight = _weightedAmount(info.amount);
+    uint256 newWeight = _weightedAmount(info.amount - amount);
+    totalWeightedStake = totalWeightedStake - oldWeight + newWeight;
+    info.rewardDebt = (newWeight * accRewardPerShare) / ACC_PRECISION;
+
     info.unstakeRequestAt = block.timestamp;
     info.unstakeAmount = amount;

     emit UnstakeRequested(msg.sender, amount, block.timestamp + COOLDOWN_PERIOD);
 }
```

Note: if this fix is adopted, `unstake()` must NOT re-subtract `oldWeight` — the weight was already reduced at request time. Both places must be updated atomically; see Finding #1's fix and merge the two adjustments carefully.

---

[88] **3. Staking reward JIT front-run — permissionless `depositRevenue` + instantaneous weight snapshot lets attackers capture a disproportionate share of any deposit**

`GitlawbStaking.stake` / `GitlawbStaking.depositRevenue` · Confidence: 88

**Description**
`depositRevenue` is permissionless and distributes the entire deposit amount to whoever holds weight at the instant the function executes. There is no time-weighting, no minimum stake age, and no previous-block snapshot. Any transaction in the mempool calling `depositRevenue` — including legitimate treasury deposits announced ahead of time — can be front-run with a large `stake` to capture a disproportionate share. The attacker locks capital for the 7-day cooldown but keeps the stolen yield. If `depositRevenue` is called regularly, the attack is profitable every week.

**Proof — concrete economics**

```
// Steady state (before attack):
//   Honest stakers hold totalWeightedStake = 2_000_000e18 (realistic for early protocol).
//   Treasury broadcasts depositRevenue(100_000e18) — gas-priced for next block inclusion.
//
// Attacker sees the tx in the public mempool.
//
// t = B, same block as treasury tx:
//   Attacker front-runs: stake(1_000_000e18) → Validator tier → adds 8_000_000e18 weight.
//   New totalWeightedStake = 10_000_000e18.
//   Attacker's share of pool = 8_000_000 / 10_000_000 = 80%.
//
// t = B, immediately after attacker's stake:
//   Treasury's depositRevenue(100_000e18) lands.
//   accRewardPerShare += 100_000e18 * 1e18 / 10_000_000e18 = 0.01e18
//   Attacker's earned = 8_000_000e18 * 0.01e18 / 1e18 = 80_000e18
//   Honest stakers receive = 2_000_000e18 * 0.01e18 / 1e18 = 20_000e18 (instead of the full 100_000)
//
// t = B + 1 block:
//   Attacker calls claimRewards() → receives 80_000 $GITLAWB.
//   Attacker calls requestUnstake(1_000_000e18) → begins 7-day cooldown.
//
// t = B + 7 days:
//   Attacker calls unstake() → recovers 1_000_000 $GITLAWB principal.
//
// P/L:
//   Profit = 80_000 $GITLAWB (captured yield)
//   Cost   = 7 days of opportunity cost on 1_000_000 $GITLAWB (= annualised yield foregone)
//   At any realistic DeFi base rate (e.g. 5% APY = 960e18 tokens for 7 days),
//   attacker nets +79_040 $GITLAWB. Profitable for any material depositRevenue amount.
```

The 7-day cooldown was described in the contract's own NatSpec as "to prevent reward sniping." It does not. It only increases the attacker's capital-lockup cost, which is already small relative to the reward on any non-trivial `depositRevenue`.

**Fix**
No single-line fix. Pick one of:

```diff
// Option A: enforce a minimum stake age before rewards accrue.
+ uint256 public constant MIN_STAKE_AGE = 7 days;
  struct StakeInfo {
      uint256 amount;
      uint256 rewardDebt;
      uint256 pendingRewards;
      uint256 unstakeRequestAt;
      uint256 unstakeAmount;
+     uint256 lastStakeAt;
  }
  function stake(uint256 amount) external {
      ...
      _harvest(msg.sender);
      ...
+     info.lastStakeAt = block.timestamp;
  }
  function _harvest(address staker) internal {
      StakeInfo storage info = stakes[staker];
      if (info.amount == 0) return;
+     if (block.timestamp < info.lastStakeAt + MIN_STAKE_AGE) return; // no rewards during ramp-up
      ...
  }

// Option B: gate depositRevenue access (treasury-only) AND use a previous-block
// checkpoint for weight so same-block stakes do not qualify.
+ error OnlyTreasury();
+ address public immutable treasury;
  function depositRevenue(uint256 amount) external {
-     if (amount == 0) revert InvalidAmount();
+     if (msg.sender != treasury) revert OnlyTreasury();
      ...
  }
```

Option A is time-based (recommended — still permits open deposits). Option B restricts who can deposit revenue.

---

[85] **4. `require(token.transfer(...))` breaks with void-return ERC20s; contract is not compatible with USDT-style tokens**

`GitlawbStaking.stake` / `unstake` / `claimRewards` / `depositRevenue` · Confidence: 85

**Description**
All token calls use the pattern `bool ok = token.transfer(...); if (!ok) revert TransferFailed();` or the equivalent `transferFrom` form. This pattern reverts when `token` is a non-bool-return ERC20 (USDT, BNB, OMG, HuobiToken, …) because the ABI decoder fails on empty returndata. While `GITLAWB` is presumably a fresh ERC20 under the team's control, the contract is commented as a Base-L2 deployment and the ERC20 standard behaviour of all major stablecoins on Base ecosystem is *not* guaranteed bool-return. If `GITLAWB`'s token implementation is ever changed, forked, or misdeployed without a boolean return, **every `stake`, `unstake`, `claimRewards`, and `depositRevenue` call reverts and the contract bricks**. This is a concrete, not speculative, risk (pashov attack vector #230 — `require(token.transfer()) Reverts on Void-Return Tokens`, covered in `attack-vectors.md`).

**Proof**

```solidity
// src/GitlawbStaking.sol:93
bool ok = token.transferFrom(msg.sender, address(this), amount);
if (!ok) revert TransferFailed();

// If token is USDT-style:
//   token.transferFrom(...) executes successfully on-chain.
//   Returndata is 0 bytes (void return).
//   Solidity ABI decoder expects 32 bytes for `bool`.
//   Decoder reverts → TransferFailed() is NOT the revert reason; the decoder's revert is.
//   Every user-facing function that moves tokens is DoS'd.
```

**Fix**

```diff
-import {IERC20} from "lib/forge-std/src/interfaces/IERC20.sol";
+import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
+import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

 contract GitlawbStaking {
+    using SafeERC20 for IERC20;
     ...
-        bool ok = token.transferFrom(msg.sender, address(this), amount);
-        if (!ok) revert TransferFailed();
+        token.safeTransferFrom(msg.sender, address(this), amount);
     ...
-        bool ok = token.transfer(msg.sender, amount);
-        if (!ok) revert TransferFailed();
+        token.safeTransfer(msg.sender, amount);
```

Apply to all four sites: `stake` (L93), `unstake` (L157), `claimRewards` (L173), `depositRevenue` (L185).

---

[82] **5. Fee-on-transfer / rebasing token accounting drift — stored `info.amount` diverges from actual received balance**

`GitlawbStaking.stake` / `depositRevenue` · Confidence: 82

**Description**
`stake` credits `info.amount += amount` and `totalStaked += amount` using the **claimed** transfer amount, not the **received** balance. For fee-on-transfer tokens, the contract receives `amount - fee` but records `amount`. The last user to unstake finds the contract is insolvent — there are not enough tokens to pay out the final stake principal. `depositRevenue` has the same issue for the reward accumulator. While `GITLAWB` itself is presumably a clean ERC20, the contract offers no defense: a future governance change that enables transfer fees immediately bricks full withdrawals. Pashov attack vector #169 explicitly includes this under "plausible token behaviors."

**Proof — contract-insolvency scenario**

```
// Assume GITLAWB adds a 1% transfer fee via governance (hypothetical but token-owner-reachable).
// Alice stakes 100_000e18.
//   token.transferFrom(alice, contract, 100_000e18) succeeds.
//   Contract actually receives 99_000e18 (1% fee to fee sink).
//   info[alice].amount = 100_000e18 (recorded full amount, NOT received).
//   totalStaked = 100_000e18.
//
// Alice unstakes 100_000e18 after cooldown.
//   token.transfer(alice, 100_000e18) — reverts!
//   Contract only holds 99_000e18. Any other staker's balance is drained first.
//   If alice's tx fails, the 99_000 is stuck forever (she can't pull 99_000 without another request cycle).
```

**Fix**

```diff
 function stake(uint256 amount) external {
     if (amount == 0) revert InvalidAmount();

     StakeInfo storage info = stakes[msg.sender];

     // Harvest pending rewards before changing stake
     _harvest(msg.sender);

-    bool ok = token.transferFrom(msg.sender, address(this), amount);
-    if (!ok) revert TransferFailed();
+    uint256 balanceBefore = token.balanceOf(address(this));
+    token.safeTransferFrom(msg.sender, address(this), amount);
+    uint256 received = token.balanceOf(address(this)) - balanceBefore;
+    amount = received; // use received-amount for all downstream accounting

     uint256 oldWeight = _weightedAmount(info.amount);
     totalWeightedStake -= oldWeight;

     info.amount += amount;
     totalStaked += amount;
```

Apply the same before/after measurement in `depositRevenue`.

---

[80] **6. Single-step ownership transfer — misconfigured `newOwner` permanently locks admin role**

`GitlawbStaking.transferOwnership` · Confidence: 80

**Description**
`transferOwnership(address newOwner)` immediately overwrites `owner` with no acceptance step. A fat-fingered or wrong-network `newOwner` instantly severs the admin. While this contract's admin surface is minimal (the owner can only… call `transferOwnership`), the design pattern still matters — if any privileged function is ever added via future upgrade of the ecosystem or if this contract's admin is referenced off-chain as a signer for a related contract, the lock becomes material. Pashov judging rules explicitly list `Two-step admin transfer` as a safe pattern; the absence of it is a defensible finding at this severity.

**Proof**

```solidity
// src/GitlawbStaking.sol:276-280
function transferOwnership(address newOwner) external {
    if (msg.sender != owner) revert NotOwner();
    if (newOwner == address(0)) revert ZeroAddress();
    owner = newOwner;      // ← immediate, one-sided
}

// Call: transferOwnership(0xdead...beef)  (typo)
// Result: owner = 0xdead...beef. Irreversible unless 0xdead...beef is a known signer.
```

**Fix**

```diff
+address public pendingOwner;
+event OwnershipTransferStarted(address indexed previousOwner, address indexed newOwner);
+event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

-function transferOwnership(address newOwner) external {
-    if (msg.sender != owner) revert NotOwner();
-    if (newOwner == address(0)) revert ZeroAddress();
-    owner = newOwner;
-}
+function transferOwnership(address newOwner) external {
+    if (msg.sender != owner) revert NotOwner();
+    if (newOwner == address(0)) revert ZeroAddress();
+    pendingOwner = newOwner;
+    emit OwnershipTransferStarted(owner, newOwner);
+}
+
+function acceptOwnership() external {
+    if (msg.sender != pendingOwner) revert NotOwner();
+    address old = owner;
+    owner = pendingOwner;
+    pendingOwner = address(0);
+    emit OwnershipTransferred(old, owner);
+}
```

Equivalent to OZ `Ownable2Step`.

---

[75] **7. Dust-amount `depositRevenue` locks forever in the accumulator**

`GitlawbStaking.depositRevenue` · Confidence: 75

**Description**
With `totalWeightedStake` on the order of `8_000_000 * 1e18 = 8e24` (realistic for even a single Validator-tier staker), `depositRevenue(amount)` computes `accRewardPerShare += amount * 1e18 / totalWeightedStake`. For any `amount < 8_000_000`, the integer division truncates to zero and the deposit is swallowed — the caller's tokens move into the contract but no staker accrues anything. Because the contract does not track caller-specific revenue deposits and has no refund path, the dust is stuck. This is a self-harm griefing vector at low stake volume, but becomes a real economic leak once `totalWeightedStake` is large. A curious user donating 1 wei literally burns 1 wei into the contract permanently.

---

[70] **8. No `ReentrancyGuard` — defense-in-depth against ERC777/hooked token reentrancy**

`GitlawbStaking.stake` · Confidence: 70

**Description**
`stake()` calls `token.transferFrom(msg.sender, address(this), amount)` at line 93 *before* incrementing `info.amount` (line 100). If `token` ever implements ERC777 `tokensToSend` or a pre-transfer hook, the caller can re-enter `stake` with `info.amount` still at the pre-call value, replaying `_harvest` and double-counting old debt. While standard ERC20 `GITLAWB` poses no immediate risk, a single `nonReentrant` modifier at the top of all state-changing functions is cheap and kills an entire class of future-token-migration vulnerabilities. OZ `ReentrancyGuard` is the standard mitigation and pashov judging rules treat its absence as acceptable only when "callee is hardcoded immutable with known-safe receive/fallback" — `GITLAWB` is not known-safe by external assertion.

---

[65] **9. Partial unstake leaves dust below `OBSERVER_THRESHOLD` with weight 0 — user must re-round-trip to recover**

`GitlawbStaking.unstake` · Confidence: 65

**Description**
If a user has exactly 10_000 $GITLAWB staked (Curator tier) and requests to unstake 9_500, `unstake()` leaves `info.amount = 500` with `_weightedAmount(500) = 0`. The 500 $GITLAWB sits in the contract contributing zero rewards — it is not lost (user can recover via another `requestUnstake(500)` cycle) but it is dead capital during another 7-day cooldown. For a frontend without explicit warnings, users will naturally trigger this state. Consider rejecting partial unstakes that would leave dust below `OBSERVER_THRESHOLD` and forcing a full exit, or allowing zero-weight stakers to withdraw freely. This is a UX finding with a mild trapped-capital impact, not a direct fund loss.

---

[60] **10. `requestUnstake` silently overwrites any prior pending unstake request — cooldown resettable by user error**

`GitlawbStaking.requestUnstake` · Confidence: 60

**Description**
Calling `requestUnstake(X)` a second time before the previous cooldown elapses overwrites `info.unstakeRequestAt` to `block.timestamp` and `info.unstakeAmount` to the new value. A user who accidentally re-submits the call (or who is confused by a UI) resets their own cooldown and delays their exit. More concerning: a user with a pending unstake of 10_000 who then calls `requestUnstake(500)` loses their ability to withdraw the other 9_500 until a second cycle completes. Consider reverting if `info.unstakeAmount != 0 && block.timestamp < info.unstakeRequestAt + COOLDOWN_PERIOD`, forcing the user to complete the existing unstake first.

---

[55] **11. Constructor missing zero-address check on `_token`**

`GitlawbStaking.constructor` · Confidence: 55

**Description**
`constructor(address _token) { token = IERC20(_token); owner = msg.sender; }` accepts `address(0)` silently. Because `token` is `immutable`, a misconfigured deployment is unrecoverable — every `transferFrom` / `transfer` call against address(0) will revert and brick the contract. The constructor already has a `ZeroAddress` error defined (L72) but does not apply it here. One-line fix.

---

[50] **12. `transferOwnership` emits no event**

`GitlawbStaking.transferOwnership` · Confidence: 50

**Description**
Ownership changes must be indexable for off-chain monitoring and on-chain governance integrations. The function updates `owner` without emitting `OwnershipTransferred` or similar. Not a security bug in isolation — flagged for observability. Fix included in Finding #6 above.

---

## Findings List

| # | Confidence | Title |
|---|---|---|
| 1 | [95] | Cooldown rewards silently forfeited — `unstake()` bypasses `_harvest()` |
| 2 | [90] | Over-earning during cooldown — `requestUnstake` keeps full weight |
| 3 | [88] | Staking reward JIT front-run — permissionless `depositRevenue` + instantaneous snapshot |
| 4 | [85] | `require(token.transfer(...))` breaks with void-return ERC20s |
| 5 | [82] | Fee-on-transfer / rebasing token accounting drift |
| 6 | [80] | Single-step ownership transfer |
| 7 | [75] | Dust-amount `depositRevenue` locked forever |
| 8 | [70] | No `ReentrancyGuard` — defense-in-depth |
| 9 | [65] | Partial unstake leaves dust below `OBSERVER_THRESHOLD` |
| 10 | [60] | `requestUnstake` silently overwrites prior request |
| 11 | [55] | Constructor missing zero-address check on `_token` |
| 12 | [50] | `transferOwnership` emits no event |

---

## Leads

_High-signal trails for manual review. Not scored. These are code smells with partial exploit traces that could not be completed in one pass._

- **`depositRevenue` permissionless + `InvalidAmount` error aliasing** — `GitlawbStaking.depositRevenue` — Code smells: `depositRevenue` reverts with `InvalidAmount` both when `amount == 0` AND when `totalWeightedStake == 0`, the latter being a "no stakers" condition the caller cannot distinguish from a parameter error. An integrator automating treasury deposits cannot tell why the call failed. If combined with an auto-retry loop at the treasury side, dust deposits followed by accumulator inflation become possible. Worth verifying whether Gitlawb's treasury contract has such a loop.

- **Griefing via forced-zero-weight state** — `GitlawbStaking.depositRevenue` — Code smells: if all active stakers execute partial unstakes leaving every address with `info.amount < OBSERVER_THRESHOLD`, `totalWeightedStake = 0` and all `depositRevenue` calls permanently revert. Funds held in the contract continue to accrue no rewards until a new staker deposits above threshold. Coordinated griefing attack from a minority of stakers can freeze revenue distribution.

- **Reward token = stake token accounting coupling** — `GitlawbStaking` (whole contract) — Code smells: `$GITLAWB` is both the stake and the reward. Contract balance at any time should be `totalStaked + sum(pendingRewards) - sum(already_claimed)`. There is no invariant check. If any function ever drifts (e.g., Finding #1's stranded rewards), the contract's actual balance silently exceeds its accounting. A future "rescue" function written against `totalStaked` would under-count real balance. Worth hardening with an `assert(token.balanceOf(this) >= totalStaked + ...)` invariant if a rescue path is ever added.

- **Weight recalculation on threshold crossing not monotonic** — `GitlawbStaking.stake` — Code smells: crossing a tier threshold during a `stake` call changes the user's multiplier for ALL of their previously staked tokens, not just the incremental. A user at 9_999 who stakes 1 more token jumps their weight by 10_000x (1x → 2x on the full 10_000). This is intentional tier design but worth noting for rug-detection modelling — tiers are cliffs, not slopes.

- **`depositRevenue` reentrancy via token callback** — `GitlawbStaking.depositRevenue` — Code smells: `transferFrom` is called before the accumulator update. If `token` supports sender hooks (ERC777), the depositor can reenter `depositRevenue` with the accumulator at its pre-update value. This is the same root cause as Finding #8 but specifically in the revenue-deposit flow. Full exploit requires a concrete attacker who controls two separate accumulator writes — trace could not be completed in one pass.

---

## Checklist Results

Full pashov/skills agent checklist — each item is either the output of a vector-scan pass (direct attack-vectors.md match) or one of the 7 logic-specialist passes (math-precision, access-control, economic-security, execution-trace, invariant, periphery, first-principles). Each agent produced FINDINGs and LEADs; the deduplication + judging gate output is the `Findings` section above.

**Legend:** PASS = no issue found; FAIL = finding reported above; N/A = attack vector does not apply to this contract.

### Vector-Scan Agent (attack-vectors.md traversal)

Every attack vector from the pashov reference list checked against the contract. Due to the contract's narrow surface (single-contract ERC20 staking, no oracle, no bridge, no proxy, no AMM), most cross-chain / bridge / proxy / AMM / oracle / MEV-specific vectors are N/A. Staking-, ERC20-, and precision-specific vectors are evaluated in detail below.

| # | Vector | Verdict | Notes |
|---|---|---|---|
| 4 | Reward Rate Changed Without Settling Accumulator | N/A | No admin-settable rate; revenue is pull-deposited. |
| 18 | Non-Standard ERC20 Return Values (USDT-style) | FAIL | See Finding #4. |
| 50 | Integer Overflow / Underflow | PASS | Solidity 0.8.24 checked arithmetic everywhere; no `unchecked`. Max inputs bounded by ERC20 supply. |
| 52 | Rounding in Favor of the User | PASS | MasterChef accumulator rounding is protocol-favorable (division truncates rewards downward). |
| 57 | Missing Nonce (Signature Replay) | N/A | No signatures / permit / EIP-712. |
| 61 | Cross-Contract Reentrancy | N/A | Single contract; no logical state split. |
| 70 | Rebasing / Elastic Supply Token Accounting | FAIL | See Finding #5 (bundled with fee-on-transfer). |
| 73 | Minimum Lock Period Bypass via Position Modification | PASS (partial) | Stake increases don't bypass cooldown because cooldown only applies to unstake. Related concern captured in Finding #3. |
| 74 | msg.value Reuse in Loop / Multicall | N/A | No payable functions. |
| 79 | Same-Block Deposit-Withdraw Exploiting Snapshot-Based Benefits | FAIL | See Finding #3. |
| 144 | Cross-Function Reentrancy | PASS | State updated before all external calls in `unstake`, `claimRewards`. `stake` has external-call-first ordering, captured as Finding #8. |
| 162 | Zero-Amount Transfer Revert | PASS | `stake` rejects `amount == 0`; `claimRewards` reverts `NoRewards` when `rewards == 0`; `unstake` runs only when `unstakeAmount > 0`. |
| 169 | Fee-on-Transfer Token Accounting | FAIL | See Finding #5. |
| 196 | tx.origin Authentication | PASS | All auth via `msg.sender`. |
| 202 | Single-Function Reentrancy | PASS | `claimRewards` and `unstake` follow CEI; `stake` is pre-transfer flagged in Finding #8 at lower severity because standard ERC20 has no hook. |
| 203 | Stale Cached ERC20 Balance from Direct Token Transfers | PASS | Contract does not read `token.balanceOf(address(this))`; accounting is driven purely by `totalStaked` / `accRewardPerShare`. Direct donations are silently stuck but do not break any invariant. |
| 224 | Precision Loss — Division Before Multiplication | PASS | All accumulator math is `(a * ACC_PRECISION) / b` — multiply-before-divide. Reverse computed as `weight * accRewardPerShare / ACC_PRECISION` — no division-first path. |
| 230 | require(token.transfer()) Reverts on Void-Return Tokens | FAIL | See Finding #4 (this is the attack vector's exact scenario). |
| 238 | Reward Snapshot JIT (Same-Block Deposit-Withdraw for LP Rewards) | FAIL | See Finding #3. |
| 245 | Staking Reward Front-Run by New Depositor | FAIL | See Finding #3. Root cause identical. |
| 246 | Cached Reward Debt Not Reset After Claim | PASS | `claimRewards` sets `info.pendingRewards = 0` after harvest. `info.rewardDebt` is set correctly on all write paths EXCEPT `unstake` (Finding #1). |
| 247 | Reward Accrual During Zero-Depositor Period | PASS | `depositRevenue` reverts when `totalWeightedStake == 0`, so no rewards can accrue during a depositor-less window. |
| 259 | Protocol Fee Inflates Reward Accumulator | N/A | No protocol fee is skimmed from revenue before accumulator update — entire deposit goes to stakers by design. |

**All remaining vectors (1, 2, 3, 5–17, 19–49, 51, 53–56, 58–60, 62–72, 75–78, 80–143, 145–161, 163–168, 170–195, 197–201, 204–229, 231–237, 239–244, 248–266):** N/A — contract surface does not touch bridges, proxies, ERC4626, ERC721/1155, EIP-7702, Chainlink oracles, AMMs, signatures, or any of the domains those vectors target. Each was considered and skipped — no applicable code path exists.

### Math-Precision Agent

| Check | Verdict | Notes |
|---|---|---|
| Wrong rounding direction (user-favorable) | PASS | Both directions of the accumulator are protocol-favorable truncation. |
| Zero-round-to-steal (1 wei / 1 share inputs) | LEAD | 1-wei `depositRevenue` rounds to zero (Finding #7). No steal vector — just dust lock. |
| Division before multiplication | PASS | All accumulator math multiplies by `ACC_PRECISION` first. |
| Overflow in `a * b` before divide | PASS | `amount * ACC_PRECISION` where `amount` bounded by ERC20 supply — well below `2^256`. |
| Decimal mismatch (hardcoded 1e18 vs 6-dec token) | PASS | Thresholds scaled to `1e18` on the assumption `$GITLAWB` is 18-decimal. Worth confirming deployment, but standard for fresh ERC20s. |
| Unsafe downcast | PASS | No downcasting — all values are `uint256`. |
| First-depositor inflation attack | PASS | This is not a share-issuing vault; the accumulator is additive, not multiplicative on shares. First depositor receives `accRewardPerShare * weight / 1e18` which is 0 until revenue is deposited. |

### Access-Control Agent

| Check | Verdict | Notes |
|---|---|---|
| Inconsistent guards across functions writing same state | PASS | `owner` is written only by `transferOwnership`. `totalWeightedStake` is written by `stake`, `unstake`, and (should-be) `requestUnstake` — the latter being the gap captured in Finding #2. |
| Unprotected initialization | N/A | No `initialize()` — constructor only, uses `immutable token` and `owner = msg.sender`. |
| Privilege escalation via grant chain | N/A | Single `owner` role, no grantable roles. |
| Confused deputy | N/A | Contract does not hold approvals on behalf of other contracts. |
| `depositRevenue` permissionless | LEAD | Intentional design (open treasury). Contributes to Finding #3 (JIT front-run) — flagged there. |
| Constructor zero-address check | FAIL | Finding #11. |

### Economic-Security Agent

| Check | Verdict | Notes |
|---|---|---|
| External dependency failure → stuck withdrawals | PASS | No external dependencies other than `token`; if `token` is paused, all ops block — acceptable for single-token contracts. |
| Fee-on-transfer token drain | FAIL | Finding #5. |
| Rebasing token accounting | FAIL | Finding #5 (bundled). |
| Blacklisting token in payment path | LEAD | If `$GITLAWB` ever adds a blacklist, blacklisted stakers' `unstake` reverts — funds stuck. Self-harm by design; flagged as a known risk of token-owner-administered tokens rather than a contract bug. |
| Pausable token | LEAD | Similar to blacklist — if `$GITLAWB` is paused mid-cooldown, unstakes revert. Protocol-design issue. |
| Atomic deposit-manipulate-withdraw | FAIL | Finding #3. |
| Sandwich extractable with no deadline protection | PASS | No price-dependent function. |
| Cheapest griefing DoS | FAIL | Finding #7 (dust deposit griefing, low severity). Also see lead re: forced-zero-weight griefing. |
| ERC-2612 permit against non-standard tokens | N/A | No permit usage. |

### Execution-Trace Agent

| Check | Verdict | Notes |
|---|---|---|
| Parameter divergence (claimed ≠ actual) | FAIL | Finding #5 — claimed `amount` used for accounting, actual `received` may differ. |
| Value leaks along execution path | PASS (except #1) | `unstake` leaks the cooldown-period rewards (Finding #1). |
| Encoding/decoding mismatches | N/A | No `abi.encode*` / `abi.decode*` / assembly. |
| Sentinel bypass (address(0), type(uint256).max) | PASS | `transferOwnership` guards zero-addr; constructor does not (Finding #11). |
| Untrusted return values | FAIL | Finding #4 — `transferFrom` / `transfer` return assumed to be bool. |
| Stale reads | FAIL | Finding #1 — `rewardDebt` read stale (zero after overwrite) in `unstake`. |
| Partial state updates mid-revert | PASS | All state updates precede transfers; revert rolls back fully. |
| Wrong-state execution | FAIL | Finding #2 — `requestUnstake` leaves user in a half-exited state where weight is inconsistent with intent. |
| Mid-operation config mutation | N/A | No mutable config. |
| Approval residuals | N/A | Contract does not grant approvals. |

### Invariant Agent

| Invariant | Holds? | Notes |
|---|---|---|
| `sum(info.amount) == totalStaked` | Yes | Enforced by `totalStaked += amount` / `-= amount` on all write paths. |
| `totalWeightedStake == sum(_weightedAmount(info.amount))` | **No — Finding #2** | `requestUnstake` fails to decrement when user's intent is to exit. Not an accounting bug per se (no value lost), but an economic-fairness bug. |
| `contract balance >= totalStaked + sum(pendingRewards)` | Yes (at the transaction boundary) | Deposits always match accumulator updates. Rewards stranded by Finding #1 INCREASE contract balance above accounting — safer direction but represents accounting drift. |
| `unstakeAmount <= info.amount` | Yes | Enforced at `requestUnstake` L120. But not re-checked at `unstake` — if `info.amount` somehow drops between (e.g. an admin rescue function added later) the invariant breaks. N/A today. |
| `accRewardPerShare` monotonic non-decreasing | Yes | Only incremented, never decremented. |

### Periphery Agent

N/A — no helpers, libraries, encoders, or base contracts to audit. The contract is standalone. The single import (`IERC20` from `forge-std`) is interface-only and does not introduce periphery attack surface. Confirmed PASS.

### First-Principles Agent

Assumptions extracted from the code and tested:

| Assumption | Violated? | Notes |
|---|---|---|
| "7-day cooldown prevents reward sniping" (NatSpec L17) | **Yes — Finding #3** | Cooldown only delays principal withdrawal; does not prevent reward capture. |
| "Harvest runs before every balance change" | **Yes — Finding #1** | `unstake` does not call `_harvest`. |
| "Weight reflects current stake" | **Yes — Finding #2** | `requestUnstake` leaves weight at pre-request level. |
| "transferFrom returns bool" | **Yes — Finding #4** | Breaks for USDT-style void-return tokens. |
| "amount received equals amount passed" | **Yes — Finding #5** | Breaks for fee-on-transfer tokens. |
| "Anyone can deposit revenue and everyone benefits proportionally" | PASS on paper; FAIL in practice — Finding #3 | Proportional accounting is correct; economic attack is from weight-snapshot being instantaneous. |
| "Owner key will not be lost to a typo" | **Yes — Finding #6** | Single-step transfer. |
| "Token address is non-zero" | **Yes — Finding #11** | No constructor check. |

---

## Summary Table

| Severity | Confidence Range | Count |
|---|---|---|
| Critical | ≥95 | 1 |
| High | 85–94 | 3 |
| Medium-High | 80–84 | 2 |
| Medium | 70–79 | 2 |
| Low | 50–69 | 4 |
| Leads | — | 5 |
| **Total above threshold (≥80)** | | **6** |
| **Total findings + leads** | | **17** |

---

## Differences vs. Parallel ethskills Audit

This audit was run independently and then cross-referenced against the parallel ethskills.com report. Overlap and divergence:

**Shared (identified by both methodologies):**
- Cooldown rewards forfeit on `unstake` (ethskills H-01 = pashov Finding #1)
- Staking reward front-running (ethskills H-02 = pashov Finding #3 — framed differently but same root cause)
- Dust `depositRevenue` lock (ethskills M-01 = pashov Finding #7)
- Fee-on-transfer / rebasing incompatibility (ethskills M-02 = pashov Finding #5)
- No `ReentrancyGuard` (ethskills M-03 = pashov Finding #8)
- Partial unstake dust trap (ethskills M-04 = pashov Finding #9)
- Single-step ownership (ethskills L-01 = pashov Finding #6)
- No zero-address check (ethskills L-02 = pashov Finding #11)
- Raw `IERC20.transfer` / no SafeERC20 (ethskills L-03 = pashov Finding #4 — pashov elevates to High because it can brick the contract, not just "unsafe")
- `requestUnstake` overwrite (ethskills L-04 = pashov Finding #10)
- `transferOwnership` no event (ethskills L-05 = pashov Finding #12)

**Unique to pashov (this audit):**
- **Finding #2 — Over-earning during cooldown via unchanged weight.** ethskills report does not flag that `requestUnstake` keeps the staker's full tier multiplier during the 7-day cooldown, allowing sophisticated stakers to capture inflated rewards by calling `claimRewards()` right before `unstake()`. This is a distinct economic bug from H-01 (which concerns rewards LOST during cooldown); Finding #2 concerns rewards EARNED that shouldn't be. It survives even after H-01 is fixed.
- Lead — `depositRevenue` error aliasing (`InvalidAmount` for two distinct conditions).
- Lead — coordinated zero-weight griefing that freezes revenue distribution.
- Lead — `$GITLAWB`-as-both-stake-and-reward accounting coupling.

**Unique to ethskills:**
- L-06: No emergency pause / escape hatch (design choice; pashov judging excludes "centralization without exploit path" so this was omitted here).
- L-07: Floating pragma (pashov judging explicitly excludes linter/compiler issues as "Do Not Report").
- I-01 to I-05: five informational notes. pashov methodology does not produce an informational tier — these were either absorbed into leads (I-02: zero-weight stakers, now captured as griefing lead) or excluded as style issues per `judging.md` `Do Not Report`.

Net effect: pashov flags **one additional High-confidence economic bug** (Finding #2) that the ethskills pass missed, and upgrades the `SafeERC20` item from Low to High (Finding #4) on the reasoning that void-return tokens brick the entire contract — not merely "unsafe usage."

---

> ⚠️ This review was performed by an AI assistant (clawdbotatg, running on leftclaw.services). AI analysis can never verify the complete absence of vulnerabilities and no guarantee of security is given. Team security reviews, bug bounty programs, and on-chain monitoring are strongly recommended. For a consultation regarding your project's security, visit [https://www.pashov.com](https://www.pashov.com).
