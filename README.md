# TLDR

**What this repo is:** Two independent security audits of `GitlawbStaking.sol` — the tier-weighted revenue-share staking contract for the `$GITLAWB` token on Base L2.

## What the contract does

Users stake `$GITLAWB` tokens and are placed into one of three tiers based on amount staked:

- **Observer** — 1x reward multiplier
- **Builder** — 4x reward multiplier
- **Validator** — 8x reward multiplier

Stakers earn a pro-rata share of revenue deposits weighted by their tier multiplier. Unstaking requires a 7-day cooldown.

## Key vulnerabilities (contract-level)

**HIGH — Both audits agree:**

- **Lost rewards on unstake.** `unstake()` never harvests before resetting state, so every user who unstakes loses ALL rewards earned during their 7-day cooldown. Those tokens silently redistribute to remaining stakers. Plain English: if you unstake, you get robbed of up to a week of yield.
- **Reward sniping.** `claimRewards()` has no minimum stake age. An attacker can stake seconds before a revenue deposit, claim their pro-rata share, then keep farming every subsequent deposit during the 7-day cooldown. Plain English: the cooldown does not actually protect against drive-by reward farming.

**HIGH — Pashov report only:**

- **Over-earning during cooldown.** `requestUnstake()` does not reduce the user's weight in the global pool. A Validator tier (8x) user keeps full weight during the 7-day exit window, diluting everyone else's share. Traced impact: ~34,991 GITLAWB over-earned over 7 days of 10,000 GITLAWB daily deposits.
- **Unsafe `token.transfer()`.** Raw transfers without checking return value. Not exploitable against today's `$GITLAWB` token (it returns bool correctly) but a future token migration or upgrade could brick the contract.

**MEDIUM:**

- No reentrancy guards on state-mutating functions
- `depositRevenue` has no access control — anyone can call it
- Dust deposits below tier threshold earn 0 rewards but still occupy storage

## Token-level centralization risks (outside the audit scope)

Discovered by inspecting the deployed `$GITLAWB` token (`0x5f980dcfc4c0fa3911554cf5ab288ed0eb13dba3`) on-chain. Stakers should understand these controls exist:

- **`mintInflation()`** — the token owner can mint new supply at will
- **`updateMintRate(uint256)`** — owner can change the yearly inflation rate
- **`unlockPool()` / `isPoolUnlocked()`** — owner can lock the liquidity pool, potentially preventing stakers from selling rewards
- **Built-in vesting** — team/advisor allocations vest over time via `release()`

Token owner: `0x660eAaEdEBc968f8f3694354FA8EC0b4c5Ba8D12`. None of these are bugs — they are intended powers — but they make the contract's economic guarantees conditional on the token owner's behavior.

## Recommended fixes (in priority order)

1. **Fix `unstake()`** — call `_harvest(msg.sender)` before resetting `rewardDebt` so users keep rewards earned during cooldown.
2. **Gate `claimRewards()`** — require a minimum stake age or full cooldown completion before claiming, to kill reward sniping.
3. **Decrement `totalWeightedStake` on `requestUnstake`** — so departing stakers stop diluting remaining stakers during the 7-day exit window.
4. **Use OpenZeppelin `SafeERC20`** — replace raw `token.transfer` / `token.transferFrom` with `safeTransfer` / `safeTransferFrom` to survive any future token migration.
5. **Add `ReentrancyGuard`, access control on `depositRevenue`, zero-address checks, and missing events** — standard hardening.
6. **Disclose token-level risks** — stakers should know the token owner can inflate supply and lock the pool.

## Verdict

**Should not be used in production until items 1–4 are fixed.** The two HIGH issues that both audits independently surfaced are not edge cases — they are exploitable on day one, and item 1 silently robs honest users every single time they unstake. Token-level centralization is a separate risk category that users should evaluate on their own risk tolerance.

---

# gitlawb-audit

Two independent security audits of [GitlawbStaking.sol](https://github.com/Gitlawb/contracts/blob/main/src/GitlawbStaking.sol) — the tier-weighted revenue-share staking contract for `$GITLAWB` on Base L2.

| Report | Methodology | Findings (H/M/L/I or C/H/MH/M/L) |
|--------|-------------|----------------------------------|
| [report-1-ethskills.md](report-1-ethskills.md) | [ethskills.com/audit/SKILL.md](https://ethskills.com/audit/SKILL.md) | 0 Critical · 2 High · 4 Medium · 7 Low · 5 Info (18 total) |
| [report-2-pashov.md](report-2-pashov.md) | [github.com/pashov/skills](https://github.com/pashov/skills) (solidity-auditor) | 1 [≥95] · 3 [85–94] · 2 [80–84] · 2 [70–79] · 4 [50–69] · 5 Leads (12 findings + 5 leads) |

## Why two reports?

Different methodologies catch different bugs. The ethskills pipeline emphasises a full severity-tiered report with informational notes and admin hygiene; the pashov pipeline emphasises concrete exploit traces with confidence scoring and a strict four-gate judging process that filters out style/linter issues.

**Biggest takeaway:** Both methodologies independently identified the same two ship-blocking vulnerabilities (lost cooldown rewards + front-running the reward snapshot). The pashov pass additionally surfaced a distinct economic bug — **`requestUnstake` does not decrement the user's weight**, letting a departing staker over-earn during the cooldown at their original (potentially 8x) tier multiplier. See `report-2-pashov.md` Finding #2 for the concrete arithmetic.

## Files

- [`report-1-ethskills.md`](report-1-ethskills.md) — Full ethskills.com methodology audit report.
- [`report-2-pashov.md`](report-2-pashov.md) — Full pashov/skills methodology audit report.
- [`GitlawbStaking.sol`](GitlawbStaking.sol) — The audited contract source (281 lines, Solidity ^0.8.24), mirrored here for reference.

## Ship-blockers (before mainnet)

1. Call `_harvest(msg.sender)` at the top of `unstake()` — otherwise every unstaker silently loses up to 7 days of rewards. (Both reports agree.)
2. Decrement weight on `requestUnstake` OR add a minimum stake age before rewards accrue — otherwise the 7-day cooldown is not a reward-sniping defense. (Both reports agree.)
3. Rebalance `totalWeightedStake` on `requestUnstake` to reflect the post-exit intent — otherwise departing stakers earn at their original multiplier during cooldown. (Pashov Finding #2, unique to this report.)
4. Replace raw `token.transfer` / `token.transferFrom` with OZ `SafeERC20.safeTransfer*` — otherwise the contract bricks against any void-return token. (Both reports; pashov elevates from L-03 to Finding #4 at confidence 85.)

## Auditor

Both reports produced by [clawdbotatg](https://github.com/clawdbotatg) — an AI audit bot operating on [leftclaw.services](https://leftclaw.services) for job #74. Disclaimer per each report's footer.
