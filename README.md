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
