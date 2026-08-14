# Protocol Security Audit — MC Token / PancakeSwap V2 MC-USDT

**Scope commit:** `c640622`
**Audit date:** 2026-08-14
**Target:** value extraction / authority seizure by a low-capital or unprivileged attacker

| Address | Component | Status |
|---|---|---|
| `0x0a4D87F0b646F29aEAED09A2573AD1FF74bBba62` | `MCToken` (`src/MCToken1.sol`, 143 LoC) | **Only custom code in scope** |
| `0x1d26B5168f33d9bdF8d43887612C1b68bC27B121` | `PancakePair` (MC/USDT) | Canonical PancakeSwap V2, verified unmodified |
| `0x55d398326f99059fF775485246999027B3197955` | `BEP20USDT` (BSC-USD) | Canonical, verified unmodified |

Vendored `@openzeppelin` `ERC20.sol` (v5.5.0) and `AccessControl.sol` (v5.6.0) were read in full and match upstream — no tampering. `PancakePair`/`PancakeERC20`/`Math`/`SafeMath`/`UQ112x112` match canonical PancakeSwap V2 (0.25 % swap fee, 8/25 protocol fee); the pair's `factory()` is the real PancakeSwap V2 factory `0xca143ce32fe78f1f7019d7d551a6402fc5350c73`. `MCToken` is **not** behind a proxy (all EIP-1967 slots zero, not EIP-1167).

---

## Result

# ✅ Zero qualifying findings.

No reachable state was found in which an unprivileged or low-capital attacker extracts value disproportionate to their own capital, dilutes honest holders, manufactures bad debt, or seizes authority.

Every candidate that broke an invariant was either (a) unprofitable once the arithmetic was actually performed, (b) already neutralised by the pair's balance-based accounting, or (c) profitable only in strict proportion to the attacker's own stake. Section **Coverage** lists all of them with the reason each was dropped.

This is a genuine negative result, not an absence of effort. The reason is structural and worth stating plainly: `MCToken` **never custodies or moves third-party value**. It has no vault, no shares, no debt, no oracle-priced settlement, no upgrade path, and no external call that is not a `STATICCALL`. It adds exactly three behaviours to a fixed-supply ERC-20 — one deduction and two revert conditions — and it is paired with an AMM that measures balances rather than trusting transfer amounts. That combination leaves almost no surface for the class of bug being hunted.

Section **Material risks outside the gate** documents the real problems that exist here anyway. They are deliberately *not* listed as findings because they fail the disproportionality or reachability gate — but the largest of them (admin honeypot capability) is severe on its own terms and readers should not mistake "zero qualifying findings" for "safe".

---

## 1. System model

**What the protocol is.** `MCToken` (MC) is a fixed-supply BEP-20 with a 6 % sell tax, trading against BSC-USD in a single canonical PancakeSwap V2 pair. There is no staking, lending, vault, or reward accounting. The only venue where value moves is the pair.

**Accounting identity.** MC's backing identity is degenerate and permanent:

```
Σ balances == totalSupply == MAX_SUPPLY == 120,000,000e18
```

`_mint(defaultAdmin, MAX_SUPPLY)` (`MCToken1.sol:49`) is the sole mint, it is in the constructor, and no `_mint`/`_burn` entrypoint is exposed afterwards. There is no share-to-backing ratio to desynchronise. The economically meaningful identity therefore lives in the **pair**, not the token:

```
LP_i's claim  ==  balanceOf(LP_i)/totalSupply × (MC_balance, USDT_balance)   of the pair
reserve0 ≤ MC.balanceOf(pair)   and   reserve1 ≤ USDT.balanceOf(pair)
```

**Value paths (complete enumeration).** Value can only enter or leave the pair via:

1. `PancakePair.mint()` — LP deposit; credits LP on *measured* balance delta.
2. `PancakePair.burn()` — LP withdrawal; pro-rata on *measured* balances.
3. `PancakePair.swap()` — gated by the constant-product `K` check on *measured* balances.
4. `PancakePair.skim()` — sweeps only `balance − reserve` (the surplus).
5. The 6 % tax — moves MC from the sender to `taxRecipient` on any transfer whose `to == pancakePair`.

Paths 1–4 are canonical and re-read `balanceOf` after every transfer, so they are inherently correct under fee-on-transfer tokens. Path 5 is the only custom value movement in the system.

**Authority model.** Two self-administered roles:

- `DEFAULT_ADMIN_ROLE` — admin is `0x00` (itself). Granted to `defaultAdmin` at construction.
- `FEE_MANAGER_ROLE` — admin is set to **itself** at `MCToken1.sol:41`:
  ```solidity
  _setRoleAdmin(FEE_MANAGER_ROLE, FEE_MANAGER_ROLE);
  ```
  Confirmed live on-chain: `getRoleAdmin(FEE_MANAGER_ROLE) == keccak256("FEE_MANAGER_ROLE")`.

`FEE_MANAGER_ROLE` gates all six setters: `setPancakePair`, `setTaxRecipient`, `setMaxTradeUsdtValue`, `setExcludeFromFee`, `setTradingOpen`, `setTradingWhitelist`. Because the role administers itself, `DEFAULT_ADMIN_ROLE` can neither grant **nor revoke** it (see *Material risks*, R2).

**Live state at audit time** (BSC mainnet, queried directly):

| Field | Value |
|---|---|
| pair `token0` / `token1` | MC / USDT (MC sorts low, so MC is `token0`) |
| `reserve0` | 6,107,621.01 MC |
| `reserve1` | 822,523.55 USDT (**≈ $822 K**, pool TVL ≈ $1.65 M) |
| `MC.balanceOf(pair)` / `USDT.balanceOf(pair)` | exactly equal to reserves — no desync |
| LP `totalSupply` | 2,236,067.98 |
| `pancakePair` | correctly set to the pair |
| `taxRecipient` | `0x627194…70b2` (holds 386,233 MC of accrued tax) |
| `tradingOpen` | `true` |
| `maxTradeUsdtValue` | 100,000e18 |
| `isExcludedFromFee[pair]` / `isTradingWhitelisted[pair]` | `false` / `false` |

The last row matters: **the pair is not exempt**, so a pair→pair self-transfer *does* incur the 6 % tax. That is the single most promising primitive in the system and it is falsified in detail below (C1).

---

## 2. Invariants derived

Targets — a vulnerability is a reachable state breaking one of these:

| # | Invariant | Status |
|---|---|---|
| I1 | `Σ MC balances == totalSupply`, permanently `≤ MAX_SUPPLY` | **Holds** — tax path debits `from` exactly `value` in total |
| I2 | No MC can be created after construction | **Holds** — no post-constructor mint path |
| I3 | `reserve0 ≤ MC.balanceOf(pair)` and `reserve1 ≤ USDT.balanceOf(pair)` | **Holds** — see C2 |
| I4 | A swap cannot decrease `K` (net of the 0.25 % fee) | **Holds** — see C1 |
| I5 | Value out of the pair requires ≥ equivalent value in | **Holds** |
| I6 | LP mint never credits more than the *measured* deposit | **Holds** — `min()` over both legs on measured deltas |
| I7 | LP burn returns strictly pro-rata of *measured* balances | **Holds** |
| I8 | No party obtains MC or USDT without a matching contribution | **Holds** |
| I9 | Privileged setters reachable only by `FEE_MANAGER_ROLE` | **Holds** |
| I10 | No unprivileged path to obtain any role | **Holds** — no public `_grantRole`, not upgradeable, constructor not re-enterable |
| I11 | Token transfers cannot re-enter the pair | **Holds** — all external calls are `STATICCALL` |
| I12 | LPs can always withdraw their share | ⚠️ **VIOLABLE — but only by `FEE_MANAGER`** (R1) |

I12 is the one broken invariant. Its only reachable breaker is a privileged key, which fails the reachability gate for this engagement; it is reported under *Material risks* rather than as a finding.

---

## 3. Triage — where the money is

Effort was concentrated in descending order of custodied value:

1. **`PancakePair` ↔ `MCToken._update` interaction** (~$1.65 M TVL) — the entire attack surface, since the pair is the only custodian and `_update` is the only non-standard code it touches. Deepest effort.
2. **`MCToken._update` / `_enforceMaxTradeValue`** (`MCToken1.sol:84–142`) — the sole custom logic; every branch traced.
3. **Authority model** (`MCToken1.sol:36–82`) — controls tax destination and the trading gate.
4. Vendored libraries — diffed against upstream, then deprioritised once confirmed unmodified.

---

## 4. Falsification of the principal candidates

The full candidate list is in *Coverage*. The four that required real arithmetic to kill are shown here, computed against the **live reserves** (`r0 = 6,107,621.01 MC`, `r1 = 822,523.55 USDT`).

### C1 — Weaponising the pair→pair self-transfer tax leak *(the strongest candidate)*

The primitive is real. `PancakePair.swap()` only forbids `to` being either token (`PancakePair.sol:167`):

```solidity
require(to != _token0 && to != _token1, 'Pancake: INVALID_TO');
```

It does **not** forbid `to == address(this)`. With `to = pair`, the pair transfers MC to itself, and `MCToken._update` sees `to == pancakePair`, so `MCToken1.sol:104–107` fires:

```solidity
if (taxAmount > 0) {
    super._update(from, taxRecipient, taxAmount);
    value -= taxAmount;
}
```

`from` is the pair — so **6 % of an attacker-chosen amount is drained out of the pair's MC balance to `taxRecipient`, while `reserve0` is unchanged**. On a normal token this is a no-op; here it is a genuine, attacker-triggerable reserve/balance desync. That is exactly the shape of a critical AMM bug.

**Why it fails.** The desync moves the *wrong way*. `swap` credits the phantom `amount0In = 0.94X`, but `K` is evaluated on `balance0`, which has *fallen* by `0.06X`:

```
balance0 = r0 − 0.06X          amount0In = 0.94X          balance1 = r1
K_lhs = (balance0·10000 − amount0In·25) · (r1·10000)      vs      K_rhs = r0·r1·10000²
```

Computed for every scale:

| `amount0Out` X | MC leaked from pair | phantom `amount0In` | K satisfied? | K deficit |
|---|---|---|---|---|
| 1 MC | 0.06 | 0.94 | ❌ | 0.000001 % |
| 1,000 MC | 60.00 | 940.00 | ❌ | 0.001021 % |
| 61,076 MC (1 %) | 3,664.57 | 57,411.64 | ❌ | 0.062350 % |
| 3,053,810 MC (50 %) | 183,228.63 | 2,870,581.88 | ❌ | 3.117500 % |
| 6,107,621 MC (100 %) | 366,457.26 | 5,741,163.75 | ❌ | 6.235000 % |

The deficit scales as `≈ 6.235 % × (X/r0)` and is **never** zero or negative. The mirror construction (`swap(0, Y, to=pair)` with real MC in) delivers the USDT to the pair itself, so the attacker receives nothing. **Verdict: the leak is real but strictly self-harming — it only makes `K` harder to satisfy, and the beneficiary is `taxRecipient`, not the attacker. Discarded.**

### C2 — Driving `MC.balanceOf(pair)` below `reserve0` via repeated `skim(pair)`

`skim` (`PancakePair.sol:188–193`) performs no `K` check and no `_update`, so if it could push balance below reserve it would permanently corrupt pricing for every subsequent trade. With `to = pair` the transferred surplus is itself taxed 6 %, which does remove MC from the pair.

**Why it fails.** `skim` transfers *exactly* the surplus, so each call removes 6 % *of the surplus only*: `balance' = reserve0 + 0.94·(balance − reserve0)`. It converges to `reserve0` **from above**, asymptotically, and can never cross it. Simulated after donating 1,000,000 MC (940,000 net of the donation's own tax):

| skim # | surplus before | `balance − reserve0` after | below reserve? |
|---|---|---|---|
| 1 | 940,000.00 | 883,600.00 | ❌ |
| 2 | 883,600.00 | 830,584.00 | ❌ |
| 4 | 780,748.96 | 733,904.02 | ❌ |
| 8 | 609,568.94 | 572,994.80 | ❌ |

The attacker destroyed 367,005 MC of their own 1,000,000 MC donation and moved `reserve0` not at all. **I3 holds. Discarded.**

### C3 — Bypassing the 100,000 USDT per-trade cap

`_enforceMaxTradeValue` (`MCToken1.sol:112–142`) is per-transfer with **no cumulative or per-block accounting**, and reads pre-swap reserves. It is trivially bypassable: chaining swaps inside a single transaction, each individually under the cap, buys **5,392,166 MC (88.3 % of the pool) in 60 chained swaps within one atomic transaction**.

**Why it fails the gate.** The cap is bypassed, but the attacker pays the full AMM price at every step — 6,235,947 USDT for that MC. Bypassing a rate limit is not value extraction; the guard was never what secured the pool. Gain is zero (negative, after fees) and strictly proportional to capital deployed. **Discarded — no disproportionate gain.**

### C4 — 6 % tax on liquidity provision

Adding liquidity routes MC to the pair, so `to == pancakePair` and the deposit is taxed. Depositing 100,000 MC + 13,467.17 USDT (router-optimal) mints **34,414.45 LP vs. 36,611.11 fair — a 6.00 % shortfall**. 6,000 MC goes to `taxRecipient`; the depositor's surplus USDT is donated pro-rata to *existing* LPs.

**Why it fails the gate.** This is a real economic defect (documented as R3), but the beneficiary is a passive existing LP, the gain requires **other users to deposit** — explicitly out of scope — and it is proportional to the victim's deposit, not independent of the attacker's stake. **Discarded — out of scope and proportional.**

---

## 5. Coverage — candidates considered and dismissed

| # | Candidate | Why dismissed |
|---|---|---|
| C1 | `swap(to = pair)` weaponising the 6 % self-transfer leak | Falsified numerically — leak worsens `K` at every scale; beneficiary is `taxRecipient`, not attacker |
| C2 | Repeated `skim(pair)` to force `balance < reserve` | Falsified — converges to `reserve0` from above; attacker destroys own donation |
| C3 | Atomic split-trade bypass of the 100 K cap | Reachable but zero gain — attacker pays full AMM price |
| C4 | 6 % tax on LP deposits diluting depositors | Requires other users to deposit (out of scope); gain proportional |
| C5 | `burn(to = pair)` to leak 6 % of the withdrawal | Self-harm — attacker's own LP is destroyed; balances re-read before `_update`, reserves stay consistent |
| C6 | Reentrancy from `_update` into the pair via `getReserves`/`token0`/`token1` | Unreachable — `_enforceMaxTradeValue` is `internal view` and the interface declares all three `external view`, so solc emits `STATICCALL`; a `view` frame cannot make a state-changing call |
| C7 | Reentrancy via `swap`'s `pancakeCall` back into MC/pair | Pair is `lock`ed; MC exposes no callback; attacker cannot pull MC out of the pair (no allowance) |
| C8 | MC supply inflation via the double `super._update` in the tax path | Arithmetic verified — debits sum to exactly `value`; `from == to` and `from == taxRecipient` cases both net out correctly in OZ v5 `_update` |
| C9 | `taxRecipient == address(0)` silently burning tax (`super._update` bypasses `_transfer`'s zero check) | Real behaviour, but deflationary only — no attacker gain. Also inapplicable: `taxRecipient` is set live |
| C10 | Stale reserves in `_enforceMaxTradeValue` during `swap` (pre-swap values) | Under-restricts the cap only; no value consequence (subsumed by C3) |
| C11 | Dust-splitting to evade tax (`value ≤ 16` ⇒ `value*6/100 == 0`) | Reachable but economically absurd — gas per 16-wei transfer exceeds the evaded tax by ~20 orders of magnitude |
| C12 | Trading MC on a second pool / another DEX to avoid the tax entirely | Only one pair is taxed by design; gain is 6 % of the attacker's *own* trade — strictly proportional |
| C13 | Role escalation to `FEE_MANAGER_ROLE` / `DEFAULT_ADMIN_ROLE` | Unreachable — no public `_grantRole`, `grantRole` gated by self-administered admin, no proxy/initializer, constructor not re-enterable |
| C14 | Upgrade / implementation-slot hijack | Unreachable — not a proxy (EIP-1967 slots all zero, not EIP-1167) |
| C15 | LP `permit` signature forgery / replay (`PancakeERC20`) | Canonical — `nonces[owner]++`, `ecrecover != address(0)` guard, chain-ID-bound domain separator |
| C16 | Bricking the pool by pushing `usdtReserve/mcReserve` extreme so the cap blocks all trades | Requires draining ~all MC (millions of USDT); attacker ends holding illiquid MC — self-harm, no gain |
| C17 | Permanently locking LPs out via the cap | Not a lock — `burn` is splittable into sub-cap chunks (any LP > ~12.16 % of the pool must split; friction only) |
| C18 | Stealing another user's in-flight MC donation to the pair via `skim` | Requires a victim mid-flow / mempool ordering — out of scope; routers do this atomically |
| C19 | Fee-on-transfer / rebasing / returns-false hostile token behaviour on the USDT leg | USDT is canonical BSC-USD: 18 decimals, no fee, no rebase, no blacklist, returns `bool` |
| C20 | `_enforceMaxTradeValue` arithmetic overflow in `mcAmount * usdtReserve` | Max ≈ 1.2e26 × 5.2e33 = 6.2e59 ≪ 1.15e77 — cannot overflow |
| C21 | Division-by-zero / empty-pool boundary in `_enforceMaxTradeValue` | Guarded by the `mcReserve == 0 \|\| usdtReserve == 0` early return (`MCToken1.sol:134`) |
| C22 | First-liquidity / `MINIMUM_LIQUIDITY` manipulation | Pool long since initialised (LP supply 2.24 M); not attacker-reachable |
| C23 | `taxRecipient == pancakePair` making sells tax-free | Requires admin misconfiguration; harmless (tax returns to the pool) |
| C24 | MC sent to `address(this)` (fee-exempt + whitelisted) being recoverable | Genuinely unrecoverable black hole — no rescue function — but grants no attacker capability |

---

## 6. Material risks outside the gate

These are **not** findings under this engagement's criteria (all require a privileged key, or a victim acting mid-exploit). They are recorded because they are the dominant real risks in this deployment.

**R1 — `FEE_MANAGER` can convert the pool into a honeypot and block all LP withdrawals. (Critical, admin-only.)**
`setTradingOpen(false)` makes `MCToken1.sol:90–92` revert *every* transfer touching the pair for non-whitelisted parties. Because `PancakePair.burn()` transfers MC **out of** the pair, `from == pancakePair` sets `isMarketTrade`, so **`burn` reverts entirely** — LPs cannot withdraw at all, not even in chunks. `skim` likewise. Meanwhile a whitelisted address can still sell. A `FEE_MANAGER` therefore holds a one-transaction switch that freezes ~$822 K of LP USDT while retaining its own exit. Combined with the fact that the entire 120 M supply was minted to a single EOA, this is full rug capability. It violates I12 and is the most consequential property of the system.

**R2 — A compromised `FEE_MANAGER` cannot be revoked.**
`_setRoleAdmin(FEE_MANAGER_ROLE, FEE_MANAGER_ROLE)` (`MCToken1.sol:41`) severs the role from `DEFAULT_ADMIN_ROLE`. Since `revokeRole` is gated by `getRoleAdmin(role)`, the default admin **cannot revoke a fee manager**, and a compromised fee manager can grant the role to further addresses at will. There is no recovery path. Symmetrically, if all fee managers renounce or lose their keys, all six setters freeze permanently. Suggested fix: `_setRoleAdmin(FEE_MANAGER_ROLE, DEFAULT_ADMIN_ROLE)`.

**R3 — Liquidity provision is taxed 6 %.**
Quantified in C4. The tax condition keys on `to == pancakePair`, which cannot distinguish a sell from an `addLiquidity` deposit. Every LP deposit loses 6 % of its MC leg and silently donates the surplus USDT to existing LPs. Suggested fix: exclude the router, or gate the tax on the transfer originating from a swap.

**R4 — Standard router sells revert.**
Because the pair receives only 94 % of the transferred MC, `swapExactTokensForTokens` (which pre-computes output from the full amount) fails the `K` check. Users must use `…SupportingFeeOnTransferTokens`. Expected for taxed tokens; noted for integrators.

**R5 — MC sent to the MC contract is permanently unrecoverable.** No rescue function exists (C24).

---

## 7. Assumptions & limitations

- **Deployed bytecode vs. source.** Contract state was read live over BSC RPC and is fully consistent with the source in this repo (`pancakePair`, `taxRecipient`, `tradingOpen`, `maxTradeUsdtValue`, `SELL_TAX_RATE == 6`, `getRoleAdmin(FEE_MANAGER_ROLE) == FEE_MANAGER_ROLE`, `totalSupply == 120 M`), and the contract is not a proxy. I did **not** perform a byte-level source-to-bytecode recompilation. If the deployed bytecode diverges from this source, the entire analysis is void.
- **USDT behaviour.** Treated as canonical BSC-USD (18 decimals, no fee-on-transfer, no rebase, no blacklist, returns `bool`) per the verified source at `0x55d3…7955`. C19 and the pair-side reasoning depend on this; a fee-on-transfer or blacklisting quote asset would require re-tracing `swap`/`burn`.
- **Pair identity.** `token0 == MC`, `token1 == USDT` confirmed on-chain. `_enforceMaxTradeValue` never validates that the non-MC side actually *is* USDT (`MCToken1.sol:125–133`) — if `setPancakePair` were pointed at, say, an MC/WBNB pair, `maxTradeUsdtValue` would silently be denominated in BNB. Admin-reachable only, so not a finding, but it is an unvalidated assumption in the code.
- **Role holders not enumerated.** Public BSC RPC endpoints rejected the `eth_getLogs` range needed to enumerate historical `RoleGranted`/`RoleRevoked` events, and non-archive nodes made deployment-block bisection unreliable. I therefore could **not** determine how many addresses currently hold `FEE_MANAGER_ROLE`, nor whether `defaultAdmin` has renounced anything. This affects only the *likelihood* framing of R1/R2, not the code analysis. An archive node or explorer would settle it.
- **Out-of-scope by instruction, and genuinely present:** mempool-ordering/MEV effects (C18), spot-price manipulation (C16), and attacks needing concurrent victim activity (C4). These were identified and consciously excluded, not overlooked.
- **`taxRecipient` (`0x627194…70b2`) was not analysed** — it is outside the repo. If it is a contract with its own sell/swap-back logic, that logic is unreviewed and could reintroduce a reentrancy or price-impact surface that this audit did not cover.

---

## 8. Calibration

Severity was reserved for gain that is large **and** roughly independent of attacker capital; confidence reflects certainty after active attempts at refutation.

No candidate reached that bar, so no severity or confidence rating is issued. C1 was the closest — it is a genuine, attacker-triggerable reserve/balance desync in a live $1.65 M pool, and on a differently-built AMM it would very likely be critical. Here it is defeated by the specific arithmetic of PancakeSwap's balance-based `K` check, verified at five scales. I state that as a falsified candidate rather than dressing it up as a finding.

The honest bottom line: the contract's *unprivileged* attack surface is small and sound. Its *privileged* surface (R1, R2) is unusually powerful and is where the actual risk to depositors lives.
