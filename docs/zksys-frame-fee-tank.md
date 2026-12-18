# zkSYS Frame fees: automatic prepaid token credit

## Fee source and wallet compatibility

Preserve V32's account-based rule: if the approved payer has tank credit for
the entire precharge, charge the tank. Otherwise use SYS if it can cover the
entire fee and any native value. Do not combine the balances. SYS is still
required for SYS being transferred. No fee-selection field is added to the
standard Frame envelope. The balance belongs to the payer address, not its
signer or verifier. Upgrading to a leanSPHINCS verifier does not move its
credit. The selected source is fixed from reservation to settlement.

Unlike V32, do not require native SYS to cover a fee actually paid by the
tank. V32 did that to retain compatibility with SYS-only admission and RPC.
The standard `eth_estimateGas` must calculate its affordability bound using
the larger of (SYS minus native call value) and eligible tank credit. The RPC
returns the usual number of gas units and `eth_getBalance` remains unchanged.
The estimator must still execute the call and the Frame path must budget its
actual verification, rotation, execution and fee-ledger writes. Preflight and
admission must check the same fee source rule; token credits are never simulated
by giving the account fake SYS. Receipts should identify the asset actually
charged, since the inclusion-time balances can differ from a quote.

The `zksys-5757` canonical Frame caller reads the runtime hash at the tank
address pinned by the profile. An absent deployment leaves fees in SYS.
A matching deployment enables prepaid fees. A different runtime rejects
the Frame. Builds without that feature supply no tank binding. A wallet
cannot select the tank on the transaction wire.

The local rehearsal exercises VM APPROVE and application execution with
synthetic credit. It covers a zero-SYS payer, prepaid priority when both
balances suffice, same-asset refunds and tips on success and APP revert, native
fallback, neither balance sufficient, native value still needing SYS, and
insufficient fee state-gas budget unwinding the approval.

The dedicated 5757 workflow runs both signed prepaid Pali transfers in one
block with the pinned tank bytecode. It compares fee observations between
forward execution and witness generation, reconstructs the final state from
the forward writes, and checks the guest's batch statement. The application
is a test contract that sums the two amounts. A deployed token transfer and
finalized settlement still require separate checks.

Bootloader-only ledger reads/writes are metered independently from EVM slot
warmth. The payer slot rebases for application SSTORE pricing but keeps actual
committed state for allocation/DA. Compare-and-write and the outer journal
protect reservation and finalization. The candidate withholds native work
for settlement before APP, and returns any unspent part afterward. Charging
66 bytes of state/DA budget per distinct fee slot is a conservative fixture
policy, not a qualified production fee schedule. Reconcile wallet limits,
the actual measured publication overhead, and the proof resource limits
before activation. Verify the estimator, mempool and settlement together
on the selected release.

## Priced RPC rehearsal

The forward fixture also runs the ordinary unsigned transaction wrapper from
a standard-shaped eth_estimateGas request against a supplied canonical state
snapshot. It uses the tank only if it covers the full effective gas-price
prepayment; native value still requires actual SYS. The EVM observes its
unchanged original GASPRICE and actual caller balance, and the same asset
receives the refund. The fixture checks the actual output state writes for the
payer's credit, coinbase tip credit, and aggregate liability reduction on
both success and revert.

Pricing divides tank credit by the effective upfront gas price; the native
interval retains maximum-fee and native-value affordability. The two sources
are searched separately, because the application can observe different
balances on opposite sides of the tank limit. A returned limit is simulated
again. The non-persisting fixture runner supplies the protected tank address
independently of the request. The fixture reserves a conservative
native and publication budget: production pricing needs calibration against
the actual runtime and forward/proving costs.

This does not activate the production RPC, add a custom fee flag, admit an
unsigned transaction, or turn an ordinary application estimate into a signed
Frame admission decision. The ordinary endpoint and its policy rerun must
use a verified deployment profile and one canonical snapshot. Do not let
state overrides or an RPC caller replace the profile, tank or token used
for real fee accounting.

## Production wiring

1. Pin the canonical token, the tank's immutable runtime (including token
   binding), and the corresponding registered 5757 genesis/profile. Do not
   use the V32 Gateway address or a wallet-supplied contract as authority.
   The token upgrade policy must preserve backing and exact-transfer
   semantics; V32's fee unit is fixed 1:1 with 18 decimals.
2. Preserve the V32 layout (credit mapping in slot 0, aggregate in slot 1)
   and port its expected-current ledger access, native resource metering and
   refund isolation. Use the same eligible snapshot in RPC, the pool and
   execution. Reserve and unwind approval, fee and nonce in one journal.
   Account for state/DA, including a previously empty coinbase credit slot.
   The pinned V32 OS patch (`0af88710…1053d7`) reserved up to three slot diffs
   (198 pubdata bytes); V33 needs verified accounting for its own fee writes.
3. Precharge debits the payer's credit without reducing aggregate liabilities.
   Reserve remains backed during app execution. Refund unused credit, tip
   coinbase (merge writes when it is the payer), and reduce aggregate credit
   by the actual base fee. Only that base fee becomes new burnable surplus.
   No transfer or burn call on every transaction.
4. Test sending the entire liquid zkSYS balance with zero SYS and a funded
   tank in Pali. For Frame-capable MetaMask, a wallet-side SYS balance check
   is allowed, but the node still uses the tank first. Also test sufficient
   credit and SYS together (the tank wins), insufficient tank with sufficient SYS
   (native fallback), neither balance sufficient, value requiring SYS, and
   first-use funding using existing `fundFor`. Rehearse replacement, reverts
   and tank fund/withdraw/burn during execution. Check node and guest parity,
   regenerate artifacts and settle a matching 5757 proof on 57 before launch.

The forward executor now carries an included Frame's actual funding source,
payer, reserve, base, tip, and refund as a host-only sidecar indexed by the
original attempt and canonical transaction hash. It is emitted only after
block-limit acceptance; the EIP-8141 receipt bytes and committed leaf do
not include it. Use the settlement branch's observed asset, not the
payer's post-application balance delta. The private tank rehearsal can
observe the same record before its journal rolls back. This does not
register or activate a prepaid profile for an ordinary public block.
