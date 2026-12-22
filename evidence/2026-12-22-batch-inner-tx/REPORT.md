# Postfiatd batch transactions and inner-transaction rules evidence

Pinned commit: `0085a1ff885d6a446369cf73a4430f75af22be55`
(postfiatorg/postfiatd). Every line citation below was verified with
`grep -n` / direct reads on a local checkout at that pin
(`git rev-parse HEAD` equal to the pin). Labels: **verified** =
citation plus harness case; **modelled** = branch order or state
transition reproduced in `harness/model.py`; **documented-only** =
cited in source, not modelled; **unproven** = not established by
this pack. Literal-table cases (`flag_constants`,
`disabled_inner_types`, `exact_result_codes`) compare transcribed
literals against literals: they are self-consistency guards only,
labelled **documented-only**, with the citations as source truth;
they do not verify the values. The constants digest case is an
integrity guard over the transcribed table, not source
verification. Where a case element is an input assumption (inner
own-preflight outcome, signature validity, outer fee/sequence
consumption succeeding), that is stated at the claim.

Limits, stated plainly: no live node was run, no transaction was
signed or applied, and no ledger was observed. Live behaviour,
amendment state (featureBatch, fixBatchInnerSigs, featureTicketBatch,
featurePermissionDelegation, and every inner transaction type's own
feature), configured fee settings, and actual account, sequence,
ticket, signer-list, and delegate state are **unproven**. At the pin,
fixBatchInnerSigs and featureBatch are declared `Supported::no,
VoteBehavior::DefaultNo` (features.macro:35,51 respectively) and
featurePermissionDelegation is also `Supported::no` (features.macro:53),
while featureTicketBatch is `Supported::yes, VoteBehavior::DefaultYes`
(features.macro:102); what any running network has enabled is
**unproven**. The harness is a synthetic Python-stdlib model over the
cited rules: accounts and inner hashes are synthetic labels, inner
outcomes are inputs, amendment booleans are inputs. It does not
reproduce signature cryptography, transaction-ID hashing, STObject
serialization beyond the batch-signing message layout, fee load
scaling, TxQ behaviour, or any inner transaction type's own
preflight/preclaim/apply logic beyond the branch tables cited.
Search results stated as "none found" cover the files named, at the
pin, and nothing wider.

File shorthands: Batch.cpp / Batch.h / apply.cpp / applySteps.cpp /
Transactor.cpp / Transactor.h =
`src/xrpld/app/tx/detail/<name>`; TxFlags.h =
`include/xrpl/protocol/TxFlags.h`; Protocol.h =
`include/xrpl/protocol/Protocol.h`; HashPrefix.h =
`include/xrpl/protocol/HashPrefix.h`; Batch.h (protocol) =
`include/xrpl/protocol/Batch.h`; TER.h =
`include/xrpl/protocol/TER.h`; transactions.macro =
`include/xrpl/protocol/detail/transactions.macro`; features.macro =
`include/xrpl/protocol/detail/features.macro`; STTx.cpp =
`src/libxrpl/protocol/STTx.cpp`; Permissions.cpp =
`src/libxrpl/protocol/Permissions.cpp`; DelegateUtils.cpp =
`src/xrpld/app/misc/detail/DelegateUtils.cpp`.

## 1. Constants, type, and amendment gate

- Universal flags (TxFlags.h:60-62): tfFullyCanonicalSig 0x80000000,
  tfInnerBatchTxn 0x40000000, tfUniversal is their OR. Batch mode
  flags (TxFlags.h:276-279): tfAllOrNothing 0x00010000, tfOnlyOne
  0x00020000, tfUntilFailure 0x00040000, tfIndependent 0x00080000.
  **documented-only** (citations are source truth;
  `flag_constants` is a literal self-consistency guard)
- tfBatchMask (TxFlags.h:285-286) is
  `~(tfUniversal | tfAllOrNothing | tfOnlyOne | tfUntilFailure |
  tfIndependent) | tfInnerBatchTxn`. A set mask bit is an invalid
  outer flag (preflight0, Transactor.cpp:87-93, reached through
  Batch::getFlagsMask, Batch.cpp:167-171), so the outer transaction
  may carry tfFullyCanonicalSig and exactly one mode bit, and may
  not carry tfInnerBatchTxn or any other bit: temINVALID_FLAG.
  **verified** (`outer_flag_mask`)
- ttBATCH is transaction type 71, Delegation::notDelegatable, gated
  on featureBatch, with sfRawTransactions required and sfBatchSigners
  optional (transactions.macro:940-947): **documented-only** for
  the type value, delegation class, feature, and field table
  (transcribed literals). The generic preflight
  feature gate returns temDISABLED when the type's feature is not
  enabled (Transactor.h:419-420), followed by the
  checkExtraFeatures gate (Transactor.h:422-423), which Batch does
  not override, so the base implementation returning true
  (Transactor.h:375-379; no override in Batch.h/Batch.cpp) makes
  it a no-op for Batch: **documented-only**. Those checks run
  before preflight1, Batch::preflight, preflight2, and
  preflightSigValidated (Transactor.h:410-435). Amendment-blocked
  outer batch is therefore temDISABLED, before any mode/count/inner
  check. **verified** (`amendment_gates`)
- A generic (non-Batch) inner-flagged transaction seen without
  featureBatch enabled is temINVALID_FLAG in generic preflight1
  (Transactor.cpp:234-235); that branch is unreachable for an
  outer Batch transaction, whose feature gate and flag mask fire
  first. A pseudo-transaction carrying tfInnerBatchTxn is
  temINVALID_FLAG in preflight0 (Transactor.cpp:47-52).
  **modelled** (`amendment_gates` computes both generic branches;
  other preflight1 branches are assumed passing inputs there, and
  `inner_preflight_wrapping` computes the pseudo branch before
  wrapping)
- maxBatchTxCount is 8 (Protocol.h:320-321). The batch signing
  prefix is make_hash_prefix('B','C','H') = 0x42434800
  (HashPrefix.h:32-37,92-93). **documented-only** (citations are
  source truth; `flag_constants` is a literal self-consistency
  guard)

## 2. Outer preflight order

invokePreflight order (Transactor.h:410-435): tx feature gate
(temDISABLED, 419-420), checkExtraFeatures gate (temDISABLED,
422-423; no-op for Batch, see section 1, **documented-only**),
preflight1 with the batch flag mask, Batch::preflight,
preflight2 (signature validity), Batch::preflightSigValidated
(batch-signer set and signatures). Inside preflight1
(Transactor.cpp:162-243) the batch-relevant order is: TicketSequence
without featureTicketBatch is temMALFORMED (168-172); sfDelegate
without featurePermissionDelegation is temDISABLED and delegate ==
account is temBAD_SIGNER (174-181); preflight0 flag-mask check
(87-93, via 183-184); zero account is temBAD_SRC_ACCOUNT
(186-191); excluded account/destination; malformed fee
(non-native, negative, or illegal amount) is temBAD_FEE (213-219);
signing-key shape is temBAD_SIGNATURE for a non-empty key of
unknown type (104-114, via 221-222); ticket (Sequence 0 with
TicketSequence present, STTx.cpp:216-228) plus AccountTxnID is
temINVALID (230-232); inner flag without featureBatch is
temINVALID_FLAG (234-235, unreachable for outer Batch, section 1).
**modelled** subset (`amendment_gates`, `outer_flag_mask`,
`outer_preflight_branches`, `delegate_interaction`): feature
gate, TicketSequence/featureTicketBatch, delegate, flag mask,
zero account, non-native/negative fee, signing-key shape, and
ticket plus AccountTxnID branches and their pairwise order.
**documented-only** rest: checkExtraFeatures no-op,
exclusion-list and NetworkID branches (Transactor.cpp:54-76,
193-211), and the isLegalAmount upper bound within the fee check
(213-219).

## 3. Batch::preflight: mode, count, inner rules

Batch::preflight (Batch.cpp:206-403) runs in this exact order:

- Mode: popcount of the four mode bits must be exactly 1, else
  temINVALID_FLAG (212-219). Zero modes and multiple modes are the
  same code; there is no default mode. **verified**
  (`mode_popcount`)
- Count: sfRawTransactions size <= 1 is temARRAY_EMPTY (221-227) —
  an empty array and a single inner are indistinguishable by code —
  and size > 8 is temARRAY_TOO_LARGE (229-234). Valid counts are
  2 through 8 inclusive. **verified** (`inner_count_bounds`)
- Per inner, in array order (273-400):
  1. Duplicate inner transaction ID (hash) is temREDUNDANT
     (277-283). This is exact-duplicate detection only: two inners
     with the same account and sequence but different contents pass
     this check. **verified** (`inner_duplicate_hash`)
  2. Nested batch (inner type ttBATCH) is temINVALID (285-292).
     **verified** (`nested_and_disabled_inners`)
  3. Disabled inner types are temINVALID_INNER_BATCH (294-300).
     The disabled list (Batch.h:58-74) is the six vault types
     (ttVAULT_CREATE 65 through ttVAULT_CLAWBACK 70) and nine
     lending types (ttLOAN_BROKER_SET 74, ttLOAN_BROKER_DELETE 75,
     ttLOAN_BROKER_COVER_DEPOSIT 76, ttLOAN_BROKER_COVER_WITHDRAW
     77, ttLOAN_BROKER_COVER_CLAWBACK 78, ttLOAN_SET 80,
     ttLOAN_DELETE 81, ttLOAN_MANAGE 82, ttLOAN_PAY 84); type
     values from transactions.macro:853-947,955-1074. No other type
     is excluded by this list; every other type still has to pass
     its own preflight (step 7). Rejection behaviour for sampled
     types (65, 84) **verified** (`nested_and_disabled_inners`);
     completeness of the 15-type list and its values
     **documented-only** (citations are source truth;
     `disabled_inner_types` is a literal self-consistency guard)
  4. Missing tfInnerBatchTxn on the inner is temINVALID_FLAG
     (302-309). Extra inner flag bits are not judged here; the
     inner's own flag mask judges them in its preflight.
     **verified** (`inner_flag_required`)
  5. Inner signature fields, in this order: sfTxnSignature present
     is temBAD_SIGNATURE, sfSigners present is temBAD_SIGNER,
     non-empty sfSigningPubKey is temBAD_REGKEY (240-272,311-312).
     The same three checks apply to an sfCounterpartySignature
     object when present (314-325); an empty counterparty-signature
     object passes. Inners are unsigned by construction.
     **verified** (`inner_signature_fields`)
  6. Inner fee must be native and exactly zero, else temBAD_FEE
     (327-335); a non-native zero and a negative native fee both
     fail. **verified** (`inner_fee_rules`)
  7. The inner's own preflight runs with tapBATCH and the parent
     batch ID (337-340); any non-tesSUCCESS inner preflight result
     is wrapped as temINVALID_INNER_BATCH (340-347), whatever the
     inner code was — including an inner feature gate
     (temDISABLED) and the pseudo-transaction inner-flag check.
     The inner code is logged, not returned. **verified** for the
     wrapping (`inner_preflight_wrapping`); the inner's own
     preflight outcome is an explicit input assumption there,
     except the pseudo-transaction branch, which the model
     computes (Transactor.cpp:47-52) before wrapping. No inner
     type's own preflight logic is modelled.
  8. Sequence/ticket presence: TicketSequence present with non-zero
     Sequence is temSEQ_AND_TICKET (349-359), and neither
     TicketSequence nor a non-zero Sequence is also
     temSEQ_AND_TICKET (361-370). Exactly one sequencing mechanism,
     with Sequence 0 as the ticket form's placeholder. **verified**
     (`inner_seq_ticket_presence`)
  9. Duplicate sequence/ticket values for the same account are
     temREDUNDANT, but only under tfAllOrNothing and tfUntilFailure
     (372-399). Sequence and ticket values share one per-account
     set, so a sequence value colliding with a ticket value for the
     same account is also redundant. Under tfOnlyOne and
     tfIndependent duplicate sequence/ticket values pass preflight
     and are resolved at apply time (section 6). Different accounts
     never collide. **verified** (`duplicate_seq_ticket_by_mode`)
- Order consequences: mode before count, count before any inner
  check, duplicate-hash before nested-type for the same inner, fee
  before inner preflight, inner preflight before sequence/ticket
  presence. **verified** (`preflight_order`)

## 4. Authorization: outer signer, batch signers, counterparty, delegate

- Required batch signers (Batch.cpp:412-427): every inner account
  other than the outer account, plus every inner sfCounterparty
  other than the outer account, deduplicated as a set. Inners from
  the outer account need no batch signer; the outer signature covers
  them. An inner sfDelegate is not consulted for this set.
  **verified** (`required_signers`)
- Batch-signer validation (Batch.cpp:429-497), in
  preflightSigValidated, after Batch::preflight and preflight2:
  sfBatchSigners size > 8 is temARRAY_TOO_LARGE (436-441); a signer
  equal to the outer account is temBAD_SIGNER (451-457); a duplicate
  signer is temREDUNDANT (459-465); a signer not in the required
  set is temBAD_SIGNER (467-474); then batch signatures are checked
  (477-487, failure temBAD_SIGNATURE; with an empty sfBatchSigners
  array checkBatchSign's loop is a no-op returning tesSUCCESS,
  Transactor.cpp:789-830, so no signature failure is reachable
  then); finally any required signer
  left unmatched — including sfBatchSigners absent or empty while
  required signers exist — is temBAD_SIGNER (490-495), which is
  therefore the empty-array outcome, not temBAD_SIGNATURE. A signer
  with no corresponding inner/counterparty account is rejected,
  not ignored. **verified** (`batch_signers_validation`,
  `batch_signer_signature_stage`)
- What batch signers sign: serializeBatch writes the batch prefix,
  the outer flags, the inner count, then each inner transaction ID
  in array order (Batch.h (protocol):24-35; IDs from
  STTx::getBatchTransactionIDs, STTx.cpp:626-649). Single-sign and
  multi-sign batch signers are dispatched on empty SigningPubKey
  (STTx.cpp:314-324); the multi-sign form appends the signer
  account to the same message (STTx.cpp:554-578) and inherits the
  generic multi-sign shape rules (sorted, no duplicates, bounded
  count, no single+multi mix, STTx.cpp:474-552). Changing the mode
  flags, inner set, or inner order changes the signed message.
  **verified** for layout (`serialize_batch_layout`);
  signature cryptography **documented-only**.
- Preclaim signature checks: Batch::checkSign runs the generic
  outer checkSign first, then checkBatchSign (Batch.cpp:516-526).
  The outer account may single-sign (master or regular key;
  disabled master is tefMASTER_DISABLED, wrong key tefBAD_AUTH or
  tefBAD_AUTH_MASTER, Transactor.cpp:832-891) or multi-sign
  (no signer list tefNOT_MULTI_SIGNING, signer not in list
  tefBAD_SIGNATURE, quorum unmet tefBAD_QUORUM,
  Transactor.cpp:893-1063). checkBatchSign (Transactor.cpp:786-830)
  applies the same single/multi rules per batch signer against that
  signer's account; a batch signer whose account does not exist is
  accepted only when the signing key is that account's master key,
  and that match returns tesSUCCESS immediately, without checking
  any later batch signers in that loop (813-821). **modelled**
  for the single-signer branch outcomes
  (`outer_and_batch_signing`); the immediate-return quirk itself
  is **documented-only**: the harness does not loop over later
  signers, so skipping them is cited, not modelled.
- Inner signature checks are skipped, defensively re-checked: with
  a parent batch ID and featureBatch enabled, generic checkSign
  returns tesSUCCESS for an inner with no signature fields and
  temINVALID_FLAG if TxnSignature, SigningPubKey, or Signers is
  present (Transactor.cpp:727-738); preflight2 likewise skips
  signature validity for inner-flagged transactions
  (Transactor.cpp:261-263). Inner authorization therefore rests
  entirely on the outer signature plus batch signers.
  **verified** (`check_sign_inner_skip`)
- Delegate interaction: the outer Batch type is notDelegatable
  (transactions.macro:941, **documented-only** transcribed table
  value), and isDelegatable returns false for
  notDelegatable types (Permissions.cpp:191-192), so a delegate
  permission for Batch (value ttBATCH + 1 = 72) cannot be granted
  through the delegation path. If an outer
  batch nevertheless carries sfDelegate, generic rules still apply:
  featurePermissionDelegation off is temDISABLED, delegate ==
  account is temBAD_SIGNER (Transactor.cpp:174-181), the delegate
  is the signing account (Transactor.cpp:779-783) and fee payer,
  and checkTxPermission requires the checked transaction's own
  type + 1 in the delegate entry (DelegateUtils.cpp:25-42, value
  computed at line 32) or returns tecNO_DELEGATE_PERMISSION
  (Transactor.cpp:315-328, invoked at applySteps.cpp:216-218):
  72 for an outer Batch, but for an inner transaction its own
  type + 1 — an inner ttPAYMENT (0, transactions.macro:46)
  requires 1, and 72 does not pass for it. An inner carrying
  sfDelegate gets the same generic preflight checks (wrapped as
  temINVALID_INNER_BATCH on failure) and its own preclaim
  checkPermission against its own type, but the delegate is not
  added to the required batch signers (section 4, first bullet)
  and the inner fee is zero, so the delegate-pays-fee branch
  (Transactor.cpp:449-460) moves nothing. Whether a delegate
  entry with value 72 can exist by any other route is **unproven**.
  **modelled** for the branch/permission outcomes
  (`delegate_interaction`, `required_signers`); notDelegatable
  itself **documented-only** as above.

## 5. Fees

- Inner fee is zero (section 3); generic checkFee under tapBATCH
  accepts exactly zero and returns temBAD_FEE otherwise, and
  temBAD_FEE for a non-native fee (Transactor.cpp:380-395).
  **verified** (`check_fee_tapbatch`)
- Outer base fee (Batch::calculateBaseFee, Batch.cpp:53-165):
  batchBase = fees.base + Transactor::calculateBaseFee(outer),
  where the generic part is fees.base plus one fees.base per outer
  multisig signer (Transactor.cpp:330-346 in the generic
  calculateBaseFee); plus the sum of each inner's own
  calculateBaseFee; plus one fees.base per batch signature (a
  single-sign batch signer counts 1, a multi-sign batch signer
  counts its nested signers, 128-134,146). Overflow, more than 8
  inners, more than 8 batch signers, or a nested inner batch in
  this calculation return INITIAL_XRP instead of a sum (62-68,
  78-85, 91-98, 101-108, 119-126, 137-161). The numeric value of
  INITIAL_XRP and the configured fees.base are not modelled.
  **modelled** (`base_fee_formula`); overflow branches
  **documented-only**.
- The outer fee is paid by the outer account (or its delegate) in
  the generic apply path before Batch::doApply, which itself only
  returns tesSUCCESS (Batch.cpp:538-542; Transactor::apply
  consumes the sequence proxy then pays the fee,
  Transactor.cpp:690-705). Inner application happens after the
  outer transaction is applied (apply.cpp:267-282), in a separate
  whole-batch view, so outer fee and outer sequence consumption
  stand even when every inner fails or an all-or-nothing batch
  rolls back. **modelled** (`apply_result_surfacing` computes
  fee paid, balance after, and outer sequence after per mode,
  alongside the discarded/retained inner view; input assumption:
  outer sequence consumption and fee payment succeed and the
  outer TER is tesSUCCESS)

## 6. Apply semantics per mode

Inner application (apply.cpp:181-245): inners are attempted in
array order, each in its own per-transaction view over the
whole-batch view (196-201). An inner counts as applied exactly when
its result is tesSUCCESS or a tec claim (code >= tecCLAIM 100,
TER.h:281,683); only then is its per-transaction view pushed into
the whole-batch view (211-214). The whole-batch view is pushed into
the ledger view only when applyBatchTransactions returns true
(276-279); otherwise every inner change, including earlier
successes and consumed sequences/tickets, is discarded. A tec inner
that is retained keeps only its sequence/ticket consumption (and
zero fee): the generic tec path resets the context and re-consumes
the sequence proxy (Transactor.cpp:1278-1373,1151-1201). Non-tes,
non-tec inner results (tem/tef/ter) retain nothing. The outer
result is tesSUCCESS and applyTransaction returns Success whenever
the outer transaction applied, regardless of inner outcomes
(apply.cpp:267-282); inner result codes are not surfaced as the
outer TER. Inner metadata carries the parent batch ID
(ApplyContext/ApplyStateTable path, documented-only here).

- tfAllOrNothing: the first non-tesSUCCESS inner — tec included —
  returns false immediately (232-235); later inners are not
  attempted and the whole batch view is discarded, so earlier
  successes roll back and no inner sequence/ticket consumption
  stands. All-tesSUCCESS retains every inner. **verified**
  (`apply_all_or_nothing`, `seq_consumption_across_inners`)
- tfUntilFailure: inners run until the first non-tesSUCCESS inner,
  which is attempted and then stops the loop (237-238); earlier
  successes stand, a tec stopper's sequence consumption stands,
  later inners are not attempted. If the first inner fails without
  a tec, applied is 0 and the whole view is discarded (244).
  **verified** (`apply_until_failure`)
- tfOnlyOne: inners run until the first tesSUCCESS, which stops
  the loop (240-241); failures before it do not stop the loop, and
  tec failures before the success keep their sequence consumption
  in the retained view. With no success, retained tec inners still
  make applied non-zero and their sequence consumption stands; with
  only tem/tef/ter failures the whole view is discarded.
  **verified** (`apply_only_one`)
- tfIndependent: no result stops the loop; every inner is
  attempted, successes and tec sequence consumptions stand,
  other failures retain nothing. Applied 0 discards the whole view
  (a no-op, since nothing was pushed). **verified**
  (`apply_independent`)
- Result surfacing: outer tesSUCCESS / Success in all four modes
  (tfAllOrNothing, tfUntilFailure, tfOnlyOne, tfIndependent)
  even on total inner failure or all-or-nothing rollback; the
  Success value is computed from outer-applied state in the
  model (apply.cpp:267-296), not injected. **verified**
  (`apply_result_surfacing`, under the outer-applied input
  assumption stated in section 5)
- Sequence/ticket state across inners: generic checkSeqProxy
  (Transactor.cpp:479-549) gives terNO_ACCOUNT for a missing
  account, terPRE_SEQ for a future sequence, tefPAST_SEQ for a past
  sequence, terPRE_TICKET when the ticket is not yet below the
  account sequence, tefNO_TICKET when the ticket does not exist,
  and temSEQ_AND_TICKET for ticket plus non-zero sequence under
  featureTicketBatch; with featureTicketBatch off, ticket plus
  non-zero sequence takes the sequence branch instead
  (non-zero Sequence is always a sequence proxy,
  STTx.cpp:216-228; Transactor.cpp:500-523), so it resolves by
  sequence comparison and the ticket field is ignored there. Because retained inners consume sequence/
  ticket in the batch view, duplicate-sequence inners allowed by
  tfOnlyOne/tfIndependent preflight resolve as: first consumes,
  second is tefPAST_SEQ (or tefNO_TICKET for a reused ticket);
  consecutive sequences both apply. **verified**
  (`check_seq_proxy`, `seq_consumption_across_inners`)

## 7. Local checks and inner validity

- passesLocalChecks' raw-transaction check (STTx.cpp:786-826):
  sfBatchSigners over 8, sfRawTransactions over 8, or a nested
  ttBATCH inner each fail local checks; inner templates are applied
  and template errors fail. This is a local/relay check, separate
  from consensus preflight. **modelled**
  (`local_checks_and_validity`)
- checkValidity (apply.cpp:43-122): an inner-flagged transaction
  with featureBatch enabled and any signature field is SigBad
  (53-61). Without fixBatchInnerSigs it can still be marked Valid
  through local checks (63-78); with fixBatchInnerSigs enabled that
  legacy path is removed and the inner falls through to normal
  signature validation, which an unsigned inner cannot pass
  (66-79, then 81-122). **modelled**
  (`local_checks_and_validity`); live fix state **unproven**.

## 8. Exact result codes

Values from TER.h:87-144 (tem), 166-188 (tef), 214-230 (ter), 244
(tes), 281-364 (tec), counting implicit enumerators from the
anchored values temMALFORMED -299, tefFAILURE -199, terRETRY -99,
tesSUCCESS 0, and the explicit tec values. **documented-only**
(citations are source truth; `exact_result_codes` is a literal
self-consistency guard, not verification of the values): temMALFORMED -299, temBAD_FEE -295,
temBAD_REGKEY -289, temBAD_SIGNATURE -282, temBAD_SRC_ACCOUNT -281,
temINVALID -277, temINVALID_FLAG -276, temREDUNDANT -275,
temDISABLED -273, temBAD_SIGNER -272, temUNKNOWN -264,
temSEQ_AND_TICKET -263, temARRAY_EMPTY -253, temARRAY_TOO_LARGE
-252, temINVALID_INNER_BATCH -250, tefFAILURE -199, tefBAD_AUTH
-196, tefPAST_SEQ -190, tefMASTER_DISABLED -188, tefBAD_SIGNATURE
-186, tefBAD_QUORUM -185, tefNOT_MULTI_SIGNING -184,
tefBAD_AUTH_MASTER -183, tefNO_TICKET -180, terRETRY -99,
terNO_ACCOUNT -96, terPRE_SEQ -92, terPRE_TICKET -88, tesSUCCESS 0,
tecCLAIM 100, tecINSUFF_FEE 136, tecNO_DELEGATE_PERMISSION 198.

## 9. What remains unproven

Live amendment activation (featureBatch, fixBatchInnerSigs,
featureTicketBatch, featurePermissionDelegation, and each inner
type's feature), configured fee base and load scaling, the numeric
INITIAL_XRP sentinel, actual account/sequence/ticket/signer-list/
delegate state, signature cryptography and transaction-ID hashing,
TxQ and relay behaviour around inner-flagged transactions, inner
metadata contents beyond the parent batch ID, every inner type's
own preflight/preclaim/apply rules, and any behaviour of operations
not searched above are **unproven** by this pack. The harness
establishes the branch orders, authorization set
construction, mode apply semantics including rollback and partial
retention, sequence/ticket resolution, and fee formula shape
above at the pinned commit; flag, type, disabled-list, and code
values rest on their citations, with literal-table cases and the
constants digest as self-consistency/integrity guards only. It
establishes nothing about a running ledger.
