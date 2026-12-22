# Index — 2026-12-22 batch transactions and inner-transaction rules

Pinned postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`.
Every claim in REPORT.md maps to a pinned citation or a harness case.
Literal-table cases are self-consistency guards labelled
documented-only; citations are source truth for those values
(`harness/model.py`, output in `logs/harness.json` / `logs/harness.log`).
Batch.cpp / Batch.h / apply.cpp / applySteps.cpp / Transactor.cpp /
Transactor.h = `src/xrpld/app/tx/detail/<name>`;
TxFlags.h = `include/xrpl/protocol/TxFlags.h`;
Protocol.h = `include/xrpl/protocol/Protocol.h`;
HashPrefix.h = `include/xrpl/protocol/HashPrefix.h`;
Batch.h (protocol) = `include/xrpl/protocol/Batch.h`;
TER.h = `include/xrpl/protocol/TER.h`;
transactions.macro = `include/xrpl/protocol/detail/transactions.macro`;
features.macro = `include/xrpl/protocol/detail/features.macro`;
STTx.cpp = `src/libxrpl/protocol/STTx.cpp`;
Permissions.cpp = `src/libxrpl/protocol/Permissions.cpp`;
DelegateUtils.cpp = `src/xrpld/app/misc/detail/DelegateUtils.cpp`.

| Claim | Source / case | Label |
|---|---|---|
| Universal and mode flag values (S1) | TxFlags.h:60-62,276-279; flag_constants (literal self-consistency guard) | documented-only |
| tfBatchMask rejects inner flag and unknown bits on outer (S1) | TxFlags.h:285-286, Batch.cpp:167-171, Transactor.cpp:87-93; outer_flag_mask | verified |
| ttBATCH 71, notDelegatable, featureBatch, required/optional fields (S1) | transactions.macro:940-947 (transcribed literals) | documented-only |
| Amendment-blocked outer batch is temDISABLED before other checks (S1) | Transactor.h:410-435; amendment_gates | verified |
| checkExtraFeatures temDISABLED gate, no-op for Batch (S1/S2) | Transactor.h:375-379,422-423; no Batch override in Batch.h/Batch.cpp | documented-only |
| fixBatchInnerSigs (35) / featureBatch (51) / PermissionDelegation (53) Supported::no, TicketBatch (102) Supported::yes at pin (Limits) | features.macro:35,51,53,102 | documented-only |
| Generic inner flag without featureBatch (unreachable for outer Batch), pseudo inner flag (S1) | Transactor.cpp:47-52,234-235; amendment_gates, inner_preflight_wrapping (computed) | modelled |
| maxBatchTxCount 8, batch prefix 0x42434800 (S1) | Protocol.h:320-321, HashPrefix.h:32-37,92-93; flag_constants (literal self-consistency guard) | documented-only |
| Outer preflight order, modelled subset: feature gate, TicketSequence/featureTicketBatch, delegate, flag mask, zero account, fee, signing-key shape, ticket+AccountTxnID (S2) | Transactor.h:410-435, Transactor.cpp:104-114,162-243, STTx.cpp:216-228; amendment_gates, outer_flag_mask, outer_preflight_branches, delegate_interaction | modelled |
| Outer preflight rest: checkExtraFeatures no-op, exclusion-list, NetworkID, isLegalAmount bound (S2) | Transactor.h:375-379,422-423, Transactor.cpp:54-76,193-211,213-219 | documented-only |
| Exactly one mode bit, else temINVALID_FLAG (S3) | Batch.cpp:212-219; mode_popcount | verified |
| Inner count 2-8; 0/1 temARRAY_EMPTY, 9+ temARRAY_TOO_LARGE (S3) | Batch.cpp:221-234; inner_count_bounds | verified |
| Duplicate inner hash temREDUNDANT, exact-duplicate only (S3) | Batch.cpp:277-283; inner_duplicate_hash | verified |
| Nested batch inner temINVALID (S3) | Batch.cpp:285-292; nested_and_disabled_inners | verified |
| Disabled inner rejection for sampled types 65/84 (S3) | Batch.cpp:294-300; nested_and_disabled_inners | verified |
| Disabled vault/lending list completeness, 15 values (S3) | Batch.h:58-74, transactions.macro:853-947,955-1074; disabled_inner_types (literal self-consistency guard) | documented-only |
| Inner tfInnerBatchTxn required (S3) | Batch.cpp:302-309; inner_flag_required | verified |
| Inner/counterparty signature-field prohibitions and codes (S3) | Batch.cpp:240-272,311-325; inner_signature_fields | verified |
| Inner fee native zero only, else temBAD_FEE (S3) | Batch.cpp:327-335; inner_fee_rules | verified |
| Inner preflight failure wrapped temINVALID_INNER_BATCH; own outcome input except computed pseudo branch (S3) | Batch.cpp:337-347, Transactor.cpp:47-52; inner_preflight_wrapping | verified |
| Exactly one of Sequence/TicketSequence (S3) | Batch.cpp:349-370; inner_seq_ticket_presence | verified |
| Duplicate seq/ticket only AoN/UntilFailure, shared per-account set (S3) | Batch.cpp:372-399; duplicate_seq_ticket_by_mode | verified |
| Batch preflight branch order consequences (S3) | Batch.cpp:206-403; preflight_order | verified |
| Required batch signers: non-outer inner accounts + counterparties, delegate excluded (S4) | Batch.cpp:412-427; required_signers | verified |
| Batch-signer set validation codes and order, empty signers = missing-required temBAD_SIGNER not temBAD_SIGNATURE (S4) | Batch.cpp:429-497; batch_signers_validation, batch_signer_signature_stage | verified |
| Batch signing message layout, mode/order sensitivity (S4) | Batch.h (protocol):24-35, STTx.cpp:314-324,554-578,626-649; serialize_batch_layout | verified |
| Multi-sign shape rules for batch signers (S4) | STTx.cpp:474-552 | documented-only |
| Outer single/multi signing outcomes, batch checkSign order (S4) | Batch.cpp:516-526, Transactor.cpp:786-830,832-891,893-1063; outer_and_batch_signing | modelled |
| Uncreated batch signer master-only branch outcome (S4) | Transactor.cpp:813-821; outer_and_batch_signing | modelled |
| Uncreated-signer immediate return skipping later signers (S4) | Transactor.cpp:813-821 (harness does not loop later signers) | documented-only |
| Inner signature check skipped, defensive temINVALID_FLAG (S4) | Transactor.cpp:261-263,727-738; check_sign_inner_skip | verified |
| Delegate: outer permission 72, inner permission innerType+1 (ttPAYMENT 0 requires 1, 72 fails), inner delegate handling (S4) | Permissions.cpp:191-192, DelegateUtils.cpp:25-42, transactions.macro:46, Transactor.cpp:174-181,315-328,449-460,779-783, applySteps.cpp:216-218; delegate_interaction, required_signers | modelled |
| Delegate: notDelegatable table value (S4) | transactions.macro:941 | documented-only |
| Inner checkFee tapBATCH zero-only (S5) | Transactor.cpp:380-395; check_fee_tapbatch | verified |
| Outer base-fee formula shape (S5) | Batch.cpp:53-165, Transactor.cpp:330-346; base_fee_formula | modelled |
| Base-fee overflow/INITIAL_XRP branches (S5) | Batch.cpp:62-161 | documented-only |
| Outer fee/sequence consumed before inners, stand regardless of inner outcome; outer-applied input assumption (S5) | Batch.cpp:538-542, Transactor.cpp:690-705, apply.cpp:267-282; apply_result_surfacing (computed fee/balance/seq) | modelled |
| Applied = tes or tec; per-tx and whole-batch view push rules (S6) | apply.cpp:181-245,267-282, TER.h:281,680-684; apply_* cases | verified |
| Tec retained inner keeps sequence/ticket consumption only (S6) | Transactor.cpp:1151-1201,1278-1373; apply_* cases | modelled |
| tfAllOrNothing rollback incl. tec stopper, later inners unattempted (S6) | apply.cpp:232-235; apply_all_or_nothing | verified |
| tfUntilFailure stop point and partial retention (S6) | apply.cpp:237-238,244; apply_until_failure | verified |
| tfOnlyOne first-success stop, pre-success tec retention (S6) | apply.cpp:240-241,244; apply_only_one | verified |
| tfIndependent continue on every result (S6) | apply.cpp:221-244; apply_independent | verified |
| Outer tesSUCCESS/Success surfacing, all four modes incl. tfUntilFailure, computed not injected (S6) | apply.cpp:267-296, Batch.cpp:538-542; apply_result_surfacing | verified |
| checkSeqProxy outcomes incl. ticket+nonzero-seq featureTicketBatch off sequence branch (S6) | Transactor.cpp:479-549, STTx.cpp:216-228; check_seq_proxy | verified |
| Duplicate seq/ticket resolution at apply, consecutive seqs (S6) | apply.cpp:196-214, Transactor.cpp:479-549,581-597; seq_consumption_across_inners | verified |
| Inner metadata parent batch ID (S6) | ApplyContext/ApplyStateTable path cited in REPORT | documented-only |
| Local raw-transaction checks (S7) | STTx.cpp:786-826; local_checks_and_validity | modelled |
| Inner validity and fixBatchInnerSigs legacy path (S7) | apply.cpp:43-122; local_checks_and_validity | modelled |
| Exact result-code values (S8) | TER.h:87-144,166-188,214-230,244,281-364; exact_result_codes (literal self-consistency guard) | documented-only |
| Canonical constants digest, full SHA-256, asserted against hardcoded expected value (integrity guard, not source verification) | harness/model.py EXPECTED_CONSTANTS_SHA256; constants_canonical_sha256_full | documented-only |
| Live amendment state, fees, account state (S9) | no live source consulted | unproven |
