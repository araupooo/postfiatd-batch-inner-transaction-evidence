#!/usr/bin/env python3
"""Offline batch-transaction and inner-transaction rules model.

Pinned postfiatd 0085a1ff885d6a446369cf73a4430f75af22be55.
Batch: src/xrpld/app/tx/detail/Batch.cpp:53-544, Batch.h:31-75.
Apply loop: src/xrpld/app/tx/detail/apply.cpp:43-122,181-302.
Generic transactor: src/xrpld/app/tx/detail/Transactor.cpp:43-96,
162-275,309-328,380-442,479-549,581-597,707-830,832-1063,
1151-1201,1213-1435; Transactor.h:410-435.
Dispatch/preclaim order: src/xrpld/app/tx/detail/applySteps.cpp:
146-234,335-478.
Flags: include/xrpl/protocol/TxFlags.h:60-63,275-286.
Types/features: include/xrpl/protocol/detail/transactions.macro:
853-947,955-1074; features.macro:35,51,53,102.
Bounds/prefix: include/xrpl/protocol/Protocol.h:320-321;
HashPrefix.h:32-37,92-93; include/xrpl/protocol/Batch.h:24-35.
Batch signing: src/libxrpl/protocol/STTx.cpp:299-333,414-472,
474-578,626-649,786-826.
Delegate: src/libxrpl/protocol/Permissions.cpp:42-52,150-195;
src/xrpld/app/misc/detail/DelegateUtils.cpp:25-42.
Codes: include/xrpl/protocol/TER.h:87-144,166-188,214-230,244,
281-364 (implicit enumerators counted from anchored values).
Synthetic stdlib model only; it does not execute postfiatd code,
sign or apply a transaction, or observe any ledger. Accounts are
synthetic labels, hashes are synthetic labels, inner outcomes are
inputs, amendment booleans are inputs, not live-state claims.
"""
import hashlib, json, struct, sys

PIN = "0085a1ff885d6a446369cf73a4430f75af22be55"
# TxFlags.h:60-63,276-286
TF = {"tfFullyCanonicalSig": 0x80000000, "tfInnerBatchTxn": 0x40000000,
      "tfAllOrNothing": 0x00010000, "tfOnlyOne": 0x00020000,
      "tfUntilFailure": 0x00040000, "tfIndependent": 0x00080000}
TF["tfUniversal"] = TF["tfFullyCanonicalSig"] | TF["tfInnerBatchTxn"]
MODES = ["tfAllOrNothing", "tfOnlyOne", "tfUntilFailure", "tfIndependent"]
MODE_BITS = 0
for _m in MODES:
    MODE_BITS |= TF[_m]
# tfBatchMask = ~(tfUniversal | modes) | tfInnerBatchTxn (TxFlags.h:285-286):
# a set bit in the mask is an invalid outer flag, so tfInnerBatchTxn and
# every non-mode, non-canonical bit are invalid on the outer transaction.
BATCH_MASK = (~(TF["tfUniversal"] | MODE_BITS) | TF["tfInnerBatchTxn"]) & 0xFFFFFFFF
MAX_BATCH = 8          # Protocol.h:321 maxBatchTxCount
TT_BATCH = 71          # transactions.macro:940
TT_PAYMENT = 0         # transactions.macro:46 (not in CONSTANTS digest)
# Batch.h:58-74 disabledTxTypes, values from transactions.macro
DISABLED = {"ttVAULT_CREATE": 65, "ttVAULT_SET": 66, "ttVAULT_DELETE": 67,
            "ttVAULT_DEPOSIT": 68, "ttVAULT_WITHDRAW": 69,
            "ttVAULT_CLAWBACK": 70, "ttLOAN_BROKER_SET": 74,
            "ttLOAN_BROKER_DELETE": 75, "ttLOAN_BROKER_COVER_DEPOSIT": 76,
            "ttLOAN_BROKER_COVER_WITHDRAW": 77,
            "ttLOAN_BROKER_COVER_CLAWBACK": 78, "ttLOAN_SET": 80,
            "ttLOAN_DELETE": 81, "ttLOAN_MANAGE": 82, "ttLOAN_PAY": 84}
BATCH_PREFIX = (ord("B") << 24) + (ord("C") << 16) + (ord("H") << 8)  # HashPrefix.h:32-37,93
# TER.h implicit enumerators counted from temMALFORMED=-299 (87),
# tefFAILURE=-199 (166), terRETRY=-99 (214), tesSUCCESS=0 (244),
# explicit tec values (281-364).
CODES = {"temMALFORMED": -299, "temBAD_FEE": -295, "temBAD_REGKEY": -289,
         "temBAD_SIGNATURE": -282, "temBAD_SRC_ACCOUNT": -281,
         "temINVALID": -277, "temINVALID_FLAG": -276, "temREDUNDANT": -275,
         "temDISABLED": -273, "temBAD_SIGNER": -272, "temUNKNOWN": -264,
         "temSEQ_AND_TICKET": -263, "temARRAY_EMPTY": -253,
         "temARRAY_TOO_LARGE": -252, "temINVALID_INNER_BATCH": -250,
         "tefFAILURE": -199, "tefBAD_AUTH": -196, "tefPAST_SEQ": -190,
         "tefMASTER_DISABLED": -188, "tefBAD_SIGNATURE": -186,
         "tefBAD_QUORUM": -185, "tefNOT_MULTI_SIGNING": -184,
         "tefBAD_AUTH_MASTER": -183, "tefNO_TICKET": -180,
         "terRETRY": -99, "terNO_ACCOUNT": -96, "terPRE_SEQ": -92,
         "terPRE_TICKET": -88, "tesSUCCESS": 0, "tecCLAIM": 100,
         "tecINSUFF_FEE": 136, "tecNO_DELEGATE_PERMISSION": 198}
CONSTANTS = {"pin": PIN, "tf": TF, "batch_mask": BATCH_MASK,
             "max_batch_tx_count": MAX_BATCH, "tt_batch": TT_BATCH,
             "disabled_inner_types": DISABLED, "batch_prefix": BATCH_PREFIX,
             "codes": CODES}
EXPECTED_CONSTANTS_SHA256 = "4ffbec9ba741da48d8578ec222ef1d38f13859f967aec6dbdb4e8b52fec32311"

def inner(**kw):
    d = {"hash": "h1", "type": 0, "account": "outer", "counterparty": None,
         "delegate": None, "flags": TF["tfInnerBatchTxn"], "fee": 0,
         "fee_native": True, "seq": 5, "ticket": None,
         "txn_signature": False, "signers": False, "signing_pubkey": False,
         "counterparty_sig": None, "preflight": "tesSUCCESS", "pseudo": False}
    d.update(kw)
    return d

def batch_preflight(flags, inners):
    """Batch::preflight only (Batch.cpp:206-403), in source order."""
    if bin(flags & MODE_BITS).count("1") != 1:
        return "temINVALID_FLAG"                       # 212-219
    if len(inners) <= 1:
        return "temARRAY_EMPTY"                        # 221-227 (0 and 1 alike)
    if len(inners) > MAX_BATCH:
        return "temARRAY_TOO_LARGE"                    # 229-234
    seen_hash, seq_ticket = set(), {}
    def sig_fields(sig):
        if sig.get("txn_signature"):
            return "temBAD_SIGNATURE"                  # 244-251
        if sig.get("signers"):
            return "temBAD_SIGNER"                     # 253-260
        if sig.get("signing_pubkey"):
            return "temBAD_REGKEY"                     # 262-269
        return "tesSUCCESS"
    for tx in inners:
        if tx["hash"] in seen_hash:
            return "temREDUNDANT"                      # 277-283
        seen_hash.add(tx["hash"])
        if tx["type"] == TT_BATCH:
            return "temINVALID"                        # 285-292 nested batch
        if tx["type"] in DISABLED.values():
            return "temINVALID_INNER_BATCH"            # 294-300
        if not tx["flags"] & TF["tfInnerBatchTxn"]:
            return "temINVALID_FLAG"                   # 302-309
        r = sig_fields(tx)                             # 311-312
        if r != "tesSUCCESS":
            return r
        if tx["counterparty_sig"] is not None:         # 316-325
            r = sig_fields(tx["counterparty_sig"])
            if r != "tesSUCCESS":
                return r
        if not tx["fee_native"] or tx["fee"] != 0:
            return "temBAD_FEE"                        # 327-335
        # Inner own preflight outcome is an input, except the pseudo
        # branch, which is computed: preflight0 pseudo + inner flag
        # is temINVALID_FLAG (Transactor.cpp:47-52), then wrapped.
        own = "temINVALID_FLAG" if tx["pseudo"] and \
            tx["flags"] & TF["tfInnerBatchTxn"] else tx["preflight"]
        if own != "tesSUCCESS":
            return "temINVALID_INNER_BATCH"            # 337-347 wrapped
        if tx["ticket"] is not None and tx["seq"] != 0:
            return "temSEQ_AND_TICKET"                 # 349-359
        if tx["ticket"] is None and tx["seq"] == 0:
            return "temSEQ_AND_TICKET"                 # 361-370
        if flags & (TF["tfAllOrNothing"] | TF["tfUntilFailure"]):
            used = seq_ticket.setdefault(tx["account"], set())
            for v in (tx["seq"] if tx["seq"] != 0 else None, tx["ticket"]):
                if v is not None:                      # one shared set: 372-399
                    if v in used:
                        return "temREDUNDANT"
                    used.add(v)
    return "tesSUCCESS"

def required_signers(outer, inners):
    """Batch::preflightSigValidated required set (Batch.cpp:412-427).
    Inner sfDelegate is not consulted here."""
    req = set()
    for tx in inners:
        if tx["account"] != outer:
            req.add(tx["account"])
        if tx["counterparty"] and tx["counterparty"] != outer:
            req.add(tx["counterparty"])
    return req

def batch_signers_check(outer, inners, signers, sig_ok=True):
    """Batch.cpp:429-497. signers=None means sfBatchSigners absent."""
    req = required_signers(outer, inners)
    if signers is not None:
        if len(signers) > MAX_BATCH:
            return "temARRAY_TOO_LARGE"                # 436-441
        seen = set()
        for s in signers:
            if s == outer:
                return "temBAD_SIGNER"                 # 451-457
            if s in seen:
                return "temREDUNDANT"                  # 459-465
            seen.add(s)
            if s not in req:
                return "temBAD_SIGNER"                 # 467-474 extra signer
            req.discard(s)
        # checkBatchSign runs even for an empty array (477-487) but
        # its loop is then a no-op returning tesSUCCESS
        # (Transactor.cpp:789-830), so a signature failure is only
        # reachable with at least one signer present.
        if signers and not sig_ok:
            return "temBAD_SIGNATURE"                  # 477-487 checkBatchSign
    if req:
        return "temBAD_SIGNER"                         # 490-495 missing signer
    return "tesSUCCESS"

def generic_inner_flag_gate(feature_batch, flags, pseudo=False):
    """Generic (non-Batch) tx carrying tfInnerBatchTxn: pseudo branch
    in preflight0 (Transactor.cpp:47-52); inner flag without
    featureBatch in preflight1 (234-235). Other preflight1 branches
    are assumed passing inputs here. Unreachable for an outer Batch
    tx, whose feature gate / flag mask fire first."""
    if pseudo and flags & TF["tfInnerBatchTxn"]:
        return "temINVALID_FLAG"                       # 47-52
    if flags & TF["tfInnerBatchTxn"] and not feature_batch:
        return "temINVALID_FLAG"                       # 234-235
    return "tesSUCCESS"

def outer_preflight(feature_batch, flags, inners, delegate=None,
                    feature_delegation=False, fee_native=True, fee=10,
                    signers=None, sig_ok=True, outer="outer",
                    ticket_sequence=None, feature_ticket_batch=True,
                    seq=5, account_txn_id=False, zero_account=False,
                    signing_key_valid=True):
    """invokePreflight order (Transactor.h:410-435): tx feature gate,
    checkExtraFeatures gate (422-423; Batch does not override the
    base true, Transactor.h:375-379, Batch.h has no override, so
    modelled as passing), preflight1 (Transactor.cpp:162-243),
    Batch::preflight, preflight2 signature validity (modelled as
    passing), preflightSigValidated. Exclusion-list and NetworkID
    branches (54-76,193-211) and the isLegalAmount upper bound
    (213-219) are documented-only, not modelled."""
    if not feature_batch:
        return "temDISABLED"                           # Transactor.h:419-420
    if ticket_sequence is not None and not feature_ticket_batch:
        return "temMALFORMED"                          # 168-172
    if delegate is not None:                           # 174-181
        if not feature_delegation:
            return "temDISABLED"
        if delegate == outer:
            return "temBAD_SIGNER"
    if flags & BATCH_MASK:
        return "temINVALID_FLAG"                       # preflight0:87-93
    if zero_account:
        return "temBAD_SRC_ACCOUNT"                    # 186-191
    if not fee_native or fee < 0:
        return "temBAD_FEE"                            # 213-219
    if not signing_key_valid:
        return "temBAD_SIGNATURE"                      # 104-114,221-222
    # isTicket: Sequence 0 with TicketSequence present
    # (STTx.cpp:216-228); ticket + AccountTxnID is temINVALID.
    if seq == 0 and ticket_sequence is not None and account_txn_id:
        return "temINVALID"                            # 230-232
    if flags & TF["tfInnerBatchTxn"] and not feature_batch:
        return "temINVALID_FLAG"  # 234-235, unreachable: mask/gate first
    r = batch_preflight(flags, inners)
    if r != "tesSUCCESS":
        return r
    return batch_signers_check(outer, inners, signers, sig_ok)

def apply_batch(mode, results):
    """applyBatchTransactions + caller (apply.cpp:181-245,267-282).
    results: inner TER names in order. applied == tes or tec (>=100);
    per-tx view pushed to whole-batch view only when applied (213-214);
    whole-batch view pushed to ledger view only when the function
    returns true (278-279). Outer result stays tesSUCCESS."""
    attempted, applied, whole = [], 0, None
    for i, ter in enumerate(results):
        attempted.append(i)
        is_applied = ter == "tesSUCCESS" or CODES.get(ter, 0) >= 100 \
            or ter.startswith("tec")
        if is_applied:
            applied += 1
        if ter != "tesSUCCESS":
            if mode == "tfAllOrNothing":
                whole = False                          # 234-235 return false
                break
            if mode == "tfUntilFailure":
                break                                  # 237-238
        elif mode == "tfOnlyOne":
            break                                      # 240-241
    if whole is None:
        whole = applied != 0                           # 244
    retained = []
    for i, ter in enumerate(results):
        if i not in attempted:
            retained.append("not-attempted")
        elif not whole:
            retained.append("rolled-back")
        elif ter == "tesSUCCESS":
            retained.append("effect+seq")
        elif ter.startswith("tec"):
            retained.append("seq-only")  # reset(): Transactor.cpp:1151-1201
        else:
            retained.append("none")
    return ["tesSUCCESS", attempted, applied, whole, retained]

def apply_transaction_result(outer_applied, outer_ter):
    """apply.cpp:267-296 surfacing, computed not injected."""
    if outer_applied:
        return "Success"                               # 267-282
    if outer_ter.startswith(("tef", "tem", "tel")):
        return "Fail"                                  # 285-292
    return "Retry"                                     # 294-295

def apply_outer_then_inners(mode, results, outer_fee=10, outer_seq=5,
                            balance=1000):
    """Outer Transactor::apply consumes seq proxy and pays fee
    before doApply (Transactor.cpp:690-705); inners run only after
    the outer applied (apply.cpp:267-282), in a separate whole-batch
    view. Assumption (input): outer consume/pay succeed and outer
    TER is tesSUCCESS, so outer_applied is true. Fee/sequence
    therefore stand even when the whole-batch view is discarded."""
    balance_after = balance - outer_fee
    seq_after = outer_seq + 1
    outer_ter, attempted, applied, whole, retained = \
        apply_batch(mode, results)
    return [outer_ter, apply_transaction_result(True, outer_ter),
            outer_fee, balance_after, seq_after, whole, retained]

def check_seq_proxy(account_exists, acct_seq, seq, ticket, tickets,
                    feature_ticket_batch=True):
    """Transactor::checkSeqProxy (Transactor.cpp:479-549) with
    getSeqProxy (STTx.cpp:216-228): non-zero Sequence is always a
    sequence proxy, even with TicketSequence present; Sequence 0
    with a ticket is a ticket proxy; Sequence 0 alone is sequence 0."""
    if not account_exists:
        return "terNO_ACCOUNT"                         # 489-495
    if seq != 0:                                       # sequence proxy
        if ticket is not None and feature_ticket_batch:
            return "temSEQ_AND_TICKET"                 # 502-508
        # featureTicketBatch off: falls through to sequence compare
        # (500-523); the ticket field is ignored here.
        if seq < acct_seq:
            return "tefPAST_SEQ"                       # 518-521
        if seq > acct_seq:
            return "terPRE_SEQ"                        # 511-516
        return "tesSUCCESS"
    if ticket is not None:                             # ticket proxy
        if acct_seq <= ticket:
            return "terPRE_TICKET"                     # 527-536
        if ticket not in tickets:
            return "tefNO_TICKET"                      # 539-545
        return "tesSUCCESS"
    # Sequence 0, no ticket: sequence proxy value 0.
    if 0 < acct_seq:
        return "tefPAST_SEQ"
    return "tesSUCCESS" if acct_seq == 0 else "terPRE_SEQ"

def base_fee(base, outer_signers, inner_base_fees, batch_signers,
             n_inners=None, nested=False):
    """Batch::calculateBaseFee (Batch.cpp:53-165). batch_signers is a
    list of per-signer counts (1 single, n multisig). INITIAL_XRP is
    modelled as the string sentinel; its numeric value is not modelled."""
    if n_inners is not None and n_inners > MAX_BATCH:
        return "INITIAL_XRP"                           # 79-84
    if nested:
        return "INITIAL_XRP"                           # 92-97
    if len(batch_signers) > MAX_BATCH:
        return "INITIAL_XRP"                           # 120-125
    batch_base = base + (base + outer_signers * base)  # 60,70
    return batch_base + sum(inner_base_fees) + sum(batch_signers) * base

def serialize_batch(flags, txids):
    """Batch.h:24-35 layout; txids are 32-byte synthetic values."""
    msg = struct.pack(">III", BATCH_PREFIX, flags, len(txids))
    for t in txids:
        msg += t
    return msg


def check_sign_inner(parent, feature_batch, sig_fields_present):
    """Transactor.cpp:727-738."""
    if parent and feature_batch:
        return "temINVALID_FLAG" if sig_fields_present else "tesSUCCESS"
    return "normal-check"

def single_sign(id_signer, id_account, regular_key, master_disabled):
    """Transactor.cpp:832-891 (fixMasterKeyAsRegularKey branch order
    simplified to the same outcomes)."""
    if regular_key is not None and id_signer == regular_key:
        return "tesSUCCESS"
    if id_signer == id_account:
        return "tefMASTER_DISABLED" if master_disabled else "tesSUCCESS"
    if regular_key is not None:
        return "tefBAD_AUTH"
    return "tefBAD_AUTH_MASTER"

def multi_sign(has_list, weights, quorum, signer_in_list=True):
    """Transactor.cpp:893-1063 outcome branches."""
    if not has_list:
        return "tefNOT_MULTI_SIGNING"
    if not signer_in_list:
        return "tefBAD_SIGNATURE"
    return "tesSUCCESS" if sum(weights) >= quorum else "tefBAD_QUORUM"

def batch_signer_account_check(account_exists, id_account, id_signer):
    """Transactor.cpp:803-827 single-sign batch signer branch."""
    if not account_exists:
        return "tesSUCCESS" if id_account == id_signer else "tefBAD_AUTH"
    return single_sign(id_signer, id_account, None, False)

def delegate_permission(permission_values, tx_type):
    """checkTxPermission (DelegateUtils.cpp:25-42): required value
    is the checked transaction's own type + 1 (line 32), so an inner
    ttPAYMENT (0) requires 1, not ttBATCH+1=72."""
    return "tesSUCCESS" if tx_type + 1 in permission_values \
        else "tecNO_DELEGATE_PERMISSION"

def check_fee_tapbatch(fee, native=True):
    """Transactor.cpp:380-395."""
    if not native:
        return "temBAD_FEE"
    return "tesSUCCESS" if fee == 0 else "temBAD_FEE"

def local_raw_check(n_inners, n_signers, nested):
    """STTx.cpp:786-826 isRawTransactionOkay outcome labels."""
    if n_signers > MAX_BATCH:
        return "signers-too-many"
    if n_inners > MAX_BATCH:
        return "raw-too-many"
    if nested:
        return "nested-raw"
    return "raw-ok"

def inner_validity(sig_fields_present, fix_batch_inner_sigs, local_ok=True):
    """apply.cpp:53-79 checkValidity inner branch."""
    if sig_fields_present:
        return "SigBad"
    if fix_batch_inner_sigs:
        return "never-valid-fix"
    return "Valid-legacy" if local_ok else "SigGoodOnly-legacy"

CASES = []
def case(name, expected, got):
    CASES.append({"case": name, "expected": expected, "got": got,
                  "pass": expected == got})

A, O, U, I = (TF[m] for m in MODES)
two = [inner(hash="a"), inner(hash="b", seq=6)]

case("flag_constants",
     [0x80000000, 0x40000000, 0xC0000000, 0x00010000, 0x00020000,
      0x00040000, 0x00080000, 8, 71, 0x42434800],
     [TF["tfFullyCanonicalSig"], TF["tfInnerBatchTxn"], TF["tfUniversal"],
      A, O, U, I, MAX_BATCH, TT_BATCH, BATCH_PREFIX])
case("disabled_inner_types",
     [[65, 66, 67, 68, 69, 70, 74, 75, 76, 77, 78, 80, 81, 82, 84], 15],
     [sorted(DISABLED.values()), len(DISABLED)])
case("amendment_gates",
     ["temDISABLED", "tesSUCCESS", "temINVALID_FLAG", "temINVALID_FLAG",
      "tesSUCCESS", "tesSUCCESS"],
     [outer_preflight(False, A, two),
      outer_preflight(True, A, two),
      # generic tx, inner flag without featureBatch: 234-235
      generic_inner_flag_gate(False, TF["tfInnerBatchTxn"]),
      # pseudo tx with inner flag: preflight0 47-52
      generic_inner_flag_gate(True, TF["tfInnerBatchTxn"], pseudo=True),
      generic_inner_flag_gate(True, TF["tfInnerBatchTxn"]),
      outer_preflight(True, I, two)])
case("outer_flag_mask",
     ["temINVALID_FLAG", "temINVALID_FLAG", "tesSUCCESS", "tesSUCCESS",
      "temINVALID_FLAG"],
     [outer_preflight(True, A | 0x00000001, two),      # unknown bit
      outer_preflight(True, A | TF["tfInnerBatchTxn"], two),
      outer_preflight(True, A | TF["tfFullyCanonicalSig"], two),
      outer_preflight(True, I, two),
      outer_preflight(True, TF["tfFullyCanonicalSig"], two)])  # no mode
case("outer_preflight_branches",
     ["temMALFORMED", "temMALFORMED", "temDISABLED", "temINVALID_FLAG",
      "temBAD_SRC_ACCOUNT", "temBAD_FEE", "temBAD_SIGNATURE",
      "temINVALID", "tesSUCCESS", "tesSUCCESS"],
     [# TicketSequence without featureTicketBatch beats delegate gate
      outer_preflight(True, A, two, ticket_sequence=9,
                      feature_ticket_batch=False, delegate="carol"),
      outer_preflight(True, A, two, ticket_sequence=9,
                      feature_ticket_batch=False),
      # delegate gate beats flag mask
      outer_preflight(True, A | 1, two, delegate="carol"),
      # flag mask beats zero account
      outer_preflight(True, A | 1, two, zero_account=True),
      # zero account beats malformed fee
      outer_preflight(True, A, two, zero_account=True, fee=-1),
      # malformed fee beats signing-key shape
      outer_preflight(True, A, two, fee=-1, signing_key_valid=False),
      # signing-key shape beats ticket + AccountTxnID
      outer_preflight(True, A, two, signing_key_valid=False,
                      seq=0, ticket_sequence=9, account_txn_id=True),
      outer_preflight(True, A, two, seq=0, ticket_sequence=9,
                      account_txn_id=True),
      # ticket without AccountTxnID, and AccountTxnID with sequence
      outer_preflight(True, A, two, seq=0, ticket_sequence=9),
      outer_preflight(True, A, two, seq=5, ticket_sequence=9,
                      account_txn_id=True)])
case("mode_popcount",
     ["temINVALID_FLAG", "tesSUCCESS", "tesSUCCESS", "tesSUCCESS",
      "tesSUCCESS", "temINVALID_FLAG", "temINVALID_FLAG",
      "temINVALID_FLAG"],
     [batch_preflight(0, two), batch_preflight(A, two),
      batch_preflight(O, two), batch_preflight(U, two),
      batch_preflight(I, two), batch_preflight(A | O, two),
      batch_preflight(U | I, two), batch_preflight(A | O | U | I, two)])
case("inner_count_bounds",
     ["temARRAY_EMPTY", "temARRAY_EMPTY", "tesSUCCESS", "tesSUCCESS",
      "temARRAY_TOO_LARGE"],
     [batch_preflight(A, []), batch_preflight(A, two[:1]),
      batch_preflight(A, two),
      batch_preflight(A, [inner(hash=str(i), seq=5 + i) for i in range(8)]),
      batch_preflight(A, [inner(hash=str(i), seq=5 + i) for i in range(9)])])
case("inner_duplicate_hash",
     ["temREDUNDANT", "tesSUCCESS", "temREDUNDANT"],
     [batch_preflight(I, [inner(hash="a"), inner(hash="a", seq=6)]),
      batch_preflight(I, [inner(hash="a"), inner(hash="b")]),  # same seq, diff hash
      batch_preflight(A, [inner(hash="a"), inner(hash="b", seq=6),
                          inner(hash="a", seq=7)])])
case("nested_and_disabled_inners",
     ["temINVALID", "temINVALID_INNER_BATCH", "temINVALID_INNER_BATCH",
      "tesSUCCESS", "temINVALID"],
     [batch_preflight(A, [inner(hash="a", type=TT_BATCH), inner(hash="b", seq=6)]),
      batch_preflight(A, [inner(hash="a", type=65), inner(hash="b", seq=6)]),
      batch_preflight(A, [inner(hash="a", seq=6), inner(hash="b", type=84)]),
      batch_preflight(A, two),
      # nested check precedes disabled/flag checks for the same inner
      batch_preflight(A, [inner(hash="a", type=TT_BATCH, flags=0),
                          inner(hash="b", seq=6)])])
case("inner_flag_required",
     ["temINVALID_FLAG", "tesSUCCESS", "tesSUCCESS"],
     [batch_preflight(A, [inner(hash="a", flags=0), inner(hash="b", seq=6)]),
      batch_preflight(A, two),
      batch_preflight(A, [inner(hash="a", flags=TF["tfInnerBatchTxn"] | 0x00010000),
                          inner(hash="b", seq=6)])])  # extra inner bits: own mask
case("inner_signature_fields",
     ["temBAD_SIGNATURE", "temBAD_SIGNER", "temBAD_REGKEY",
      "temBAD_SIGNATURE", "temBAD_SIGNER", "temBAD_REGKEY", "tesSUCCESS",
      "temBAD_SIGNATURE"],
     [batch_preflight(A, [inner(hash="a", txn_signature=True), inner(hash="b", seq=6)]),
      batch_preflight(A, [inner(hash="a", signers=True), inner(hash="b", seq=6)]),
      batch_preflight(A, [inner(hash="a", signing_pubkey=True), inner(hash="b", seq=6)]),
      batch_preflight(A, [inner(hash="a", counterparty_sig={"txn_signature": True}),
                          inner(hash="b", seq=6)]),
      batch_preflight(A, [inner(hash="a", counterparty_sig={"signers": True}),
                          inner(hash="b", seq=6)]),
      batch_preflight(A, [inner(hash="a", counterparty_sig={"signing_pubkey": True}),
                          inner(hash="b", seq=6)]),
      batch_preflight(A, [inner(hash="a", counterparty_sig={}), inner(hash="b", seq=6)]),
      # order: TxnSignature before Signers before SigningPubKey
      batch_preflight(A, [inner(hash="a", txn_signature=True, signers=True,
                                signing_pubkey=True), inner(hash="b", seq=6)])])
case("inner_fee_rules",
     ["tesSUCCESS", "temBAD_FEE", "temBAD_FEE", "temBAD_FEE"],
     [batch_preflight(A, two),
      batch_preflight(A, [inner(hash="a", fee=1), inner(hash="b", seq=6)]),
      batch_preflight(A, [inner(hash="a", fee=-1), inner(hash="b", seq=6)]),
      batch_preflight(A, [inner(hash="a", fee=0, fee_native=False),
                          inner(hash="b", seq=6)])])
case("inner_preflight_wrapping",
     ["temINVALID_INNER_BATCH", "temINVALID_INNER_BATCH",
      "temINVALID_INNER_BATCH", "tesSUCCESS"],
     [batch_preflight(A, [inner(hash="a", preflight="temBAD_AMOUNT"),
                          inner(hash="b", seq=6)]),
      batch_preflight(A, [inner(hash="a", preflight="temDISABLED"),
                          inner(hash="b", seq=6)]),
      # pseudo inner: own temINVALID_FLAG computed in model
      # (Transactor.cpp:47-52), then wrapped; other own-preflight
      # outcomes above are explicit inputs, not modelled logic.
      batch_preflight(A, [inner(hash="a", pseudo=True),
                          inner(hash="b", seq=6)]),
      batch_preflight(A, two)])
case("inner_seq_ticket_presence",
     ["tesSUCCESS", "tesSUCCESS", "temSEQ_AND_TICKET", "temSEQ_AND_TICKET"],
     [batch_preflight(A, two),
      batch_preflight(A, [inner(hash="a", seq=0, ticket=9), inner(hash="b", seq=6)]),
      batch_preflight(A, [inner(hash="a", seq=5, ticket=9), inner(hash="b", seq=6)]),
      batch_preflight(A, [inner(hash="a", seq=0, ticket=None), inner(hash="b", seq=6)])])
dup_seq = [inner(hash="a", seq=5), inner(hash="b", seq=5)]
dup_ticket = [inner(hash="a", seq=0, ticket=9), inner(hash="b", seq=0, ticket=9)]
case("duplicate_seq_ticket_by_mode",
     ["temREDUNDANT", "temREDUNDANT", "temREDUNDANT", "temREDUNDANT",
      "tesSUCCESS", "tesSUCCESS", "tesSUCCESS", "temREDUNDANT"],
     [batch_preflight(A, dup_seq), batch_preflight(U, dup_seq),
      batch_preflight(A, dup_ticket), batch_preflight(U, dup_ticket),
      batch_preflight(O, dup_seq), batch_preflight(I, dup_seq),
      batch_preflight(A, [inner(hash="a", seq=5),
                          inner(hash="b", seq=5, account="other")]),
      # seq value colliding with ticket value, same account, shared set
      batch_preflight(A, [inner(hash="a", seq=9),
                          inner(hash="b", seq=0, ticket=9)])])
case("preflight_order",
     ["temINVALID_FLAG", "temARRAY_EMPTY", "temREDUNDANT", "temBAD_FEE",
      "temINVALID_INNER_BATCH"],
     [batch_preflight(0, []),                          # mode before count
      batch_preflight(A, [inner(hash="a", type=TT_BATCH)]),  # count first
      batch_preflight(A, [inner(hash="a"), inner(hash="a", type=TT_BATCH)]),
      batch_preflight(A, [inner(hash="a", fee=1, preflight="temBAD_AMOUNT"),
                          inner(hash="b", seq=6)]),   # fee before inner preflight
      batch_preflight(A, [inner(hash="a", seq=0, preflight="temBAD_AMOUNT"),
                          inner(hash="b", seq=6)])])  # inner preflight before seq
case("required_signers",
     [[], ["alice"], ["alice", "bob"], [], ["alice"], ["alice"]],
     [sorted(required_signers("outer", two)),
      sorted(required_signers("outer", [inner(hash="a", account="alice"),
                                        inner(hash="b", seq=6)])),
      sorted(required_signers("outer",
             [inner(hash="a", account="alice", counterparty="bob"),
              inner(hash="b", seq=6)])),
      sorted(required_signers("outer",
             [inner(hash="a", counterparty="outer"), inner(hash="b", seq=6)])),
      sorted(required_signers("outer",
             [inner(hash="a", account="alice"),
              inner(hash="b", seq=6, account="alice")])),
      # inner delegate is not a required batch signer
      sorted(required_signers("outer",
             [inner(hash="a", account="alice", delegate="carol"),
              inner(hash="b", seq=6)]))])
alice_inner = [inner(hash="a", account="alice"), inner(hash="b", seq=6)]
case("batch_signers_validation",
     ["temBAD_SIGNER", "tesSUCCESS", "temBAD_SIGNER", "temBAD_SIGNER",
      "temREDUNDANT", "temARRAY_TOO_LARGE", "temBAD_SIGNER", "tesSUCCESS",
      "temBAD_SIGNER"],
     [batch_signers_check("outer", alice_inner, None),
      batch_signers_check("outer", alice_inner, ["alice"]),
      batch_signers_check("outer", alice_inner, ["alice", "mallory"]),
      batch_signers_check("outer", alice_inner, ["outer"]),
      batch_signers_check("outer", alice_inner, ["alice", "alice"]),
      batch_signers_check("outer", alice_inner, ["s%d" % i for i in range(9)]),
      batch_signers_check("outer", alice_inner, []),
      batch_signers_check("outer", two, None),
      batch_signers_check("outer", two, ["alice"])])  # signer with no inner
case("batch_signer_signature_stage",
     ["temBAD_SIGNATURE", "temREDUNDANT", "tesSUCCESS", "temBAD_SIGNER",
      "temBAD_SIGNER", "tesSUCCESS"],
     [batch_signers_check("outer", alice_inner, ["alice"], sig_ok=False),
      batch_signers_check("outer", alice_inner, ["alice", "alice"], sig_ok=False),
      batch_signers_check("outer", alice_inner, ["alice"], sig_ok=True),
      # empty signers + sig failure input: checkBatchSign loop is a
      # no-op, so missing-required temBAD_SIGNER (490-495), not
      # temBAD_SIGNATURE
      batch_signers_check("outer", alice_inner, [], sig_ok=False),
      batch_signers_check("outer", alice_inner, None, sig_ok=False),
      batch_signers_check("outer", two, [], sig_ok=False)])
case("check_sign_inner_skip",
     ["tesSUCCESS", "temINVALID_FLAG", "normal-check", "normal-check"],
     [check_sign_inner(True, True, False), check_sign_inner(True, True, True),
      check_sign_inner(False, True, False), check_sign_inner(True, False, False)])
case("outer_and_batch_signing",
     ["tesSUCCESS", "tefMASTER_DISABLED", "tefBAD_AUTH", "tefBAD_AUTH_MASTER",
      "tefNOT_MULTI_SIGNING", "tefBAD_QUORUM", "tefBAD_SIGNATURE",
      "tesSUCCESS", "tefBAD_AUTH"],
     [single_sign("alice", "alice", None, False),
      single_sign("alice", "alice", None, True),
      single_sign("mallory", "alice", "regkey", False),
      single_sign("mallory", "alice", None, False),
      multi_sign(False, [1], 1), multi_sign(True, [1], 2),
      multi_sign(True, [1], 1, signer_in_list=False),
      batch_signer_account_check(False, "alice", "alice"),
      batch_signer_account_check(False, "alice", "mallory")])
case("delegate_interaction",
     # "notDelegatable" is a transcribed table value
     # (transactions.macro:941), documented-only, not computed;
     # the rest are computed branch outcomes.
     ["notDelegatable", "temDISABLED", "temBAD_SIGNER", "tesSUCCESS",
      "tecNO_DELEGATE_PERMISSION", "tesSUCCESS",
      "tecNO_DELEGATE_PERMISSION", "tesSUCCESS", 72, 1],
     ["notDelegatable",
      outer_preflight(True, A, two, delegate="carol", feature_delegation=False),
      outer_preflight(True, A, two, delegate="outer", feature_delegation=True),
      outer_preflight(True, A, two, delegate="carol", feature_delegation=True),
      # outer Batch checkTxPermission would require ttBATCH+1=72
      # if such an entry existed (ungrantable: notDelegatable,
      # Permissions.cpp:191-192)
      delegate_permission([1, 2, 3], TT_BATCH),
      delegate_permission([72], TT_BATCH),
      # inner ttPAYMENT requires 0+1=1 (DelegateUtils.cpp:32);
      # 72 does NOT pass for an inner payment
      delegate_permission([72], TT_PAYMENT),
      delegate_permission([1], TT_PAYMENT),
      TT_BATCH + 1, TT_PAYMENT + 1])
case("base_fee_formula",
     [40, 60, 70, 50, "INITIAL_XRP", "INITIAL_XRP", "INITIAL_XRP"],
     [base_fee(10, 0, [10, 10], []),                   # batchBase 20 + inners
      base_fee(10, 2, [10, 10], []),                   # outer multisig signers
      base_fee(10, 0, [10, 10], [1, 2]),               # single + 2-of-n batch signer
      base_fee(10, 0, [10, 10, 10], []),
      base_fee(10, 0, [10, 10], [1] * 9),
      base_fee(10, 0, [10] * 9, [], n_inners=9),
      base_fee(10, 0, [10, 10], [], nested=True)])
case("check_fee_tapbatch",
     ["tesSUCCESS", "temBAD_FEE", "temBAD_FEE"],
     [check_fee_tapbatch(0), check_fee_tapbatch(1),
      check_fee_tapbatch(0, native=False)])
case("check_seq_proxy",
     ["tesSUCCESS", "terPRE_SEQ", "tefPAST_SEQ", "terNO_ACCOUNT",
      "tesSUCCESS", "terPRE_TICKET", "tefNO_TICKET", "temSEQ_AND_TICKET",
      "tesSUCCESS", "tefPAST_SEQ", "terPRE_SEQ"],
     [check_seq_proxy(True, 5, 5, None, set()),
      check_seq_proxy(True, 5, 6, None, set()),
      check_seq_proxy(True, 6, 5, None, set()),
      check_seq_proxy(False, 5, 5, None, set()),
      check_seq_proxy(True, 10, 0, 9, {9}),
      check_seq_proxy(True, 9, 0, 9, {9}),
      check_seq_proxy(True, 10, 0, 9, set()),
      check_seq_proxy(True, 10, 5, 9, {9}),
      # ticket + non-zero seq, featureTicketBatch OFF: sequence
      # branch (Transactor.cpp:500-523), ticket ignored
      check_seq_proxy(True, 5, 5, 9, {9}, feature_ticket_batch=False),
      check_seq_proxy(True, 6, 5, 9, {9}, feature_ticket_batch=False),
      check_seq_proxy(True, 4, 5, 9, {9}, feature_ticket_batch=False)])
case("apply_all_or_nothing",
     [["tesSUCCESS", [0, 1], 2, True, ["effect+seq", "effect+seq"]],
      ["tesSUCCESS", [0, 1], 2, False, ["rolled-back", "rolled-back"]],
      ["tesSUCCESS", [0, 1], 1, False, ["rolled-back", "rolled-back"]],
      ["tesSUCCESS", [0], 0, False, ["rolled-back", "not-attempted"]],
      ["tesSUCCESS", [0], 1, False, ["rolled-back", "not-attempted"]]],
     [apply_batch("tfAllOrNothing", ["tesSUCCESS", "tesSUCCESS"]),
      apply_batch("tfAllOrNothing", ["tesSUCCESS", "tecUNFUNDED_PAYMENT"]),
      apply_batch("tfAllOrNothing", ["tesSUCCESS", "tefPAST_SEQ"]),
      apply_batch("tfAllOrNothing", ["tefPAST_SEQ", "tesSUCCESS"]),
      apply_batch("tfAllOrNothing", ["tecUNFUNDED_PAYMENT", "tesSUCCESS"])])
case("apply_until_failure",
     [["tesSUCCESS", [0, 1, 2], 3, True, ["effect+seq", "effect+seq", "seq-only"]],
      ["tesSUCCESS", [0, 1], 1, True, ["effect+seq", "none", "not-attempted"]],
      ["tesSUCCESS", [0, 1], 2, True, ["effect+seq", "effect+seq"]],
      ["tesSUCCESS", [0], 0, False, ["rolled-back", "not-attempted"]],
      ["tesSUCCESS", [0], 1, True, ["seq-only", "not-attempted"]]],
     [apply_batch("tfUntilFailure",
                  ["tesSUCCESS", "tesSUCCESS", "tecUNFUNDED_PAYMENT"]),
      apply_batch("tfUntilFailure",
                  ["tesSUCCESS", "tefPAST_SEQ", "tesSUCCESS"]),
      apply_batch("tfUntilFailure", ["tesSUCCESS", "tesSUCCESS"]),
      apply_batch("tfUntilFailure", ["tefPAST_SEQ", "tesSUCCESS"]),
      apply_batch("tfUntilFailure", ["tecUNFUNDED_PAYMENT", "tesSUCCESS"])])
case("apply_only_one",
     [["tesSUCCESS", [0], 1, True, ["effect+seq", "not-attempted"]],
      ["tesSUCCESS", [0, 1], 1, True, ["none", "effect+seq"]],
      ["tesSUCCESS", [0, 1], 2, True, ["seq-only", "effect+seq", "not-attempted"]],
      ["tesSUCCESS", [0, 1], 2, True, ["seq-only", "seq-only"]],
      ["tesSUCCESS", [0, 1], 0, False, ["rolled-back", "rolled-back"]]],
     [apply_batch("tfOnlyOne", ["tesSUCCESS", "tesSUCCESS"]),
      apply_batch("tfOnlyOne", ["tefPAST_SEQ", "tesSUCCESS"]),
      apply_batch("tfOnlyOne",
                  ["tecUNFUNDED_PAYMENT", "tesSUCCESS", "tesSUCCESS"]),
      apply_batch("tfOnlyOne",
                  ["tecUNFUNDED_PAYMENT", "tecUNFUNDED_PAYMENT"]),
      apply_batch("tfOnlyOne", ["tefPAST_SEQ", "terPRE_SEQ"])])
case("apply_independent",
     [["tesSUCCESS", [0, 1, 2], 2, True, ["effect+seq", "none", "seq-only"]],
      ["tesSUCCESS", [0, 1], 0, False, ["rolled-back", "rolled-back"]],
      ["tesSUCCESS", [0, 1], 1, True, ["none", "effect+seq"]]],
     [apply_batch("tfIndependent",
                  ["tesSUCCESS", "tefPAST_SEQ", "tecUNFUNDED_PAYMENT"]),
      apply_batch("tfIndependent", ["tefPAST_SEQ", "terPRE_SEQ"]),
      apply_batch("tfIndependent", ["temBAD_FEE", "tesSUCCESS"])])
case("apply_result_surfacing",
     # [outer TER, surfacing, fee paid, balance after, outer seq
     # after, whole-batch view pushed, retained] per mode; surfacing
     # and fee/sequence consumption computed in model, not injected.
     # Assumption: outer consume/pay succeed (see model docstring).
     [["tesSUCCESS", "Success", 10, 990, 6, False,
       ["rolled-back", "not-attempted"]],
      ["tesSUCCESS", "Success", 10, 990, 6, False,
       ["rolled-back", "not-attempted"]],
      ["tesSUCCESS", "Success", 10, 990, 6, False,
       ["rolled-back", "rolled-back"]],
      ["tesSUCCESS", "Success", 10, 990, 6, True,
       ["seq-only", "none"]]],
     [apply_outer_then_inners("tfAllOrNothing",
                              ["tefPAST_SEQ", "tefPAST_SEQ"]),
      apply_outer_then_inners("tfUntilFailure",
                              ["tefPAST_SEQ", "tesSUCCESS"]),
      apply_outer_then_inners("tfOnlyOne",
                              ["tefPAST_SEQ", "tefPAST_SEQ"]),
      apply_outer_then_inners("tfIndependent",
                              ["tecUNFUNDED_PAYMENT", "tefPAST_SEQ"])])

def seq_simulation(mode, specs, acct_seq=5, tickets=frozenset()):
    """Inner outcomes driven by sequence/ticket state: a tes/tec inner
    consumes its seq/ticket in the batch view; rollback restores it."""
    state = {"seq": acct_seq, "tickets": set(tickets)}
    results = []
    for seq, ticket, intended in specs:
        r = check_seq_proxy(True, state["seq"], seq, ticket, state["tickets"])
        if r != "tesSUCCESS":
            results.append(r)
            if mode == "tfAllOrNothing":
                break
            if mode == "tfUntilFailure":
                break
            continue
        results.append(intended)
        if intended == "tesSUCCESS" or intended.startswith("tec"):
            if ticket is None:
                state["seq"] = seq + 1
            else:
                state["tickets"].discard(ticket)
        if intended != "tesSUCCESS" and mode in ("tfAllOrNothing", "tfUntilFailure"):
            break
        if intended == "tesSUCCESS" and mode == "tfOnlyOne":
            break
    whole = apply_batch(mode, results + ["tesSUCCESS"] * (len(specs) - len(results)))[3] \
        if results else False
    if mode == "tfAllOrNothing" and any(r != "tesSUCCESS" for r in results):
        whole = False
    final = state if whole else {"seq": acct_seq, "tickets": set(tickets)}
    return [results, whole, final["seq"], sorted(final["tickets"])]

case("seq_consumption_across_inners",
     [[["tesSUCCESS", "tefPAST_SEQ"], True, 6, []],
      [["tesSUCCESS", "tesSUCCESS"], True, 7, []],
      [["tesSUCCESS", "tefNO_TICKET"], True, 10, []],
      [["tesSUCCESS", "tecUNFUNDED_PAYMENT"], False, 5, []]],
     [seq_simulation("tfIndependent", [(5, None, "tesSUCCESS"),
                                       (5, None, "tesSUCCESS")]),
      seq_simulation("tfIndependent", [(5, None, "tesSUCCESS"),
                                       (6, None, "tesSUCCESS")]),
      seq_simulation("tfIndependent", [(0, 9, "tesSUCCESS"),
                                       (0, 9, "tesSUCCESS")],
                     acct_seq=10, tickets=frozenset({9})),
      seq_simulation("tfAllOrNothing", [(5, None, "tesSUCCESS"),
                                        (6, None, "tecUNFUNDED_PAYMENT")])])
case("local_checks_and_validity",
     ["raw-ok", "raw-too-many", "signers-too-many", "nested-raw",
      "SigBad", "Valid-legacy", "never-valid-fix"],
     [local_raw_check(2, 1, False), local_raw_check(9, 0, False),
      local_raw_check(2, 9, False), local_raw_check(2, 0, True),
      inner_validity(True, False), inner_validity(False, False),
      inner_validity(False, True)])
ids = [bytes([i]) * 32 for i in (1, 2)]
msg = serialize_batch(A, ids)
case("serialize_batch_layout",
     [76, "42434800", A, 2, True, True],
     [len(msg), msg[:4].hex(), struct.unpack(">I", msg[4:8])[0],
      struct.unpack(">I", msg[8:12])[0],
      serialize_batch(O, ids) != msg,
      serialize_batch(A, ids[::-1]) != msg])
case("exact_result_codes",
     [-299, -295, -289, -282, -281, -277, -276, -275, -273, -272, -264,
      -263, -253, -252, -250, -199, -196, -190, -188, -186, -185, -184,
      -183, -180, -99, -96, -92, -88, 0, 100, 136, 198],
     [CODES[k] for k in
      ["temMALFORMED", "temBAD_FEE", "temBAD_REGKEY", "temBAD_SIGNATURE",
       "temBAD_SRC_ACCOUNT", "temINVALID", "temINVALID_FLAG", "temREDUNDANT",
       "temDISABLED", "temBAD_SIGNER", "temUNKNOWN", "temSEQ_AND_TICKET",
       "temARRAY_EMPTY", "temARRAY_TOO_LARGE", "temINVALID_INNER_BATCH",
       "tefFAILURE", "tefBAD_AUTH", "tefPAST_SEQ", "tefMASTER_DISABLED",
       "tefBAD_SIGNATURE", "tefBAD_QUORUM", "tefNOT_MULTI_SIGNING",
       "tefBAD_AUTH_MASTER", "tefNO_TICKET", "terRETRY", "terNO_ACCOUNT",
       "terPRE_SEQ", "terPRE_TICKET", "tesSUCCESS", "tecCLAIM",
       "tecINSUFF_FEE", "tecNO_DELEGATE_PERMISSION"]])

digest = hashlib.sha256(json.dumps(
    CONSTANTS, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
case("constants_canonical_sha256_full", EXPECTED_CONSTANTS_SHA256, digest)

out = {"cases": CASES, "constants_canonical_sha256": digest,
       "overall_pass": all(c["pass"] for c in CASES), "pinned_commit": PIN}
print(json.dumps(out, indent=2, sort_keys=True))
print("HARNESS %s: all %d cases passed" % (
    "PASS" if out["overall_pass"] else "FAIL", len(CASES)),
    file=sys.stderr)
sys.exit(0 if out["overall_pass"] else 1)
