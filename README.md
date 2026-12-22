# Postfiatd batch transactions and inner-transaction rules evidence pack

Batch preflight (mode flags, inner count bounds, nested-batch and
disabled-type rejection, inner signer/sequence/ticket/fee rules,
duplicate handling), apply semantics per mode (all-or-nothing
rollback, until-failure stop point, only-one first success,
independent continuation, result surfacing, partial state effects),
authorization (inner account matching, outer and batch signing and
multisig, counterparty and delegate interaction, amendment gate),
and exact negative result codes at a pinned commit.
Evidence: `evidence/2026-12-22-batch-inner-tx/` (REPORT.md,
INDEX.md, harness/model.py, scripts/verify-upstream-pin.sh,
unedited logs, MANIFEST.sha256, local-copy transcript; the genuine
clean-clone check runs in CI, not in that transcript). CI:
harness, upstream pin, manifest, tamper detection, clean clone;
separate tamper-abort expected-failure workflow.
