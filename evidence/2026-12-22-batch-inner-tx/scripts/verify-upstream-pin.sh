#!/usr/bin/env bash
# Fetch postfiatd at the pinned commit and verify HEAD + cited lines.
set -euo pipefail
PIN=0085a1ff885d6a446369cf73a4430f75af22be55
WORK="$(mktemp -d)"
echo "+ git init $WORK && cd $WORK"
git init -q "$WORK" && cd "$WORK"
echo "+ git remote add origin https://github.com/postfiatorg/postfiatd.git"
git remote add origin https://github.com/postfiatorg/postfiatd.git
echo "+ git fetch --depth 1 origin $PIN"
git fetch -q --depth 1 origin "$PIN"
echo "+ git checkout FETCH_HEAD"
git checkout -q FETCH_HEAD
echo "+ git rev-parse HEAD"
HEAD_SHA="$(git rev-parse HEAD)"
echo "$HEAD_SHA"
test "$HEAD_SHA" = "$PIN"
echo "PIN VERIFIED: HEAD == $PIN"
echo "+ grep -n tfAllOrNothing include/xrpl/protocol/TxFlags.h"
grep -n "tfAllOrNothing" include/xrpl/protocol/TxFlags.h
echo "+ grep -n tfBatchMask include/xrpl/protocol/TxFlags.h"
grep -n "tfBatchMask" include/xrpl/protocol/TxFlags.h
echo "+ grep -n maxBatchTxCount include/xrpl/protocol/Protocol.h"
grep -n "maxBatchTxCount" include/xrpl/protocol/Protocol.h
echo "+ grep -n Batch::preflight src/xrpld/app/tx/detail/Batch.cpp"
grep -n "Batch::preflight" src/xrpld/app/tx/detail/Batch.cpp
echo "+ grep -n disabledTxTypes src/xrpld/app/tx/detail/Batch.h"
grep -n "disabledTxTypes" src/xrpld/app/tx/detail/Batch.h
echo "+ grep -n applyBatchTransactions src/xrpld/app/tx/detail/apply.cpp"
grep -n "applyBatchTransactions" src/xrpld/app/tx/detail/apply.cpp
echo "+ grep -n checkBatchSign src/xrpld/app/tx/detail/Transactor.cpp"
grep -n "checkBatchSign" src/xrpld/app/tx/detail/Transactor.cpp
echo "+ grep -n serializeBatch include/xrpl/protocol/Batch.h"
grep -n "serializeBatch" include/xrpl/protocol/Batch.h
echo "+ grep -n temINVALID_INNER_BATCH include/xrpl/protocol/TER.h"
grep -n "temINVALID_INNER_BATCH" include/xrpl/protocol/TER.h
echo "+ grep -n featureBatch include/xrpl/protocol/detail/transactions.macro"
grep -n "featureBatch" include/xrpl/protocol/detail/transactions.macro
echo "UPSTREAM PIN CHECK PASS"
