//////////////////////////////////////////////////////////////////////////////
//
//  Unit Tests for EVEX 0F 7A/7B decoding (test_disasm_0f7a_0f7b.cpp of unittests.exe)
//
//  Microsoft Research Detours Package
//
//  Copyright (c) Microsoft Corporation.  All rights reserved.
//
#include "catch.hpp"
#include "windows.h"

#define DETOURS_INTERNAL

#include "detours.h"

#include <string.h>

#if defined(DETOURS_X86) || defined(DETOURS_X64)

static void CheckCopy(const BYTE *pbCode, DWORD cbCode, DWORD cbDispOffset)
{
    BYTE pbSrc[32];
    BYTE pbDst[32];
    PVOID pTarget = NULL;
    LONG lExtra = 0;

    memset(pbSrc, 0x90, sizeof(pbSrc));
    memset(pbDst, 0xCC, sizeof(pbDst));
    memcpy(pbSrc, pbCode, cbCode);

    PBYTE pNext = (PBYTE)DetourCopyInstruction(pbDst, NULL, pbSrc, &pTarget, &lExtra);
    REQUIRE(pNext != NULL);
    CHECK((DWORD)(pNext - pbSrc) == cbCode);
    CHECK(lExtra == 0);

#if defined(DETOURS_X64)
    if (cbDispOffset != 0) {
        INT32 nOrigDisp = 0;
        INT32 nNewDisp = 0;
        memcpy(&nOrigDisp, pbSrc + cbDispOffset, sizeof(nOrigDisp));
        memcpy(&nNewDisp, pbDst + cbDispOffset, sizeof(nNewDisp));
        CHECK((pbSrc + cbCode + nOrigDisp) == (pbDst + cbCode + nNewDisp));
        CHECK(pTarget == NULL);
    }
#else
    UNREFERENCED_PARAMETER(cbDispOffset);
#endif
}

TEST_CASE("Disassembler handles EVEX 0F 7A and 0F 7B conversion instructions", "[disasm]")
{
    SECTION("EVEX 0F 7A instructions")
    {
        // EVEX.128.66.0F.W0 7A C1: vcvttps2qq xmm0, xmm1
        const BYTE kVcvttps2qq[] = { 0x62, 0xF1, 0x7D, 0x08, 0x7A, 0xC1 };
        // EVEX.128.F2.0F.W0 7A C1: vcvtudq2ps xmm0, xmm1
        const BYTE kVcvtudq2ps[] = { 0x62, 0xF1, 0x7F, 0x08, 0x7A, 0xC1 };
        // EVEX.128.F2.0F.W1 7A 05 disp32: vcvtuqq2ps xmm0, [rip+disp32]
        const BYTE kVcvtuqq2psMem[] = { 0x62, 0xF1, 0xFF, 0x08, 0x7A, 0x05, 0x00, 0x03, 0x00, 0x00 };
        // EVEX.128.F3.0F.W0 7A C1: vcvtudq2pd xmm0, xmm1
        const BYTE kVcvtudq2pd[] = { 0x62, 0xF1, 0x7E, 0x08, 0x7A, 0xC1 };
        // EVEX.128.F3.0F.W1 7A 05 disp32: vcvtuqq2pd xmm0, [rip+disp32]
        const BYTE kVcvtuqq2pdMem[] = { 0x62, 0xF1, 0xFE, 0x08, 0x7A, 0x05, 0x00, 0x04, 0x00, 0x00 };

        CheckCopy(kVcvttps2qq, sizeof(kVcvttps2qq), 0);
        CheckCopy(kVcvtudq2ps, sizeof(kVcvtudq2ps), 0);
        CheckCopy(kVcvtuqq2psMem, sizeof(kVcvtuqq2psMem), 6);
        CheckCopy(kVcvtudq2pd, sizeof(kVcvtudq2pd), 0);
        CheckCopy(kVcvtuqq2pdMem, sizeof(kVcvtuqq2pdMem), 6);
    }

    SECTION("EVEX 0F 7B instructions")
    {
        // EVEX.128.66.0F.W0 7B C1: vcvtps2qq xmm0, xmm1
        const BYTE kVcvtps2qq[] = { 0x62, 0xF1, 0x7D, 0x08, 0x7B, 0xC1 };
        // EVEX.LLIG.F2.0F.W0 7B C1: vcvtusi2sd xmm0, xmm0, ecx
        const BYTE kVcvtusi2sd[] = { 0x62, 0xF1, 0x7F, 0x08, 0x7B, 0xC1 };
        // EVEX.LLIG.F3.0F.W0 7B 05 disp32: vcvtusi2ss xmm0, xmm0, [rip+disp32]
        const BYTE kVcvtusi2ssMem[] = { 0x62, 0xF1, 0x7E, 0x08, 0x7B, 0x05, 0x00, 0x05, 0x00, 0x00 };

        CheckCopy(kVcvtps2qq, sizeof(kVcvtps2qq), 0);
        CheckCopy(kVcvtusi2sd, sizeof(kVcvtusi2sd), 0);
        CheckCopy(kVcvtusi2ssMem, sizeof(kVcvtusi2ssMem), 6);
    }
}

#endif // defined(DETOURS_X86) || defined(DETOURS_X64)
