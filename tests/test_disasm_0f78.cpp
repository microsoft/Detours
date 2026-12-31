//////////////////////////////////////////////////////////////////////////////
//
//  Unit Tests for EVEX/VEX 0F 78 decoding (test_disasm_0f78.cpp of unittests.exe)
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

TEST_CASE("Copy0F78 handles legacy and EVEX 0F 78 encodings", "[disasm]")
{
    SECTION("Legacy VMREAD, EXTRQ, and INSERTQ remain intact")
    {
        // 0F 78 C1: vmread rcx, rax
        const BYTE kVmread[] = { 0x0F, 0x78, 0xC1 };
        // 66 0F 78 C0 08 04: extrq xmm0, 8, 4
        const BYTE kExtrq[] = { 0x66, 0x0F, 0x78, 0xC0, 0x08, 0x04 };
        // F2 0F 78 C1 08 04: insertq xmm0, xmm1, 8, 4
        const BYTE kInsertq[] = { 0xF2, 0x0F, 0x78, 0xC1, 0x08, 0x04 };

        CheckCopy(kVmread, sizeof(kVmread), 0);
        CheckCopy(kExtrq, sizeof(kExtrq), 0);
        CheckCopy(kInsertq, sizeof(kInsertq), 0);
    }

    SECTION("EVEX 0F 78 instructions use ModR/M without immediates")
    {
        // EVEX.LLIG.F2.0F.W0 78 C1: vcvttsd2usi eax, xmm1
        const BYTE kVcvttsd2usiReg[] = { 0x62, 0xF1, 0x7F, 0x08, 0x78, 0xC1 };
        // EVEX.LLIG.F2.0F.W1 78 05 disp32: vcvttsd2usi rax, [rip+disp32]
        const BYTE kVcvttsd2usiMem[] = { 0x62, 0xF1, 0xFF, 0x08, 0x78, 0x05, 0x00, 0x01, 0x00, 0x00 };
        // EVEX.128.66.0F.W0 78 C1: vcvttps2uqq xmm0, xmm1
        const BYTE kVcvttps2uqqReg[] = { 0x62, 0xF1, 0x7D, 0x08, 0x78, 0xC1 };
        // EVEX.128.66.0F.W1 78 05 disp32: vcvttpd2uqq xmm0, [rip+disp32]
        const BYTE kVcvttpd2uqqMem[] = { 0x62, 0xF1, 0xFD, 0x08, 0x78, 0x05, 0x00, 0x02, 0x00, 0x00 };

        CheckCopy(kVcvttsd2usiReg, sizeof(kVcvttsd2usiReg), 0);
        CheckCopy(kVcvttsd2usiMem, sizeof(kVcvttsd2usiMem), 6);
        CheckCopy(kVcvttps2uqqReg, sizeof(kVcvttps2uqqReg), 0);
        CheckCopy(kVcvttpd2uqqMem, sizeof(kVcvttpd2uqqMem), 6);
    }
}

#endif // defined(DETOURS_X86) || defined(DETOURS_X64)
