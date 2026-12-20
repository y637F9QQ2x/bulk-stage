/*
 * resolve.h -- PEB walk + DJB2 hash module/export resolution (x64/x86).
 *
 * Zero string residue: no module names, no function names in the binary.
 * Everything resolved by compile-time hash constants.
 *
 * Usage:
 *   #include "resolve.h"
 *   PVOID base = resolve_module(H_NTDLL_DLL);
 *   PVOID fn   = resolve_export(base, H_NtClose);
 *   // or combined:
 *   PVOID fn   = resolve_api(H_NTDLL_DLL, H_NtClose);
 */
#ifndef RESOLVE_H_
#define RESOLVE_H_

#include <windows.h>

/* ==================================================================
 * DJB2 hash algorithm
 * ================================================================== */

/*
 * Hash a wide-char string case-insensitively (module basenames from PEB).
 * Only the low byte of each WCHAR is hashed -- correct for ASCII DLL names.
 */
static DWORD djb2_hash_w(const WCHAR *str)
{
    DWORD hash = 5381;
    WCHAR c;
    if (!str) return 0;
    while ((c = *str++) != 0) {
        if (c >= L'A' && c <= L'Z') c += 32;
        hash = hash * 33 + (BYTE)c;
    }
    return hash;
}

/* Hash a narrow-char string (export function names from PE). */
static DWORD djb2_hash_a(const char *str)
{
    DWORD hash = 5381;
    unsigned char c;
    if (!str) return 0;
    while ((c = (unsigned char)*str++) != 0)
        hash = hash * 33 + c;
    return hash;
}

/* ==================================================================
 * Module resolution via PEB -> Ldr -> InMemoryOrderModuleList
 *
 * Raw byte offsets used intentionally: avoids pulling in OS struct
 * definitions that vary across SDK versions while remaining stable
 * across all Win10/Win11 builds.
 *
 * x64 offsets (all verified via dt nt!_PEB / dt nt!_PEB_LDR_DATA /
 *              dt nt!_LDR_DATA_TABLE_ENTRY):
 *   PEB + 0x18        -> Ldr (PPEB_LDR_DATA)
 *   Ldr + 0x20        -> InMemoryOrderModuleList (LIST_ENTRY)
 *   Entry + 0x20      -> DllBase        (from InMemoryOrderLinks)
 *   Entry + 0x50      -> BaseDllName.Buffer
 *
 * x86 offsets:
 *   PEB + 0x0C        -> Ldr
 *   Ldr + 0x14        -> InMemoryOrderModuleList
 *   Entry + 0x10      -> DllBase
 *   Entry + 0x28      -> BaseDllName.Buffer
 * ================================================================== */

static PVOID resolve_module(DWORD module_hash)
{
    BYTE *peb, *ldr;
    LIST_ENTRY *head, *entry;

#ifdef _WIN64
    peb = (BYTE *)__readgsqword(0x60);
    ldr = *(BYTE **)(peb + 0x18);
    head = (LIST_ENTRY *)(ldr + 0x20);
#else
    peb = (BYTE *)(ULONG_PTR)__readfsdword(0x30);
    ldr = *(BYTE **)(peb + 0x0C);
    head = (LIST_ENTRY *)(ldr + 0x14);
#endif

    entry = head->Flink;
    while (entry != head) {
        PVOID  dll_base;
        WCHAR *dll_name;
#ifdef _WIN64
        dll_base = *(PVOID *)((BYTE *)entry + 0x20);
        dll_name = *(WCHAR **)((BYTE *)entry + 0x50);
#else
        dll_base = *(PVOID *)((BYTE *)entry + 0x10);
        dll_name = *(WCHAR **)((BYTE *)entry + 0x28);
#endif
        if (dll_name && dll_base) {
            if (djb2_hash_w(dll_name) == module_hash)
                return dll_base;
        }
        entry = entry->Flink;
    }
    return NULL;
}

/* ==================================================================
 * Export resolution via PE export directory
 * ================================================================== */

static PVOID resolve_export(PVOID module_base, DWORD function_hash)
{
    BYTE *base;
    IMAGE_DOS_HEADER *dos;
    IMAGE_NT_HEADERS *nt;
    DWORD exp_rva, exp_size;
    IMAGE_EXPORT_DIRECTORY *exports;
    DWORD *names, *funcs;
    WORD  *ordinals;
    DWORD i, fn_rva;

    if (!module_base) return NULL;
    base = (BYTE *)module_base;

    dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;

    nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;

    exp_rva  = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    exp_size = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (!exp_rva) return NULL;

    exports  = (IMAGE_EXPORT_DIRECTORY *)(base + exp_rva);
    names    = (DWORD *)(base + exports->AddressOfNames);
    ordinals = (WORD  *)(base + exports->AddressOfNameOrdinals);
    funcs    = (DWORD *)(base + exports->AddressOfFunctions);

    for (i = 0; i < exports->NumberOfNames; i++) {
        const char *name = (const char *)(base + names[i]);
        if (djb2_hash_a(name) == function_hash) {
            fn_rva = funcs[ordinals[i]];
            /* Reject forwarded exports (RVA inside export directory) */
            if (fn_rva >= exp_rva && fn_rva < exp_rva + exp_size)
                return NULL;
            return (PVOID)(base + fn_rva);
        }
    }
    return NULL;
}

/* Combined: resolve module then export in one call. */
static inline PVOID resolve_api(DWORD module_hash, DWORD function_hash)
{
    return resolve_export(resolve_module(module_hash), function_hash);
}

/* ==================================================================
 * Pre-computed DJB2 hash constants
 *
 * Module hashes: DJB2 on lowercase ASCII of wide-char basename.
 * Function hashes: DJB2 on ASCII function name (case-sensitive).
 * ================================================================== */

/* Modules */
#define H_NTDLL_DLL         0x22d3b5edu
#define H_KERNEL32_DLL      0x7040ee75u
#define H_KERNELBASE_DLL    0xa721952bu

/* NT syscall stubs (ntdll.dll) */
#define H_NtCreateSection                       0xd02e20d0u
#define H_NtMapViewOfSection                    0x231f196au
#define H_NtUnmapViewOfSection                  0x595014adu
#define H_NtQueueApcThread                      0xd4612238u
#define H_NtResumeThread                        0x2c7b3d30u
#define H_NtTerminateProcess                    0x1703ab2fu
#define H_NtClose                               0x8b8e133du

/* Win32 APIs (kernel32.dll / kernelbase.dll) */
#define H_CreateProcessW                        0xaeb52e2fu
#define H_SetProcessValidCallTargets            0xbb6970d6u
#define H_InitializeProcThreadAttributeList     0x5ca2ca33u
#define H_UpdateProcThreadAttribute             0x09c91a68u
#define H_DeleteProcThreadAttributeList         0x281072f4u

#endif /* RESOLVE_H_ */
