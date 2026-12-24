/*
 * beacon_stubs.c -- local test harness for the `make test` target ONLY.
 *
 * Compiled into the standalone debuggable .exe (with -DTEST), never into a shipped BOF.
 * Provides a faithful local implementation of the Beacon API (CS wire format) plus a
 * main() that packs argv into the datap blob and calls the BOF's go(). This lets you run
 *     base.exe str_arg_1 str_arg_2
 * natively under a debugger, with BeaconPrintf/BeaconOutput written to stdout, before the
 * object is ever loaded by COFFLoader / cli4bofs / a C2.
 *
 * Arg packing here matches BeaconDataExtract: each arg is [int32 len][bytes]; strings are
 * packed with a trailing NUL (len = strlen+1), mirroring Aggressor bof_pack "z".
 */
#ifdef TEST
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>
/* Define the Beacon API here as plain (linked) functions, not dllimport. */
#undef DECLSPEC_IMPORT
#define DECLSPEC_IMPORT
#include "beacon.h"

/* The BOF under test. */
extern void go(char *args, int len);

/* ---- data API ---------------------------------------------------------- */
void BeaconDataParse(datap *parser, char *buffer, int size) {
    if (parser == NULL) return;
    parser->original = buffer;
    parser->buffer   = buffer + 4;   /* first 4 bytes are the declared length header */
    parser->length   = size - 4;
    parser->size     = size - 4;
}

int BeaconDataInt(datap *parser) {
    int32_t v = 0;
    if (parser->length < 4) return 0;
    memcpy(&v, parser->buffer, 4);
    parser->buffer += 4; parser->length -= 4;
    return v;
}

short BeaconDataShort(datap *parser) {
    int16_t v = 0;
    if (parser->length < 2) return 0;
    memcpy(&v, parser->buffer, 2);
    parser->buffer += 2; parser->length -= 2;
    return v;
}

int BeaconDataLength(datap *parser) { return parser->length; }

char *BeaconDataExtract(datap *parser, int *size) {
    uint32_t length = 0;
    char *out = NULL;
    if (parser->length < 4) return NULL;
    memcpy(&length, parser->buffer, 4);
    parser->buffer += 4;
    out = parser->buffer;
    parser->length -= 4;
    parser->length -= length;
    parser->buffer += length;
    if (size != NULL) *size = (int)length;
    return out;
}

char *BeaconDataPtr(datap *parser, int size) {
    char *out;
    if (parser->length < size) return NULL;
    out = parser->buffer;
    parser->buffer += size; parser->length -= size;
    return out;
}

/* ---- format API -------------------------------------------------------- */
void BeaconFormatAlloc(formatp *format, int maxsz) {
    if (format == NULL) return;
    format->original = (char *)calloc(maxsz, 1);
    format->buffer   = format->original;
    format->length   = 0;      /* bytes used */
    format->size     = maxsz;  /* capacity   */
}
void BeaconFormatReset(formatp *format) {
    if (format == NULL || format->original == NULL) return;
    memset(format->original, 0, format->size);
    format->buffer = format->original;
    format->length = 0;
}
void BeaconFormatFree(formatp *format) {
    if (format == NULL) return;
    free(format->original);
    format->original = format->buffer = NULL;
    format->length = format->size = 0;
}
void BeaconFormatAppend(formatp *format, const char *text, int len) {
    if (format == NULL || format->length + len > format->size) return;
    memcpy(format->buffer, text, len);
    format->buffer += len; format->length += len;
}
void BeaconFormatPrintf(formatp *format, const char *fmt, ...) {
    va_list ap; int n, avail;
    if (format == NULL) return;
    avail = format->size - format->length;
    va_start(ap, fmt);
    n = vsnprintf(format->buffer, avail, fmt, ap);
    va_end(ap);
    if (n > 0 && n < avail) { format->buffer += n; format->length += n; }
}
char *BeaconFormatToString(formatp *format, int *size) {
    if (format == NULL) return NULL;
    if (size != NULL) *size = format->length;
    return format->original;
}
void BeaconFormatInt(formatp *format, int value) {
    /* CS packs big-endian (network order). */
    uint32_t v = (uint32_t)value;
    char be[4] = { (char)(v >> 24), (char)(v >> 16), (char)(v >> 8), (char)v };
    BeaconFormatAppend(format, be, 4);
}

/* ---- output API -------------------------------------------------------- */
void BeaconOutput(int type, const char *data, int len) {
    (void)type;
    fwrite(data, 1, (size_t)len, stdout);
    fputc('\n', stdout);
    fflush(stdout);
}
void BeaconPrintf(int type, const char *fmt, ...) {
    va_list ap;
    fprintf(stdout, "%s", type == CALLBACK_ERROR ? "[error] " : "");
    va_start(ap, fmt);
    vfprintf(stdout, fmt, ap);
    va_end(ap);
    fputc('\n', stdout);
    fflush(stdout);
}

/* ---- token / misc stubs ------------------------------------------------ */
BOOL BeaconUseToken(HANDLE token)  { (void)token; return TRUE; }
void BeaconRevertToken(void)       { }
BOOL BeaconIsAdmin(void) {
    BOOL admin = FALSE; HANDLE t = NULL; TOKEN_ELEVATION e; DWORD cb = 0;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t)) {
        if (GetTokenInformation(t, TokenElevation, &e, sizeof(e), &cb)) admin = e.TokenIsElevated;
        CloseHandle(t);
    }
    return admin;
}
BOOL toWideChar(char *src, wchar_t *dst, int max) {
    if (src == NULL || dst == NULL) return FALSE;
    return MultiByteToWideChar(CP_ACP, 0, src, -1, dst, max) != 0;
}

/* ---- harness entry: pack argv -> datap blob -> go() -------------------- */
int main(int argc, char **argv) {
    int i, payload = 0, off = 4;
    char *blob;
    int32_t hdr;

    for (i = 1; i < argc; i++) payload += 4 + (int)strlen(argv[i]) + 1;  /* [len][str\0] */

    blob = (char *)calloc(4 + payload, 1);
    if (blob == NULL) { fprintf(stderr, "alloc failed\n"); return 2; }
    hdr = payload;
    memcpy(blob, &hdr, 4);
    for (i = 1; i < argc; i++) {
        int32_t l = (int32_t)strlen(argv[i]) + 1;
        memcpy(blob + off, &l, 4); off += 4;
        memcpy(blob + off, argv[i], l); off += l;
    }

    go(blob, 4 + payload);
    free(blob);
    return 0;
}
#endif /* TEST */
