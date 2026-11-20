/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2026 Busbar Inc and contributors
 *
 * busbar-secret-c: a secret plugin written in C from busbar_plugin.h alone (ABI-MIN3-INTERFACE §7.8,
 * core contract 3, secret kind 3). Its answers are the normative C answers of §7.8:
 *   describe  D_METHODS(M_RESOLVE), one D_SCHEMA (the settings schema), one D_REF_SCHEMA (the reference
 *             schema); no D_SUGAR, no D_ERRORS.
 *   open      DRY_RUN: judge the settings, BB_OK with no records. Else keep a copy of the settings and
 *             answer one INSTANCE. A refusal is REFUSED CONFIG naming why. There is no `migrate` entry
 *             (round 31): this plugin has no old formats, so its `open` answers no CONFIG, and a 1.5.x
 *             config naming `secret-c` opens unedited.
 *   resolve   the request is one CONFIG record holding the reference's `settings` (§8.2, the loader's
 *             encode_reference); a request that is not is REFUSED INVALID, as a reference that is not an
 *             object is. One VALUE (the decoded material) written straight into the answer; an unknown name is
 *             REFUSED NOT_FOUND, a malformed reference REFUSED INVALID; every failure goes through bb_fail,
 *             which zeroes what was written first.
 *   resume    FAULT (it never answers NEED). cancel: BB_OK, a no-op. close: wipes and frees the instance.
 * Its stamp says crypto "external" and former_names is "secret-c" (§12.10 item 2), so `module: secret-c`
 * still selects it; the REWRITE_ALIAS statement of the old door is gone.
 */
#include "busbar_plugin.h"

#include <limits.h> /* on glibc it pulls in <features.h>, which defines __GLIBC__; musl defines no marker */
#include <stdlib.h>
#if defined(__APPLE__) && defined(__MACH__)
#include <TargetConditionals.h>
#endif

#if defined(_WIN32)
#define PLUGIN_EXPORT __declspec(dllexport)
#else
#define PLUGIN_EXPORT __attribute__((visibility("default")))
#endif

#define TEXT_(x) #x
#define TEXT(x) TEXT_(x)
/* The length of a string literal or char array; a pointer does not compile (negative bit-field). */
#define IS_POINTER(x) __builtin_types_compatible_p(__typeof__(x), __typeof__(&(x)[0]))
#define TEXT_LEN(text)                                                                             \
    (sizeof(text) - 1 + 0 * sizeof(struct { int array : IS_POINTER(text) ? -1 : 1; }))

#define SETTINGS_CAP 8192
#define MATERIAL_CAP 1024

#define DEPTH_CAP 32

/* The stamp's target, from the closed table of ABI-1.6.0 §2.3.2 (the header carries none): one of the
 * five canonical <arch>-<os>-<env> spellings the loader composes for itself, else no build at all. */
#if defined(__x86_64__) && defined(__linux__) && defined(__GLIBC__) && !defined(__UCLIBC__)
#define STAMP_TARGET "x86_64-linux-gnu"
#elif defined(__aarch64__) && defined(__linux__) && defined(__GLIBC__) && !defined(__UCLIBC__)
#define STAMP_TARGET "aarch64-linux-gnu"
#elif defined(__x86_64__) && defined(__APPLE__) && defined(__MACH__) && defined(TARGET_OS_OSX) &&   \
    TARGET_OS_OSX
#define STAMP_TARGET "x86_64-macos-none"
#elif defined(__aarch64__) && defined(__APPLE__) && defined(__MACH__) && defined(TARGET_OS_OSX) &&  \
    TARGET_OS_OSX
#define STAMP_TARGET "aarch64-macos-none"
#elif defined(_WIN64) && defined(_M_X64) && defined(_MSC_VER)
#define STAMP_TARGET "x86_64-windows-msvc"
#else
#error "busbar: unsupported plugin target"
#endif

/* The build id: the release builder passes the 32 bytes as -DBB_BUILD_ID_BYTES=0x..,0x..; without it the
 * id is zero and the stamp says STAMP_LOCAL_BUILD (1). */
#ifdef BB_BUILD_ID_BYTES
_Static_assert(sizeof((unsigned char[]){ BB_BUILD_ID_BYTES }) == 32, "BB_BUILD_ID_BYTES names 32 bytes");
#define STAMP_FLAGS 0u
#define STAMP_BUILD_ID { BB_BUILD_ID_BYTES }
#else
#define STAMP_FLAGS 1u
#define STAMP_BUILD_ID { 0 }
#endif

#define STAMP_NAME "busbar-secret-c"
#define STAMP_VERSION "1.6.0" /* there is no Cargo here: bump it by hand at release */
_Static_assert(sizeof STAMP_NAME - 1 <= 64, "the stamp name fits its 64 bytes");
_Static_assert(sizeof STAMP_VERSION - 1 <= 32, "the stamp version fits its 32 bytes");
_Static_assert(sizeof STAMP_TARGET - 1 <= 32, "the stamp target fits its 32 bytes");

/* Magic and crypto fill their fields exactly, with no NUL, so they are spelled byte by byte. */
static const bb_stamp STAMP = {
    .magic = { 'B', 'U', 'S', 'B', 'A', 'R', 0, 'P', 'L', 'U', 'G', 'S', 'T', 'A', 'M', 'P' },
    /* Stamp format 3: the kind's and the core's first and second numbers, one wire fingerprint each, and
     * any engine (the range is a statement about a known bad engine; this plugin makes none). */
    .format = BB_STAMP_FORMAT,
    .size = (uint32_t)sizeof(bb_stamp),
    .kind = BB_KIND_SECRET,
    .kind_abi = BB_SECRET_ABI,
    .core_abi = BB_CORE,
    .flags = STAMP_FLAGS,
    .layout = BB_SECRET_FP,
    .core_layout = BB_CORE_FP,
    .kind_minor = BB_SECRET_MINOR,
    .core_minor = BB_CORE_MINOR,
    .engine_min = { 0, 0, 0, 0 },
    .engine_max = { 0xFFFF, 0xFFFF, 0xFFFF, 0 },
    .name = STAMP_NAME,
    .version = STAMP_VERSION,
    .target = STAMP_TARGET,
    .build_id = STAMP_BUILD_ID,
    .crypto = { 'e', 'x', 't', 'e', 'r', 'n', 'a', 'l' },
};

/* The settings schema (D_SCHEMA), as JSON bytes. */
static const uint8_t SETTINGS_SCHEMA[] =
    "{\n"
    "  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n"
    "  \"type\": \"object\",\n"
    "  \"additionalProperties\": false,\n"
    "  \"required\": [\n"
    "    \"values\"\n"
    "  ],\n"
    "  \"properties\": {\n"
    "    \"values\": {\n"
    "      \"type\": \"object\",\n"
    "      \"propertyNames\": {\n"
    "        \"type\": \"string\",\n"
    "        \"minLength\": 1,\n"
    "        \"maxLength\": " TEXT(MATERIAL_CAP) ",\n"
    "        \"x-maxUtf8Bytes\": " TEXT(MATERIAL_CAP) "\n"
    "      },\n"
    "      \"additionalProperties\": {\n"
    "        \"type\": \"string\",\n"
    "        \"minLength\": 1,\n"
    "        \"maxLength\": " TEXT(MATERIAL_CAP) ",\n"
    "        \"x-maxUtf8Bytes\": " TEXT(MATERIAL_CAP) ",\n"
    "        \"writeOnly\": true\n"
    "      },\n"
    "      \"writeOnly\": true,\n"
    "      \"description\": \"Names and secret strings must each decode to 1\\u2013" TEXT(MATERIAL_CAP) " UTF-8 bytes. Empty maps are accepted. Limits count bytes, not Unicode characters.\"\n"
    "    }\n"
    "  },\n"
    "  \"x-maxSettingsBytes\": " TEXT(SETTINGS_CAP) ",\n"
    "  \"x-maxJsonDepth\": " TEXT(DEPTH_CAP) ",\n"
    "  \"description\": \"Required instance settings. The encoded JSON document is limited to " TEXT(SETTINGS_CAP) " bytes and nesting depth " TEXT(DEPTH_CAP) ". Duplicate keys are refused. UTF-8 byte bounds and duplicate-key checks are additionally enforced by the plugin's own parser.\"\n"
    "}\n"
    ;

/* The reference schema (D_REF_SCHEMA, required for a secret, §8.2): a reference names one `values`
 * entry and nothing else. Its 1.5.x rules, unchanged. */
static const uint8_t REFERENCE_SCHEMA[] =
    "{\n"
    "  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n"
    "  \"type\": \"object\",\n"
    "  \"additionalProperties\": false,\n"
    "  \"required\": [\n"
    "    \"name\"\n"
    "  ],\n"
    "  \"properties\": {\n"
    "    \"name\": {\n"
    "      \"type\": \"string\",\n"
    "      \"minLength\": 1,\n"
    "      \"description\": \"The `values` name whose secret string is served.\"\n"
    "    }\n"
    "  },\n"
    "  \"x-maxJsonDepth\": " TEXT(DEPTH_CAP) ",\n"
    "  \"description\": \"A reference names one of the instance's `values`, once.\"\n"
    "}\n"
    ;

/* One open instance: its settings, as given, and nothing else. It is never written after open, so
 * concurrent resolves on it need no lock. */
struct instance {
    size_t settings_len;
    uint8_t settings[];
};

/* Every wipe stores through a volatile pointer, so the compiler cannot drop it as a dead store. */
static void zero(volatile uint8_t *p, size_t n) {
    while (n--) {
        *p++ = 0;
    }
}

struct cursor {
    const uint8_t *p;
    const uint8_t *end;
};

static void ws(struct cursor *c) {
    const uint8_t *p = c->p;
    /* Every JSON whitespace byte is at most ' ', so most bytes are judged by the first test. */
    while (p < c->end && *p <= ' ' && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) {
        p++;
    }
    c->p = p;
}

static int hex_in(volatile int *h) {
    if (*h >= '0' && *h <= '9') { *h -= '0'; return 1; }
    if (*h >= 'a' && *h <= 'f') { *h = *h - 'a' + 10; return 1; }
    if (*h >= 'A' && *h <= 'F') { *h = *h - 'A' + 10; return 1; }
    return 0;
}

struct string_scratch {
    uint8_t b;
    uint32_t cp, lo;
    int h;
    uint8_t enc[4];
    uint8_t min, max;
};

#ifdef BUSBAR_SECRET_C_UNIT
static int decoding_scratch_cleared = 1;

static void record_cleared_scratch(const volatile uint8_t *bytes, size_t len) {
    size_t k;
    for (k = 0; k < len; k++) {
        if (bytes[k] != 0) {
            decoding_scratch_cleared = 0;
        }
    }
}
#endif

/* A raw byte from 0x80 leads a sequence that must be well-formed UTF-8 (RFC 3629 section 4):
 * no stray continuation, overlong form, surrogate or code point past U+10FFFF, so raw text is
 * refused exactly where its \u spelling would be. The lead is in s->enc[0]; *m becomes its length. */
static int utf8_in(struct cursor *c, volatile struct string_scratch *s, size_t *m) {
    size_t k;
    s->min = 0x80;
    s->max = 0xBF;
    if (s->b >= 0xC2 && s->b <= 0xDF) {
        *m = 2;
    } else if (s->b >= 0xE0 && s->b <= 0xEF) {
        *m = 3;
        if (s->b == 0xE0) {
            s->min = 0xA0;
        } else if (s->b == 0xED) {
            s->max = 0x9F;
        }
    } else if (s->b >= 0xF0 && s->b <= 0xF4) {
        *m = 4;
        if (s->b == 0xF0) {
            s->min = 0x90;
        } else if (s->b == 0xF4) {
            s->max = 0x8F;
        }
    } else {
        return 0;
    }
    if ((size_t)(c->end - c->p) < *m - 1) {
        return 0;
    }
    for (k = 1; k < *m; k++) {
        s->enc[k] = *c->p++;
        if (s->enc[k] < s->min || s->enc[k] > s->max) {
            return 0;
        }
        s->min = 0x80;
        s->max = 0xBF;
    }
    return 1;
}

/* PLAIN[b] is 1 for a byte that is its own decoding inside a JSON string: printable ASCII except
 * '"' and '\\'. */
static const uint8_t PLAIN[256] = {
    /* 0x20 */ [0x20] = 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    /* 0x30 */ 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    /* 0x40 */ 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    /* 0x50 */ 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1,
    /* 0x60 */ 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    /* 0x70 */ 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
};

/* A run of plain bytes needs no decoding: it is counted, or copied into out, straight from the
 * input. No byte is held in a local, so none is left on the stack; the volatile scratch below is
 * kept for the bytes that do need decoding. A run that does not fit answers 0 and copies nothing. */
static int plain_run(struct cursor *c, uint8_t *out, size_t cap, size_t *n) {
    const uint8_t *p = c->p, *end = c->end;
    size_t run;
    while (p < end && PLAIN[*p]) {
        p++;
    }
    run = (size_t)(p - c->p);
    if (out != 0) {
        if (run > (cap > *n ? cap - *n : 0)) {
            return 0;
        }
        memcpy(out + *n, c->p, run);
    }
    c->p = p;
    *n += run;
    return 1;
}

/* Decodes the rest of a string whose opening quote and first n bytes string() has consumed. */
static int string_in(struct cursor *c, uint8_t *out, size_t cap, size_t *len, size_t n,
                     volatile struct string_scratch *s) {
    while (c->p < c->end) {
        size_t k, m;
        if (!plain_run(c, out, cap, &n)) {
            return 0;
        }
        if (c->p >= c->end) {
            return 0;
        }
        s->b = *c->p++;
        if (s->b == '"') {
            *len = n;
            return 1;
        }
        if (s->b < 0x20) {
            return 0;
        }
        if (s->b != '\\') {
            s->enc[0] = s->b;
            m = 1;
            if (s->b >= 0x80 && !utf8_in(c, s, &m)) {
                return 0;
            }
        } else {
            if (c->p >= c->end) {
                return 0;
            }
            s->b = *c->p++;
            m = 1;
            switch (s->b) {
            case '"': s->enc[0] = '"'; break;
            case '\\': s->enc[0] = '\\'; break;
            case '/': s->enc[0] = '/'; break;
            case 'b': s->enc[0] = '\b'; break;
            case 'f': s->enc[0] = '\f'; break;
            case 'n': s->enc[0] = '\n'; break;
            case 'r': s->enc[0] = '\r'; break;
            case 't': s->enc[0] = '\t'; break;
            case 'u':
                if (c->end - c->p < 4) {
                    return 0;
                }
                s->cp = 0;
                for (k = 0; k < 4; k++) {
                    s->h = c->p[k];
                    if (!hex_in(&s->h)) {
                        return 0;
                    }
                    s->cp = s->cp * 16 + (uint32_t)s->h;
                }
                c->p += 4;
                if (s->cp >= 0xDC00 && s->cp <= 0xDFFF) {
                    return 0;
                }
                if (s->cp >= 0xD800 && s->cp <= 0xDBFF) {

                    s->lo = 0;
                    if (c->end - c->p < 6 || c->p[0] != '\\' || c->p[1] != 'u') {
                        return 0;
                    }
                    for (k = 0; k < 4; k++) {
                        s->h = c->p[2 + k];
                        if (!hex_in(&s->h)) {
                            return 0;
                        }
                        s->lo = s->lo * 16 + (uint32_t)s->h;
                    }
                    if (s->lo < 0xDC00 || s->lo > 0xDFFF) {
                        return 0;
                    }
                    c->p += 6;
                    s->cp = 0x10000 + ((s->cp - 0xD800) << 10) + (s->lo - 0xDC00);
                }
                if (s->cp < 0x80) {
                    s->enc[0] = (uint8_t)s->cp;
                } else if (s->cp < 0x800) {
                    s->enc[0] = (uint8_t)(0xC0 | (s->cp >> 6));
                    s->enc[1] = (uint8_t)(0x80 | (s->cp & 0x3F));
                    m = 2;
                } else if (s->cp < 0x10000) {
                    s->enc[0] = (uint8_t)(0xE0 | (s->cp >> 12));
                    s->enc[1] = (uint8_t)(0x80 | ((s->cp >> 6) & 0x3F));
                    s->enc[2] = (uint8_t)(0x80 | (s->cp & 0x3F));
                    m = 3;
                } else {
                    s->enc[0] = (uint8_t)(0xF0 | (s->cp >> 18));
                    s->enc[1] = (uint8_t)(0x80 | ((s->cp >> 12) & 0x3F));
                    s->enc[2] = (uint8_t)(0x80 | ((s->cp >> 6) & 0x3F));
                    s->enc[3] = (uint8_t)(0x80 | (s->cp & 0x3F));
                    m = 4;
                }
                break;
            default:
                return 0;
            }
        }
        for (k = 0; k < m; k++) {
            if (out != 0) {
                if (n >= cap) {
                    return 0;
                }
                out[n] = s->enc[k];
            }
            n++;
        }
    }
    return 0;
}

static int string(struct cursor *c, uint8_t *out, size_t cap, size_t *len) {
    size_t n = 0;
    int r;
    if (c->p >= c->end || *c->p != '"') {
        return 0;
    }
    c->p++;
    /* Most strings are plain bytes to the closing quote: no scratch to set up or wipe. */
    if (!plain_run(c, out, cap, &n)) {
        return 0;
    }
    if (c->p < c->end && *c->p == '"') {
        c->p++;
        *len = n;
        return 1;
    }
    {
        volatile struct string_scratch scratch = { 0 };
        r = string_in(c, out, cap, len, n, &scratch);
        zero((volatile uint8_t *)&scratch, sizeof scratch);
#ifdef BUSBAR_SECRET_C_UNIT
        record_cleared_scratch((const volatile uint8_t *)&scratch, sizeof scratch);
#endif
    }
    return r;
}

#define literal(c, word) literal_n(c, word, TEXT_LEN(word))

static int literal_n(struct cursor *c, const char *word, size_t n) {
    if ((size_t)(c->end - c->p) < n || memcmp(c->p, word, n) != 0) {
        return 0;
    }
    c->p += n;
    return 1;
}

static int digits(struct cursor *c) {
    const uint8_t *from = c->p;
    while (c->p < c->end && *c->p >= '0' && *c->p <= '9') {
        c->p++;
    }
    return c->p > from;
}

static int number(struct cursor *c) {
    if (c->p < c->end && *c->p == '-') {
        c->p++;
    }
    if (c->p < c->end && *c->p == '0') {
        c->p++;
    } else if (!digits(c)) {
        return 0;
    }
    if (c->p < c->end && *c->p == '.') {
        c->p++;
        if (!digits(c)) {
            return 0;
        }
    }
    if (c->p < c->end && (*c->p == 'e' || *c->p == 'E')) {
        c->p++;
        if (c->p < c->end && (*c->p == '+' || *c->p == '-')) {
            c->p++;
        }
        if (!digits(c)) {
            return 0;
        }
    }
    return 1;
}

static int value(struct cursor *c, int depth) {
    size_t ignored;
    ws(c);
    if (c->p >= c->end || ((*c->p == '[' || *c->p == '{') && depth >= DEPTH_CAP)) {
        return 0;
    }
    switch (*c->p) {
    case '"':
        return string(c, 0, 0, &ignored);
    case 't':
        return literal(c, "true");
    case 'f':
        return literal(c, "false");
    case 'n':
        return literal(c, "null");
    case '[':
        c->p++;
        ws(c);
        if (c->p < c->end && *c->p == ']') {
            c->p++;
            return 1;
        }
        for (;;) {
            if (!value(c, depth + 1)) {
                return 0;
            }
            ws(c);
            if (c->p < c->end && *c->p == ',') {
                c->p++;
                continue;
            }
            if (c->p < c->end && *c->p == ']') {
                c->p++;
                return 1;
            }
            return 0;
        }
    case '{':
        c->p++;
        ws(c);
        if (c->p < c->end && *c->p == '}') {
            c->p++;
            return 1;
        }
        for (;;) {
            ws(c);
            if (!string(c, 0, 0, &ignored)) {
                return 0;
            }
            ws(c);
            if (c->p >= c->end || *c->p != ':') {
                return 0;
            }
            c->p++;
            if (!value(c, depth + 1)) {
                return 0;
            }
            ws(c);
            if (c->p < c->end && *c->p == ',') {
                c->p++;
                continue;
            }
            if (c->p < c->end && *c->p == '}') {
                c->p++;
                return 1;
            }
            return 0;
        }
    default:
        return number(c);
    }
}

static int one_object(const uint8_t *ptr, size_t len) {
    struct cursor c;
    if (ptr == 0 || len == 0) {
        return 0;
    }
    c.p = ptr;
    c.end = ptr + len;
    ws(&c);
    if (c.p >= c.end || *c.p != '{' || !value(&c, 0)) {
        return 0;
    }
    ws(&c);
    return c.p == c.end;
}

/* Steps over one value of text one_object() accepted. A string is stepped over by its closing quote
 * (the first one an even run of backslashes precedes), so nothing of it is decoded or held. */
static int skip(struct cursor *c) {
    const uint8_t *p, *quote, *b;
    ws(c);
    if (c->p >= c->end || *c->p != '"') {
        return value(c, 1);
    }
    for (p = c->p + 1; (quote = memchr(p, '"', (size_t)(c->end - p))) != 0; p = quote + 1) {
        for (b = quote; b > p && b[-1] == '\\'; b--) {
        }
        if (((quote - b) & 1) == 0) {
            c->p = quote + 1;
            return 1;
        }
    }
    return 0;
}

/* A key with an escape or a non-ASCII byte is decoded into a buffer and compared; kept out of
 * key_is() so the plain-key path does not reserve the buffer's 1 KiB of stack. */
__attribute__((noinline)) static int key_is_decoded(struct cursor *c, const uint8_t *want,
                                                    size_t want_len) {
    uint8_t key[MATERIAL_CAP];
    size_t n;
    struct cursor probe = *c;
    if (!string(&probe, key, sizeof key, &n)) {
        return string(c, 0, 0, &n) ? 0 : -1;
    }
    *c = probe;
    return n == want_len && memcmp(key, want, n) == 0;
}

static int key_is(struct cursor *c, const uint8_t *want, size_t want_len) {
    struct cursor probe = *c;
    size_t n = 0;
    const uint8_t *from;
    if (probe.p >= probe.end || *probe.p != '"') {
        return key_is_decoded(c, want, want_len);
    }
    /* A key of plain bytes is its own decoding: compare it in place, with no copy. */
    probe.p++;
    from = probe.p;
    plain_run(&probe, 0, 0, &n);
    if (probe.p >= probe.end || *probe.p != '"') {
        return key_is_decoded(c, want, want_len);
    }
    c->p = probe.p + 1;
    return n == want_len && memcmp(from, want, n) == 0;
}

/* The walkers below (member, named_before, values_refusal, settings_refusal, reference_name) run
 * only over text one_object() accepted whole, so they step over ':' ',' '{' '}' without
 * re-checking. */
static int member(struct cursor *c, const uint8_t *want, size_t want_len) {
    ws(c);
    if (c->p < c->end && *c->p == '}') {
        return 0;
    }
    for (;;) {
        int is;
        ws(c);
        is = key_is(c, want, want_len);
        if (is < 0) {
            return 0;
        }
        ws(c);
        c->p++;
        ws(c);
        if (is) {
            return 1;
        }
        if (!skip(c)) {
            return 0;
        }
        ws(c);
        if (c->p < c->end && *c->p == ',') {
            c->p++;
            continue;
        }
        return 0;
    }
}

static const char NOT_AN_OBJECT[] = "settings: must be a JSON object; nested at most "
                                    TEXT(DEPTH_CAP) " deep, with no unpaired \\u surrogate";
static const char NO_SETTINGS[] = "settings: c requires settings (values); none provided";
static const char NO_VALUES[] = "settings: `values` must be an object";
static const char REQUIRED_VALUES[] = "settings: `values` is required";
static const char ONLY_VALUES[] = "settings: `values` is the only setting";
static const char VALUES_TWICE[] = "settings: `values` is given more than once";
static const char EMPTY_NAME[] = "settings: a `values` name is empty";
static const char NAME_TOO_LARGE[] = "settings: a `values` name is longer than " TEXT(MATERIAL_CAP)
                                     " bytes, the most a reference may name";
static const char NAME_TWICE[] = "settings: a `values` name is given more than once";
static const char NOT_STRINGS[] = "settings: every `values` entry must be a string";
static const char EMPTY_VALUE[] = "settings: a `values` entry is EMPTY; a secret must be non-empty (fail-closed)";
static const char VALUE_TOO_LARGE[] = "settings: a `values` entry is larger than " TEXT(
    MATERIAL_CAP) " bytes, the most this plugin serves";
static const char MISSING_NAME[] = "missing or non-string `name` in secret reference settings";
static const char NO_SUCH_NAME[] = "c holds no secret by that name";
static const char TOO_LARGE[] = "settings: larger than " TEXT(SETTINGS_CAP)
                                " bytes, the most this plugin keeps";
static const char BAD_REFERENCE_OBJECT[] =
    "secret reference settings must be well-formed JSON, nested at most " TEXT(DEPTH_CAP)
    " deep, with no unpaired \\u surrogate";

/* Every name before upto already passed values_refusal(), so each decodes within MATERIAL_CAP
 * and key_is() judges it exactly as a decode-and-compare would. */
static int named_before(const uint8_t *from, const uint8_t *upto, const uint8_t *end,
                        const uint8_t *name, size_t len) {
    struct cursor c;
    c.p = from;
    c.end = end;
    for (;;) {
        int is;
        ws(&c);
        if (c.p >= upto) {
            return 0;
        }
        is = key_is(&c, name, len);
        if (is != 0) {
            return is > 0;
        }
        ws(&c);
        c.p++;
        if (!skip(&c)) {
            return 0;
        }
        ws(&c);
        c.p++;
    }
}

/* A three-probe Bloom filter over the names already read, so the exact (quadratic) named_before()
 * rescan runs only for a name that may have been given before; the answer is the same either
 * way. Names are not secret. */
#define SEEN_BITS 8192

static uint64_t name_hash(const uint8_t *name, size_t len) {
    uint64_t h = 14695981039346656037u;
    while (len--) {
        h = (h ^ *name++) * 1099511628211u;
    }
    /* FNV alone leaves names that differ in a last digit in nearby bits: finish with fmix64. */
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdu;
    h ^= h >> 33;
    h *= 0xc4ceb9fe1a85ec53u;
    h ^= h >> 33;
    return h;
}

static const char *values_refusal(struct cursor *c) {
    const uint8_t *first;
    uint64_t seen[SEEN_BITS / 64] = { 0 };
    c->p++;
    ws(c);
    if (c->p < c->end && *c->p == '}') {
        c->p++;
        return 0;
    }
    first = c->p;
    for (;;) {
        uint8_t name[MATERIAL_CAP];
        const uint8_t *at;
        size_t n;
        ws(c);
        at = c->p;
        if (!string(c, name, sizeof name, &n)) {

            return NAME_TOO_LARGE;
        }
        if (n == 0) {
            return EMPTY_NAME;
        }
        {
            uint64_t h = name_hash(name, n);
            int probe, maybe = 1;
            for (probe = 0; probe < 3; probe++) {
                size_t bit = (size_t)(h >> (13 * probe)) % SEEN_BITS;
                uint64_t mask = (uint64_t)1 << (bit % 64);
                if ((seen[bit / 64] & mask) == 0) {
                    maybe = 0;
                    seen[bit / 64] |= mask;
                }
            }
            if (maybe && named_before(first, at, c->end, name, n)) {
                return NAME_TWICE;
            }
        }
        ws(c);
        c->p++;
        ws(c);
        if (c->p >= c->end || *c->p != '"' || !string(c, 0, 0, &n)) {
            return NOT_STRINGS;
        }
        if (n == 0) {
            return EMPTY_VALUE;
        }
        if (n > MATERIAL_CAP) {
            return VALUE_TOO_LARGE;
        }
        ws(c);
        if (c->p < c->end && *c->p == ',') {
            c->p++;
            continue;
        }
        c->p++;
        return 0;
    }
}

static const char *settings_refusal(const uint8_t *ptr, size_t len) {
    struct cursor c;
    int seen = 0;
    if (len == 0) {
        return NO_SETTINGS;
    }
    if (len > SETTINGS_CAP) {
        return TOO_LARGE;
    }
    if (!one_object(ptr, len)) {
        return NOT_AN_OBJECT;
    }
    c.p = ptr;
    c.end = ptr + len;
    ws(&c);
    c.p++;
    ws(&c);
    if (c.p < c.end && *c.p == '}') {
        return REQUIRED_VALUES;
    }
    for (;;) {
        const char *why;
        ws(&c);
        if (key_is(&c, (const uint8_t *)"values", sizeof "values" - 1) != 1) {
            return ONLY_VALUES;
        }
        if (seen) {
            return VALUES_TWICE;
        }
        seen = 1;
        ws(&c);
        c.p++;
        ws(&c);
        if (c.p >= c.end || *c.p != '{') {
            return NO_VALUES;
        }
        why = values_refusal(&c);
        if (why != 0) {
            return why;
        }
        ws(&c);
        if (c.p < c.end && *c.p == ',') {
            c.p++;
            continue;
        }
        return 0;
    }
}

/* One walk over a reference that one_object() accepted: where its first `name` value starts, and
 * whether it has another key or a second `name`. The answer is the one the separate "is there a
 * `name`" and "is `name` the only member" walks gave, in the same order of refusals. */
enum reference_shape { REF_NAMED, REF_NO_NAME, REF_OTHER_KEY, REF_NAME_TWICE };

static enum reference_shape reference_name(const uint8_t *ptr, size_t len, struct cursor *at) {
    int count = 0, other = 0;
    struct cursor c;
    c.p = ptr;
    c.end = ptr + len;
    ws(&c);
    c.p++;
    ws(&c);
    if (c.p < c.end && *c.p == '}') {
        return REF_NO_NAME;
    }
    for (;;) {
        int is;
        ws(&c);
        is = key_is(&c, (const uint8_t *)"name", sizeof "name" - 1);
        if (is < 0) {
            return count != 0 ? REF_OTHER_KEY : REF_NO_NAME;
        }
        ws(&c);
        c.p++;
        ws(&c);
        if (is == 0) {
            other = 1;
        } else if (count++ == 0) {
            *at = c;
        }
        if (!skip(&c)) {
            return count != 0 ? REF_OTHER_KEY : REF_NO_NAME;
        }
        ws(&c);
        if (c.p < c.end && *c.p == ',') {
            c.p++;
            continue;
        }
        break;
    }
    if (count == 0) {
        return REF_NO_NAME;
    }
    if (other) {
        return REF_OTHER_KEY;
    }
    return count == 1 ? REF_NAMED : REF_NAME_TWICE;
}

/* Appends one record of len body bytes to the answer, growing it through h->grow (never realloc: the
 * host zeroes the old block), and answers the body for the caller to fill, so a material is decoded
 * straight into the answer and never through a buffer of this plugin. NULL when it does not fit. */
static uint8_t *reserve_record(const bb_host *h, bb_raw_out *o, uint16_t tag, size_t len) {
    size_t need;
    bb_rec_head head;
    uint8_t *at;
    if (len > (size_t)UINT32_MAX - 7u) {
        return 0;
    }
    need = sizeof head + ((len + 7u) & ~(size_t)7u);
    if (o->cap - o->len < need && !h->grow(h->ctx, o, need)) {
        return 0;
    }
    head.tag = tag;
    head._r = 0;
    head.len = (uint32_t)len;
    at = o->ptr + o->len;
    memcpy(at, &head, sizeof head);
    memset(at + sizeof head + len, 0, need - sizeof head - len);
    o->len += need;
    return at + sizeof head;
}

/* describe: an entry of the one call shape, called with no instance; it reads nothing of the call. */
static bb_status sc_describe(const void *inst, const bb_host *h, const bb_call *call, bb_raw_out *out) {
    (void)inst;
    (void)call;
    bb_mask_rec methods = { BB_SECRET_REQUIRED };
    if (!bb_put(h, out, BB_TAG_D_METHODS, &methods, (uint32_t)sizeof methods) ||
        !bb_put(h, out, BB_TAG_D_SCHEMA, SETTINGS_SCHEMA, (uint32_t)(sizeof SETTINGS_SCHEMA - 1)) ||
        !bb_put(h, out, BB_TAG_SECRET_D_REF_SCHEMA, REFERENCE_SCHEMA,
                (uint32_t)(sizeof REFERENCE_SCHEMA - 1))) {
        return bb_fail(h, out, BB_FAILED, BB_F_INTERNAL, "describe: the answer does not fit");
    }
    return BB_OK;
}

#ifdef BUSBAR_SECRET_C_UNIT
static int last_close_wiped = -1;
#endif

static void wipe_and_free(struct instance *s) {
    size_t n = s->settings_len;
    zero(s->settings, n);
#ifdef BUSBAR_SECRET_C_UNIT
    {
        size_t k;
        last_close_wiped = 1;
        for (k = 0; k < n; k++) {
            if (s->settings[k] != 0) {
                last_close_wiped = 0;
            }
        }
    }
#endif
    zero((volatile uint8_t *)&s->settings_len, sizeof s->settings_len);
    free(s);
}

/* open: an entry of the one call shape, called with no instance. head: flags u32; blobs[0] = the bound
 * settings. A call without either is a host defect: FAULT, nothing written. */
static bb_status sc_open(const void *inst, const bb_host *h, const bb_call *call, bb_raw_out *out) {
    struct instance *s;
    bb_instance_rec rec;
    bb_bytes config;
    uint32_t flags;
    const char *why;
    (void)inst;
    if (call == 0 || call->blobs.len < 1 || !bb_call_u32(call, 0, &flags)) {
        return BB_FAULT;
    }
    config = bb_call_blob(call, 0);
    why = settings_refusal(config.ptr, config.len);
    if (why != 0) {
        return bb_fail(h, out, BB_REFUSED, BB_R_CONFIG, why);
    }
    if (flags & BB_OPEN_DRY_RUN) {
        return BB_OK;
    }
    s = malloc(sizeof *s + config.len);
    if (s == 0) {
        return bb_fail(h, out, BB_FAILED, BB_F_INTERNAL, "open: out of memory");
    }
    memcpy(s->settings, config.ptr, config.len);
    s->settings_len = config.len;
    rec.inst = (uint64_t)(uintptr_t)s;
    if (!bb_put(h, out, BB_TAG_INSTANCE, &rec, (uint32_t)sizeof rec)) {
        wipe_and_free(s);
        return bb_fail(h, out, BB_FAILED, BB_F_INTERNAL, "open: the instance record does not fit");
    }
    return BB_OK;
}

/* Every refusal text is a literal or a static array (a pointer would not compile). */
#define invalid(h, o, text) bb_fail(h, o, BB_REFUSED, BB_R_INVALID, (text) + 0 * TEXT_LEN(text))
#define not_found(h, o, text) bb_fail(h, o, BB_REFUSED, BB_R_NOT_FOUND, (text) + 0 * TEXT_LEN(text))
#define internal(h, o, text) bb_fail(h, o, BB_FAILED, BB_F_INTERNAL, (text) + 0 * TEXT_LEN(text))

/* The reference's `settings` object inside a resolve request: the request leads with one CONFIG record
 * whose body is the object (§8.2; the loader writes it with encode_reference), read by the records rules
 * of §3 (reserved half zero, the padded body inside the request, the pad zero). 0 when the request does
 * not lead with such a record: it then carries no settings object at all. */
static int reference_settings(bb_bytes request, bb_bytes *settings) {
    bb_rec_head head;
    uint64_t padded, k;
    if (request.ptr == 0 || request.len < sizeof head) {
        return 0;
    }
    memcpy(&head, request.ptr, sizeof head);
    if (head.tag != BB_TAG_CONFIG || head._r != 0) {
        return 0;
    }
    padded = ((uint64_t)head.len + 7u) & ~(uint64_t)7u;
    if (padded > (uint64_t)(request.len - sizeof head)) {
        return 0;
    }
    for (k = head.len; k < padded; k++) {
        if (request.ptr[sizeof head + k] != 0) {
            return 0;
        }
    }
    settings->ptr = request.ptr + sizeof head;
    settings->len = head.len;
    return 1;
}

/* The one call shape (core 3.0): resolve takes no numbers and no texts; its one byte argument, the reference's
 * settings, is blobs[0]. A call that carries no blob is a host defect: FAULT, nothing written. Fields the
 * host appends later (more of head, more texts or blobs) are not read. */
static bb_status sc_resolve(const void *inst, const bb_host *h, const bb_call *call, bb_raw_out *out) {
    const struct instance *s = inst;
    bb_bytes request;
    uint8_t name[MATERIAL_CAP];
    uint8_t *body;
    size_t name_len = 0, len = 0, got = 0;
    int escaped;
    enum reference_shape shape;
    struct cursor c, probe;
    bb_bytes reference;
    if (s == 0 || call == 0 || call->blobs.len < 1) {
        return BB_FAULT;
    }
    request = bb_call_blob(call, 0);
    if (!reference_settings(request, &reference)) {
        return invalid(h, out, "secret settings are not a JSON object");
    }
    if (reference.len == 0) {
        return invalid(h, out, MISSING_NAME);
    }
    if (!one_object(reference.ptr, reference.len)) {
        c.p = reference.ptr;
        c.end = reference.ptr + reference.len;
        ws(&c);
        if (c.p < c.end && *c.p == '{') {
            return invalid(h, out, BAD_REFERENCE_OBJECT);
        }
        return invalid(h, out, "secret settings are not a JSON object");
    }
    shape = reference_name(reference.ptr, reference.len, &c);
    if (shape == REF_NO_NAME) {
        return invalid(h, out, MISSING_NAME);
    }
    if (shape == REF_OTHER_KEY) {
        return invalid(h, out, "c secret reference names only settings.name (fail-closed)");
    }
    if (shape == REF_NAME_TWICE) {
        return invalid(h, out, "c secret reference names settings.name once (fail-closed)");
    }
    probe = c;
    if (!string(&c, name, sizeof name, &name_len)) {
        /* A well-formed name longer than any kept name names nothing kept. */
        if (string(&probe, 0, 0, &name_len)) {
            return not_found(h, out, NO_SUCH_NAME);
        }
        return invalid(h, out, MISSING_NAME);
    }
    if (name_len == 0) {
        return invalid(h, out, "`name` in secret reference settings must not be blank");
    }

    c.p = s->settings;
    c.end = s->settings + s->settings_len;
    ws(&c);
    c.p++;
    if (!member(&c, (const uint8_t *)"values", sizeof "values" - 1)) {
        return internal(h, out, "resolve: the kept settings lost `values`");
    }
    c.p++;
    if (!member(&c, name, name_len)) {
        return not_found(h, out, NO_SUCH_NAME);
    }
    probe = c;
    if (c.p >= c.end || *c.p != '"' || !skip(&probe)) {
        return internal(h, out, "resolve: the kept settings hold a malformed value");
    }
    /* A material written with no backslash is its own decoding (open judged it well-formed): it is
     * measured by its quotes and copied. One with an escape is counted, then decoded, by string(). */
    len = (size_t)(probe.p - c.p) - 2;
    escaped = memchr(c.p + 1, '\\', len) != 0;
    probe = c;
    if (escaped && !string(&probe, 0, 0, &len)) {
        return internal(h, out, "resolve: the kept settings hold a malformed value");
    }
    if (len == 0) {
        return invalid(h, out, "the material is EMPTY; a secret must be non-empty (fail-closed)");
    }
    body = reserve_record(h, out, BB_TAG_SECRET_VALUE, len);
    if (body == 0) {
        return internal(h, out, "resolve: the value does not fit the answer");
    }
    if (!escaped) {
        memcpy(body, c.p + 1, len);
    } else if (!string(&c, body, len, &got) || got != len) {
        /* bb_fail zeroes the record written so far, with the rest of the answer. */
        return internal(h, out, "resolve: the material did not decode into the answer");
    }
    return BB_OK;
}

/* resume: an entry of the one call shape (call->session = the chain token, blobs[0] = the results). */
static bb_status sc_resume(const void *inst, const bb_host *h, const bb_call *call, bb_raw_out *out) {
    (void)inst;
    (void)h;
    (void)call;
    (void)out;
    return BB_FAULT; /* it never answers NEED */
}

static bb_status sc_cancel(const void *inst, bb_token tok) {
    (void)inst;
    (void)tok;
    return BB_OK;
}

static bb_status sc_close(const void *inst) {
    if (inst == 0) {
        return BB_FAULT;
    }
    wipe_and_free((struct instance *)(uintptr_t)inst);
    return BB_OK;
}

/* The secret table: an array of entries in the kind's method order; its one entry is resolve. */
static const bb_entry TABLE[BB_SECRET_ENTRIES] = { sc_resolve };

static const bb_plugin PLUGIN = {
    (uint32_t)sizeof(bb_plugin), BB_SECRET_ENTRIES, &STAMP, TABLE,
    sc_describe, sc_open, sc_resume, sc_cancel, sc_close,
    { (const uint8_t *)"secret-c", sizeof "secret-c" - 1 },
};

/* The one exported symbol (§7.1). */
PLUGIN_EXPORT const bb_plugin *busbar_plugin(void);
PLUGIN_EXPORT const bb_plugin *busbar_plugin(void) {
    return &PLUGIN;
}
