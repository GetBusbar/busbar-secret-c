/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2026 Busbar Inc and contributors
 *
 * busbar-secret-c: a secret plugin written in C from busbar_plugin.h alone (mechanism 2, secret kind
 * abi 2). It exports the one symbol, busbar_plugin_door, answering a door whose Statement states the
 * settings schema and the `declares` extension, and whose secret table answers:
 *   validate  judge the settings (no instance); FAILED names why.
 *   open      judge the settings, keep a copy, answer the instance. FAILED names why.
 *   resolve   decode the named material straight into the host's secret buffer (a BLOB_SECRET blob in
 *             it, no lease). Every failure is FAILED with an error_kind: an unknown name NOT_FOUND, a
 *             malformed reference INVALID. A buffer too small is FAILED with `needed`, the host calls
 *             again with that much; nothing is written then.
 *   check     judge one reference's grammar at config time (it replaces the old reference schema).
 *   refresh   REFUSED: a changed configuration opens a new instance. retire, tick, drive: no-ops.
 *   cancel    the secret kind's ABORTED disposition (resolve never pends). release: no lease is held.
 *   close     wipes and frees the instance.
 * The Statement's REWRITE_ALIAS "secret-c" keeps `module: secret-c` selecting it.
 */
#include "busbar_plugin.h"

#include <stdlib.h>
#include <string.h>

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
 * kept for the bytes that do need decoding. As a byte-at-a-time copy would, it fills out to cap
 * and answers 0 when the run does not fit. */
static int plain_run(struct cursor *c, uint8_t *out, size_t cap, size_t *n) {
    const uint8_t *p = c->p, *end = c->end;
    size_t run, room;
    while (p < end && PLAIN[*p]) {
        p++;
    }
    run = (size_t)(p - c->p);
    if (out != 0) {
        room = cap > *n ? cap - *n : 0;
        if (run > room) {
            __builtin_memcpy(out + *n, c->p, room);
            c->p += room;
            *n += room;
            return 0;
        }
        __builtin_memcpy(out + *n, c->p, run);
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
    size_t k;
    if ((size_t)(c->end - c->p) < n) {
        return 0;
    }
    for (k = 0; k < n; k++) {
        if (c->p[k] != (uint8_t)word[k]) {
            return 0;
        }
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

/* A key with an escape or a non-ASCII byte is decoded into a buffer and compared; kept out of
 * key_is() so the plain-key path does not reserve the buffer's 1 KiB of stack. */
__attribute__((noinline)) static int key_is_decoded(struct cursor *c, const uint8_t *want,
                                                    size_t want_len) {
    uint8_t key[MATERIAL_CAP];
    size_t n;
    struct cursor probe = *c;
    if (!string(&probe, key, sizeof key, &n)) {

        if (!string(c, 0, 0, &n)) {
            return -1;
        }
        return 0;
    }
    *c = probe;
    if (n != want_len) {
        return 0;
    }
    while (n--) {
        if (key[n] != want[n]) {
            return 0;
        }
    }
    return 1;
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
    if (n != want_len) {
        return 0;
    }
    while (n--) {
        if (from[n] != want[n]) {
            return 0;
        }
    }
    return 1;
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
        if (!value(c, 1)) {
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
        if (!value(&c, 1)) {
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
        if (!value(&c, 1)) {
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

/* ---- the door: busbar_plugin_door, the one symbol, and the secret kind's table ---- */

static size_t min_size(size_t a, size_t b) {
    return a < b ? a : b;
}

static uint32_t frame_size(const void *frame) {
    uint32_t n;
    memcpy(&n, frame, sizeof n);
    return n;
}

static uint32_t frame_op(const void *in) {
    uint32_t n;
    memcpy(&n, (const uint8_t *)in + offsetof(bb_mech_InHead, op), sizeof n);
    return n;
}

/* The host's frames, read through private copies (an `in` is never read past its own `size`, an
 * absent tail reads as zero, an `out` is written back at most its own `size`). 0 when the call is
 * malformed: the `out` then reads FAULT. */
static int enter(const void *in, void *out, uint32_t op, void *li, size_t li_n, void *lo,
                 size_t lo_n) {
    uint32_t in_n, out_n;
    if (out == 0 || (out_n = frame_size(out)) < sizeof(bb_mech_OutHead)) {
        return 0;
    }
    if (in == 0 || (in_n = frame_size(in)) < sizeof(bb_mech_InHead) || frame_op(in) != op) {
        ((uint8_t *)out)[offsetof(bb_mech_OutHead, outcome)] = BB_MECH_Outcome_Fault;
        return 0;
    }
    memset(li, 0, li_n);
    memcpy(li, in, min_size(in_n, li_n));
    memset(lo, 0, lo_n);
    memcpy(lo, out, min_size(out_n, lo_n));
    return 1;
}

/* Seals the answer: the head's size and outcome (mirroring the return value), then the host's
 * `out` receives as much of it as the host's frame holds. */
static bb_mech_RawOutcome answer(void *out, void *lo, size_t lo_n, bb_mech_RawOutcome outcome) {
    uint32_t out_n = frame_size(out);
    uint32_t size = (uint32_t)lo_n;
    memcpy(lo, &size, sizeof size);
    ((uint8_t *)lo)[offsetof(bb_mech_OutHead, outcome)] = outcome;
    memcpy(out, lo, min_size(out_n, lo_n));
    return outcome;
}

static void say(bb_mech_OutHead *head, const char *text, size_t len) {
    head->error.ptr = (const uint8_t *)text;
    head->error.len = len;
}

/* Every refusal text is a literal or a static array (a pointer would not compile). */
#define SAY(head, text) say(head, text, TEXT_LEN(text))

static const char NOT_REFRESHED[] =
    "refresh: this instance is not refreshed; a changed configuration applies when it is opened again";
static const char NO_SUCH_LEASE[] = "release: no such lease";

/* validate: judge the settings, pure, with no instance. FAILED names why. */
static bb_mech_RawOutcome sc_validate(void *inst, const void *in, void *out) {
    bb_mech_ValidateIn i;
    bb_mech_OutHead o;
    const char *why;
    (void)inst;
    if (!enter(in, out, BB_MECH_SLOT_VALIDATE, &i, sizeof i, &o, sizeof o)) {
        return BB_MECH_Outcome_Fault;
    }
    why = settings_refusal(i.settings.ptr, i.settings.len);
    if (why != 0) {
        say(&o, why, strlen(why));
        return answer(out, &o, sizeof o, BB_MECH_Outcome_Failed);
    }
    return answer(out, &o, sizeof o, BB_MECH_Outcome_Ready);
}

/* open: judge and keep a copy of the settings; a refusal is FAILED naming why. */
static bb_mech_RawOutcome sc_open(void *inst, const void *in, void *out) {
    bb_mech_OpenIn i;
    bb_mech_OpenOut o;
    struct instance *s;
    const char *why;
    (void)inst;
    if (!enter(in, out, BB_MECH_SLOT_OPEN, &i, sizeof i, &o, sizeof o)) {
        return BB_MECH_Outcome_Fault;
    }
    why = settings_refusal(i.settings.ptr, i.settings.len);
    if (why != 0) {
        say(&o.head, why, strlen(why));
        return answer(out, &o, sizeof o, BB_MECH_Outcome_Failed);
    }
    s = malloc(sizeof *s + i.settings.len);
    if (s == 0) {
        SAY(&o.head, "open: out of memory");
        return answer(out, &o, sizeof o, BB_MECH_Outcome_Failed);
    }
    memcpy(s->settings, i.settings.ptr, i.settings.len);
    s->settings_len = i.settings.len;
    o.instance = s;
    return answer(out, &o, sizeof o, BB_MECH_Outcome_Ready);
}

/* refresh: a changed configuration opens a new instance; this one is not refreshed. */
static bb_mech_RawOutcome sc_refresh(void *inst, const void *in, void *out) {
    bb_mech_RefreshIn i;
    bb_mech_OutHead o;
    (void)inst;
    if (!enter(in, out, BB_MECH_SLOT_REFRESH, &i, sizeof i, &o, sizeof o)) {
        return BB_MECH_Outcome_Fault;
    }
    SAY(&o, NOT_REFRESHED);
    return answer(out, &o, sizeof o, BB_MECH_Outcome_Refused);
}

static bb_mech_RawOutcome sc_retire(void *inst, const void *in, void *out) {
    bb_mech_GenIn i;
    bb_mech_OutHead o;
    (void)inst;
    if (!enter(in, out, BB_MECH_SLOT_RETIRE, &i, sizeof i, &o, sizeof o)) {
        return BB_MECH_Outcome_Fault;
    }
    return answer(out, &o, sizeof o, BB_MECH_Outcome_Ready);
}

static bb_mech_RawOutcome sc_tick(void *inst, const void *in, void *out) {
    bb_mech_TickIn i;
    bb_mech_TickOut o;
    (void)inst;
    if (!enter(in, out, BB_MECH_SLOT_TICK, &i, sizeof i, &o, sizeof o)) {
        return BB_MECH_Outcome_Fault;
    }
    o.next_tick_ns = 0;
    return answer(out, &o, sizeof o, BB_MECH_Outcome_Ready);
}

static bb_mech_RawOutcome sc_drive(void *inst, const void *in, void *out) {
    bb_mech_DriveIn i;
    bb_mech_OutHead o;
    (void)inst;
    if (!enter(in, out, BB_MECH_SLOT_DRIVE, &i, sizeof i, &o, sizeof o)) {
        return BB_MECH_Outcome_Fault;
    }
    return answer(out, &o, sizeof o, BB_MECH_Outcome_Ready);
}

/* cancel: resolve never pends, so there is nothing to abort. */
static bb_mech_RawOutcome sc_cancel(void *inst, const void *in, void *out) {
    bb_mech_CancelIn i;
    bb_mech_CancelOut o;
    (void)inst;
    if (!enter(in, out, BB_MECH_SLOT_CANCEL, &i, sizeof i, &o, sizeof o)) {
        return BB_MECH_Outcome_Fault;
    }
    o.disposition = BB_SECRET_CANCEL_ABORTED;
    return answer(out, &o, sizeof o, BB_MECH_Outcome_Ready);
}

/* release: resolve hands no lease (the material goes into the host's buffer), so none is known. */
static bb_mech_RawOutcome sc_release(void *inst, const void *in, void *out) {
    bb_mech_ReleaseIn i;
    bb_mech_OutHead o;
    (void)inst;
    if (!enter(in, out, BB_MECH_SLOT_RELEASE, &i, sizeof i, &o, sizeof o)) {
        return BB_MECH_Outcome_Fault;
    }
    SAY(&o, NO_SUCH_LEASE);
    return answer(out, &o, sizeof o, BB_MECH_Outcome_Refused);
}

/* close: wipes and frees the instance. */
static bb_mech_RawOutcome sc_close(void *inst, const void *in, void *out) {
    bb_mech_InHead i;
    bb_mech_OutHead o;
    if (!enter(in, out, BB_MECH_SLOT_CLOSE, &i, sizeof i, &o, sizeof o)) {
        return BB_MECH_Outcome_Fault;
    }
    if (inst == 0) {
        return answer(out, &o, sizeof o, BB_MECH_Outcome_Fault);
    }
    wipe_and_free((struct instance *)inst);
    return answer(out, &o, sizeof o, BB_MECH_Outcome_Ready);
}

/* The reference's grammar, judged once for `check` and `resolve`: 1 with the decoded name, else 0
 * with the refusal's text and its error kind. */
struct refusal {
    const char *text;
    size_t len;
    uint32_t kind;
};

#define REFUSE(why, k, message)                                                                    \
    ((why)->text = (message), (why)->len = TEXT_LEN(message), (why)->kind = (k), 0)


static int judge_reference(const uint8_t *ptr, size_t len, uint8_t *name, size_t cap,
                           size_t *name_len, struct refusal *why) {
    enum reference_shape shape;
    struct cursor c, probe;
    if (len == 0) {
        return REFUSE(why, BB_SECRET_ERROR_KIND_INVALID, MISSING_NAME);
    }
    if (!one_object(ptr, len)) {
        if (ptr != 0) {
            c.p = ptr;
            c.end = ptr + len;
            ws(&c);
            if (c.p < c.end && *c.p == '{') {
                return REFUSE(why, BB_SECRET_ERROR_KIND_INVALID, BAD_REFERENCE_OBJECT);
            }
        }
        return REFUSE(why, BB_SECRET_ERROR_KIND_INVALID, "secret settings are not a JSON object");
    }
    shape = reference_name(ptr, len, &c);
    if (shape == REF_NO_NAME) {
        return REFUSE(why, BB_SECRET_ERROR_KIND_INVALID, MISSING_NAME);
    }
    if (shape == REF_OTHER_KEY) {
        return REFUSE(why, BB_SECRET_ERROR_KIND_INVALID,
                      "c secret reference names only settings.name (fail-closed)");
    }
    if (shape == REF_NAME_TWICE) {
        return REFUSE(why, BB_SECRET_ERROR_KIND_INVALID,
                      "c secret reference names settings.name once (fail-closed)");
    }
    probe = c;
    if (!string(&c, name, cap, name_len)) {
        /* A well-formed name longer than any kept name names nothing kept. */
        if (string(&probe, 0, 0, name_len)) {
            return REFUSE(why, BB_SECRET_ERROR_KIND_NOT_FOUND, NO_SUCH_NAME);
        }
        return REFUSE(why, BB_SECRET_ERROR_KIND_INVALID, MISSING_NAME);
    }
    if (*name_len == 0) {
        return REFUSE(why, BB_SECRET_ERROR_KIND_INVALID,
                      "`name` in secret reference settings must not be blank");
    }
    return 1;
}

/* A failed resolve: the error kind and its text, nothing written to the host's buffer. */
static bb_mech_RawOutcome resolve_failed(void *out, bb_secret_ResolveOut *o, uint32_t kind,
                                         const char *text, size_t len) {
    o->error_kind = kind;
    say(&o->head, text, len);
    return answer(out, o, sizeof *o, BB_MECH_Outcome_Failed);
}

#define FAILED_WITH(out, o, kind, text) resolve_failed(out, o, kind, text, TEXT_LEN(text))

/* resolve: the material, decoded straight into the host's secret buffer. Too short a buffer is
 * FAILED with `needed` (the host calls again with that much); every other failure is FAILED with
 * its error kind, and the buffer is left as it was found. */
static bb_mech_RawOutcome sc_resolve(void *inst, const void *in, void *out) {
    bb_secret_ResolveIn i;
    bb_secret_ResolveOut o;
    const struct instance *s = inst;
    uint8_t name[MATERIAL_CAP];
    size_t name_len = 0, len = 0, got = 0, cap;
    struct refusal why = { 0, 0, 0 };
    struct cursor c, probe;
    if (!enter(in, out, BB_SECRET_SLOT_RESOLVE, &i, sizeof i, &o, sizeof o)) {
        return BB_MECH_Outcome_Fault;
    }
    if (s == 0) {
        return answer(out, &o, sizeof o, BB_MECH_Outcome_Fault);
    }
    if (!judge_reference(i.settings.ptr, i.settings.len, name, sizeof name, &name_len, &why)) {
        return resolve_failed(out, &o, why.kind, why.text, why.len);
    }
    c.p = s->settings;
    c.end = s->settings + s->settings_len;
    ws(&c);
    c.p++;
    if (!member(&c, (const uint8_t *)"values", sizeof "values" - 1)) {
        return FAILED_WITH(out, &o, BB_SECRET_ERROR_KIND_INTERNAL,
                           "resolve: the kept settings lost `values`");
    }
    c.p++;
    if (!member(&c, name, name_len)) {
        return FAILED_WITH(out, &o, BB_SECRET_ERROR_KIND_NOT_FOUND, NO_SUCH_NAME);
    }
    probe = c;
    if (!string(&probe, 0, 0, &len)) {
        return FAILED_WITH(out, &o, BB_SECRET_ERROR_KIND_INTERNAL,
                           "resolve: the kept settings hold a malformed value");
    }
    if (len == 0) {
        return FAILED_WITH(out, &o, BB_SECRET_ERROR_KIND_INVALID,
                           "the material is EMPTY; a secret must be non-empty (fail-closed)");
    }
    cap = i.secret_buf != 0 ? i.secret_cap : 0;
    if (len > cap) {
        o.needed = len;
        SAY(&o.head, "resolve: the secret buffer is too small; call again with `needed` bytes");
        return answer(out, &o, sizeof o, BB_MECH_Outcome_Failed);
    }
    if ((size_t)(probe.p - c.p) == len + 2) {
        /* Every escape decodes shorter than it is written, so a material as long as its quoted text
         * between the quotes has none: it is its own decoding, which the probe validated. */
        memcpy(i.secret_buf, c.p + 1, len);
    } else if (!string(&c, i.secret_buf, len, &got) || got != len) {
        zero(i.secret_buf, len);
        return FAILED_WITH(out, &o, BB_SECRET_ERROR_KIND_INTERNAL,
                           "resolve: the material did not decode into the buffer");
    }
    o.secret.ptr = i.secret_buf;
    o.secret.len = len;
    o.secret.fmt = BB_MECH_BLOB_OCTETS;
    o.secret.flags = BB_MECH_BLOB_SECRET;
    o.error_kind = BB_SECRET_ERROR_KIND_UNSET;
    return answer(out, &o, sizeof o, BB_MECH_Outcome_Ready);
}

/* check: judge one reference's grammar at config time (pure, no instance). A name that is merely
 * unknown or too long passes: only the instance can say what it holds. */
static bb_mech_RawOutcome sc_check(void *inst, const void *in, void *out) {
    bb_secret_CheckIn i;
    bb_mech_OutHead o;
    uint8_t name[MATERIAL_CAP];
    size_t name_len = 0;
    struct refusal why = { 0, 0, 0 };
    (void)inst;
    if (!enter(in, out, BB_SECRET_SLOT_CHECK, &i, sizeof i, &o, sizeof o)) {
        return BB_MECH_Outcome_Fault;
    }
    if (!judge_reference(i.settings.ptr, i.settings.len, name, sizeof name, &name_len, &why) &&
        why.kind != BB_SECRET_ERROR_KIND_NOT_FOUND) {
        say(&o, why.text, why.len);
        return answer(out, &o, sizeof o, BB_MECH_Outcome_Failed);
    }
    return answer(out, &o, sizeof o, BB_MECH_Outcome_Ready);
}

#define NAME_LITERAL "busbar-secret-c"
#define VERSION_LITERAL "1.6.0" /* there is no Cargo here: bump it by hand at release */
#define ABI_STR(literal) { (const uint8_t *)(literal), sizeof(literal) - 1 }

/* The Statement's extensions: one entry, `declares`, whose value is declares.json (`{}`): a u16
 * LE key length, the key, a u32 LE value length, the value. */
static const uint8_t EXTENSIONS[] = { 8, 0, 'd', 'e', 'c', 'l', 'a', 'r', 'e', 's',
                                      2, 0, 0, 0, '{', '}' };

/* `module: secret-c`, this plugin's name before the door, still selects it. */
static const bb_mech_Rewrite REWRITES[] = {
    { .class_ = BB_MECH_REWRITE_ALIAS, .from = ABI_STR("secret-c") },
};

static const bb_mech_Statement STATEMENT = {
    .size = (uint32_t)sizeof(bb_mech_Statement),
    .kind = BB_MECH_KindCode_Secret,
    .kind_abi = BB_SECRET_ABI_VERSION,
    .max_inflight = 64,
    .name = ABI_STR(NAME_LITERAL),
    .version = ABI_STR(VERSION_LITERAL),
    .extensions = { EXTENSIONS, sizeof EXTENSIONS, BB_MECH_BLOB_OCTETS, 0 },
    .settings_schema = { SETTINGS_SCHEMA, sizeof SETTINGS_SCHEMA - 1, BB_MECH_BLOB_JSON, 0 },
    .rewrites = REWRITES,
    .rewrites_len = sizeof REWRITES / sizeof REWRITES[0],
};

_Static_assert(sizeof NAME_LITERAL - 1 <= BB_MECH_MAX_TEXT, "the name is bounded text");

static const bb_secret_Ops OPS = {
    .head = {
        .size = (uint32_t)sizeof(bb_secret_Ops),
        .slots = BB_SECRET_SLOTS,
        .validate = sc_validate,
        .open = sc_open,
        .refresh = sc_refresh,
        .retire = sc_retire,
        .tick = sc_tick,
        .drive = sc_drive,
        .cancel = sc_cancel,
        .release = sc_release,
        .close = sc_close,
    },
    .resolve = sc_resolve,
    .check = sc_check,
};

static const bb_mech_Door DOOR = {
    .magic = BB_MECH_DOOR_MAGIC,
    .mechanism_version = BB_MECH_MECHANISM_VERSION,
    .size = (uint32_t)sizeof(bb_mech_Door),
    .kind = BB_MECH_KindCode_Secret,
    .kind_abi = BB_SECRET_ABI_VERSION,
    .statement = &STATEMENT,
    .ops = &OPS.head,
    .layout = BB_SECRET_LAYOUT_FINGERPRINT,
};

#ifdef BUSBAR_SECRET_C_UNIT

void busbar_secret_c_reset_scratch_check(void);
int busbar_secret_c_scratch_is_cleared(void);
int busbar_secret_c_plain_byte(unsigned b);
uint8_t *busbar_secret_c_instance(const void *inst, size_t *len);
int busbar_secret_c_last_close_wiped(void);

void busbar_secret_c_reset_scratch_check(void) {
    decoding_scratch_cleared = 1;
}

int busbar_secret_c_scratch_is_cleared(void) {
    return decoding_scratch_cleared;
}

int busbar_secret_c_plain_byte(unsigned b) {
    return PLAIN[b & 0xFF];
}

uint8_t *busbar_secret_c_instance(const void *inst, size_t *len) {
    struct instance *s = (struct instance *)(uintptr_t)inst;
    *len = s->settings_len;
    return s->settings;
}

/* 1 when the last close left the instance's settings all zero before freeing it, -1 before any close. */
int busbar_secret_c_last_close_wiped(void) {
    return last_close_wiped;
}
#endif

/* The one exported symbol. */
PLUGIN_EXPORT const bb_mech_Door *busbar_plugin_door(void);
PLUGIN_EXPORT const bb_mech_Door *busbar_plugin_door(void) {
    return &DOOR;
}
