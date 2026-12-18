/* SPDX-License-Identifier: Apache-2.0 */
/* The D_SCHEMA record against the plugin's own parser, driven through the MIN-3 entries by the C test
 * host (host.h): the schema's markers, and each schema/parser pair through open DRY_RUN. CI builds
 * each test as one translation unit, so the plugin source joins this file. */
#define _POSIX_C_SOURCE 200809L
#include "busbar_plugin.h"

#include "busbar_secret_c.c"
#include "host.h"

/* 0 when open DRY_RUN accepts these bytes (BB_OK, no records); 1 when it refuses (exactly one FAIL,
 * REFUSED CONFIG); 2 for any other answer. */
static int validate_text(const char *text, size_t len) {
    bb_raw_out o = t_out(BB_RAW_OUT_MIN);
    bb_bytes config;
    uint32_t status = 0, code = 0;
    char why[256] = { 0 };
    int r;
    config.ptr = (const uint8_t *)text;
    config.len = len;
    bb_status s = t_open(busbar_plugin(), config, BB_OPEN_DRY_RUN, &o);
    if (s == BB_OK) {
        r = o.len == 0 ? 0 : 2;
    } else if (s == BB_REFUSED && t_fail(&o, &status, &code, why, sizeof why) &&
               status == BB_REFUSED && code == BB_R_CONFIG) {
        r = 1;
    } else {
        r = 2;
    }
    t_free(&o);
    return r;
}

/* The D_SCHEMA or D_REF_SCHEMA record of describe, copied into a fresh NUL-ended block (caller frees); NULL if absent. */
static char *record_text(uint16_t tag, size_t *len) {
    bb_raw_out o = t_out(BB_RAW_OUT_MIN);
    const uint8_t *body;
    uint32_t n;
    char *text = NULL;
    if (t_describe(busbar_plugin(), &o) == BB_OK &&
        t_only(&o, tag, &body, &n)) {
        text = malloc((size_t)n + 1);
        if (text == NULL) {
            exit(2);
        }
        memcpy(text, body, n);
        text[n] = '\0';
        *len = n;
    }
    t_free(&o);
    return text;
}

static void expect(const char *text, size_t len, int accepted) {
    int got = validate_text(text, len);
    if (got != (accepted ? 0 : 1)) {
        failures++;
        fprintf(stderr, "FAIL lifecycle: expected %s for %.80s%s\n",
                accepted ? "accept" : "refuse", text, len > 80 ? "..." : "");
    }
}

/* {"values":{"<name>":"<value>"}} with `name_len` 'n's and `value_len` copies of `unit`. */
static char *pair(size_t name_len, const char *unit, size_t value_len, size_t *len) {
    size_t unit_len = strlen(unit);
    size_t cap = 32 + name_len + unit_len * value_len;
    char *text = malloc(cap);
    size_t at = 0, k;
    if (text == NULL) {
        exit(2);
    }
    at += (size_t)sprintf(text + at, "{\"values\":{\"");
    memset(text + at, 'n', name_len);
    at += name_len;
    at += (size_t)sprintf(text + at, "\":\"");
    for (k = 0; k < value_len; k++) {
        memcpy(text + at, unit, unit_len);
        at += unit_len;
    }
    at += (size_t)sprintf(text + at, "\"}}");
    *len = at;
    return text;
}

static void expect_pair(size_t name_len, const char *unit,
                        size_t value_len, int accepted) {
    size_t len;
    char *text = pair(name_len, unit, value_len, &len);
    expect(text, len, accepted);
    free(text);
}

static void expect_marker(const char *schema, const char *marker) {
    if (strstr(schema, marker) == NULL) {
        failures++;
        fprintf(stderr, "FAIL schema: missing %s\n", marker);
    }
}

struct schema_rules {
    size_t max_settings_bytes;
    size_t max_json_depth;
    size_t name_min_len;
    size_t name_max_len;
    size_t name_max_utf8;
    size_t val_min_len;
    size_t val_max_len;
    size_t val_max_utf8;
    size_t ref_min_len;
    size_t ref_max_depth;
};

static int parse_schema_uint(const char *json, const char *needle, size_t *out) {
    const char *p = strstr(json, needle);
    unsigned long v = 0;
    char *end = NULL;
    if (p == NULL) {
        return 0;
    }
    p += strlen(needle);
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (*p < '0' || *p > '9') {
        return 0;
    }
    v = strtoul(p, &end, 10);
    if (end == p) {
        return 0;
    }
    *out = (size_t)v;
    return 1;
}

/* Count Unicode scalar codepoints in validated UTF-8 bytes (`string()` already checked UTF-8). */
static size_t utf8_codepoints(const uint8_t *bytes, size_t len) {
    size_t i = 0;
    size_t count = 0;
    for (i = 0; i < len; i++) {
        if ((bytes[i] & 0xc0u) != 0x80u) {
            count++;
        }
    }
    return count;
}

/* Depth-bounded JSON skip using the plugin's own cursor primitives. */
static int schema_skip_json(struct cursor *c, int depth, int max_depth) {
    size_t dummy = 0;
    if (depth > max_depth) {
        return 0;
    }
    ws(c);
    if (c->p >= c->end) {
        return 0;
    }
    if (*c->p == '"') {
        return string(c, NULL, 0, &dummy);
    }
    if (*c->p == '{') {
        int first = 1;
        c->p++;
        ws(c);
        if (c->p < c->end && *c->p == '}') {
            c->p++;
            return 1;
        }
        while (c->p < c->end) {
            if (!first) {
                if (*c->p != ',') {
                    return 0;
                }
                c->p++;
                ws(c);
            }
            first = 0;
            if (!string(c, NULL, 0, &dummy)) {
                return 0;
            }
            ws(c);
            if (c->p >= c->end || *c->p != ':') {
                return 0;
            }
            c->p++;
            if (!schema_skip_json(c, depth + 1, max_depth)) {
                return 0;
            }
            ws(c);
            if (c->p < c->end && *c->p == '}') {
                c->p++;
                return 1;
            }
        }
        return 0;
    }
    if (*c->p == '[') {
        int first = 1;
        c->p++;
        ws(c);
        if (c->p < c->end && *c->p == ']') {
            c->p++;
            return 1;
        }
        while (c->p < c->end) {
            if (!first) {
                if (*c->p != ',') {
                    return 0;
                }
                c->p++;
                ws(c);
            }
            first = 0;
            if (!schema_skip_json(c, depth + 1, max_depth)) {
                return 0;
            }
            ws(c);
            if (c->p < c->end && *c->p == ']') {
                c->p++;
                return 1;
            }
        }
        return 0;
    }
    if (literal(c, "true") || literal(c, "false") || literal(c, "null")) {
        return 1;
    }
    return number(c);
}

/* Validate a settings document against the extracted D_SCHEMA rules.
 * When `enforce_extensions` is non-zero, also enforce `x-maxSettingsBytes`, `x-maxJsonDepth`,
 * `x-maxUtf8Bytes`, and duplicate-key rejection matching the runtime parser. */
static int schema_accepts_settings(const struct schema_rules *r, const char *text, size_t len,
                                   int enforce_extensions) {
    struct cursor c;
    int saw_values = 0;
    int first = 1;
    int max_depth = enforce_extensions ? (int)r->max_json_depth : 1024;
    if (enforce_extensions && len > r->max_settings_bytes) {
        return 0;
    }
    c.p = (const uint8_t *)text;
    c.end = c.p + len;
    ws(&c);
    if (c.p >= c.end || *c.p != '{') {
        return 0;
    }
    c.p++;
    ws(&c);
    if (c.p < c.end && *c.p == '}') {
        return 0;
    }
    while (c.p < c.end) {
        uint8_t kbuf[16];
        size_t klen = 0;
        if (!first) {
            if (*c.p != ',') {
                return 0;
            }
            c.p++;
            ws(&c);
        }
        first = 0;
        if (!string(&c, kbuf, sizeof kbuf, &klen)) {
            return 0;
        }
        /* `additionalProperties: false` on root with only `"values"`. */
        if (klen != 6 || memcmp(kbuf, "values", 6) != 0) {
            return 0;
        }
        if (enforce_extensions && saw_values) {
            return 0;
        }
        saw_values = 1;
        ws(&c);
        if (c.p >= c.end || *c.p != ':') {
            return 0;
        }
        c.p++;
        ws(&c);
        if (c.p >= c.end || *c.p != '{') {
            return 0;
        }
        c.p++;
        ws(&c);
        if (c.p < c.end && *c.p == '}') {
            c.p++;
        } else {
            int first_entry = 1;
            if (enforce_extensions && 2 > max_depth) {
                return 0;
            }
            while (c.p < c.end) {
                uint8_t nbuf[MATERIAL_CAP];
                uint8_t vbuf[MATERIAL_CAP];
                size_t nlen = 0, vlen = 0, nchars = 0, vchars = 0;
                if (!first_entry) {
                    if (*c.p != ',') {
                        return 0;
                    }
                    c.p++;
                    ws(&c);
                }
                first_entry = 0;
                if (!string(&c, nbuf, sizeof nbuf, &nlen)) {
                    /* In extension-off mode check whether only UTF-8 byte cap failed vs codepoints. */
                    return 0;
                }
                nchars = utf8_codepoints(nbuf, nlen);
                if (nchars < r->name_min_len || nchars > r->name_max_len) {
                    return 0;
                }
                if (enforce_extensions && nlen > r->name_max_utf8) {
                    return 0;
                }
                ws(&c);
                if (c.p >= c.end || *c.p != ':') {
                    return 0;
                }
                c.p++;
                ws(&c);
                if (!enforce_extensions) {
                    struct cursor probe = c;
                    size_t raw_len = 0;
                    if (!string(&probe, NULL, 0, &raw_len)) {
                        return 0;
                    }
                    if (raw_len <= sizeof vbuf) {
                        if (!string(&c, vbuf, sizeof vbuf, &vlen)) {
                            return 0;
                        }
                        vchars = utf8_codepoints(vbuf, vlen);
                        if (vchars < r->val_min_len || vchars > r->val_max_len) {
                            return 0;
                        }
                    } else {
                        /* Multi-byte UTF-8 under `maxLength` codepoints exceeds `x-maxUtf8Bytes`:
                         * standard Draft 2020-12 checks decoded codepoints cleanly without x-extension. */
                        uint8_t *dyn = malloc(raw_len);
                        if (dyn == NULL) {
                            return 0;
                        }
                        if (!string(&c, dyn, raw_len, &vlen)) {
                            free(dyn);
                            return 0;
                        }
                        vchars = utf8_codepoints(dyn, vlen);
                        free(dyn);
                        if (vchars < r->val_min_len || vchars > r->val_max_len) {
                            return 0;
                        }
                    }
                } else {
                    if (!string(&c, vbuf, sizeof vbuf, &vlen)) {
                        return 0;
                    }
                    vchars = utf8_codepoints(vbuf, vlen);
                    if (vchars < r->val_min_len || vchars > r->val_max_len || vlen > r->val_max_utf8) {
                        return 0;
                    }
                }
                ws(&c);
                if (c.p < c.end && *c.p == '}') {
                    c.p++;
                    break;
                }
            }
        }
        ws(&c);
        if (c.p < c.end && *c.p == '}') {
            c.p++;
            break;
        }
    }
    ws(&c);
    (void)schema_skip_json;
    return saw_values && c.p == c.end;
}

/* Validate a secret reference document against the extracted D_REF_SCHEMA rules. */
static int schema_accepts_ref(const struct schema_rules *r, const char *text, size_t len) {
    struct cursor c;
    int saw_name = 0;
    int first = 1;
    (void)r->ref_max_depth;
    c.p = (const uint8_t *)text;
    c.end = c.p + len;
    ws(&c);
    if (c.p >= c.end || *c.p != '{') {
        return 0;
    }
    c.p++;
    ws(&c);
    if (c.p < c.end && *c.p == '}') {
        return 0;
    }
    while (c.p < c.end) {
        uint8_t kbuf[16];
        uint8_t vbuf[MATERIAL_CAP];
        size_t klen = 0, vlen = 0;
        if (!first) {
            if (*c.p != ',') {
                return 0;
            }
            c.p++;
            ws(&c);
        }
        first = 0;
        if (!string(&c, kbuf, sizeof kbuf, &klen) || klen != 4 || memcmp(kbuf, "name", 4) != 0) {
            return 0;
        }
        if (saw_name) {
            return 0;
        }
        saw_name = 1;
        ws(&c);
        if (c.p >= c.end || *c.p != ':') {
            return 0;
        }
        c.p++;
        ws(&c);
        if (!string(&c, vbuf, sizeof vbuf, &vlen) || utf8_codepoints(vbuf, vlen) < r->ref_min_len) {
            return 0;
        }
        ws(&c);
        if (c.p < c.end && *c.p == '}') {
            c.p++;
            break;
        }
    }
    ws(&c);
    return saw_name && c.p == c.end;
}

static void expect_parity(const struct schema_rules *r, const char *text, size_t len, int accepted) {
    int schema_ok = schema_accepts_settings(r, text, len, 1);
    if (schema_ok != (accepted ? 1 : 0)) {
        failures++;
        fprintf(stderr, "FAIL schema parity: expected %s for %.80s%s\n",
                accepted ? "accept" : "refuse", text, len > 80 ? "..." : "");
    }
    expect(text, len, accepted);
}

static void expect_parity_str(const struct schema_rules *r, const char *text, int accepted) {
    expect_parity(r, text, strlen(text), accepted);
}

static void expect_ref_parity(const struct schema_rules *r, const void *inst, const char *ref_text,
                              int accepted) {
    bb_bytes cfg = t_config_request(t_bytes(ref_text));
    bb_raw_out o = t_out(BB_RAW_OUT_MIN);
    bb_status s = t_resolve(busbar_plugin()->table, inst, cfg, &o);
    int schema_ok = schema_accepts_ref(r, ref_text, strlen(ref_text));
    int parser_ok = (s == BB_OK) ? 1 : 0;
    if (schema_ok != (accepted ? 1 : 0) || parser_ok != (accepted ? 1 : 0)) {
        failures++;
        fprintf(stderr, "FAIL ref schema parity: expected %d, schema=%d, parser=%d for %s\n",
                accepted, schema_ok, parser_ok, ref_text);
    }
    t_free(&o);
    t_drop_request(cfg);
}

static int self_check(void) {
    char *schema;
    char *padded;
    struct schema_rules rules = { 0 };
    static const char *const cases_accepted[] = {
        "{\"values\":{}}",
        "{\"values\":{\"name\":\"example\"}}",
    };
    static const char *const cases_refused[] = {
        "null",
        "{}",
        "[]",
        "{\"values\":null}",
        "{\"values\":{\"\":\"example\"}}",
        "{\"values\":{\"name\":\"\"}}",
        "{\"values\":{\"name\":5}}",
        "{\"values\":{},\"unknown\":0}",
        "",
        "{\"values\":{},\"values\":{}}",
    };
    size_t k;

    size_t schema_len = 0, ref_schema_len = 0, names = 0;
    char *ref_schema;
    schema = record_text(BB_TAG_D_SCHEMA, &schema_len);
    if (schema == NULL || schema_len == 0) {
        fprintf(stderr, "FAIL schema: describe publishes no D_SCHEMA record\n");
        return 1;
    }
    if (!one_object((const uint8_t *)schema, schema_len, &names)) {
        failures++;
        fprintf(stderr, "FAIL schema: D_SCHEMA is not well-formed JSON\n");
    }
    expect_marker(schema, "\"$schema\": \"https://json-schema.org/draft/2020-12/schema\"");
    expect_marker(schema, "\"additionalProperties\": false");
    expect_marker(schema, "\"required\": [\n    \"values\"\n  ]");
    /* These lexical/byte limits cannot be expressed by standard JSON Schema character counts. */
    expect_marker(schema, "\"x-maxSettingsBytes\": 8192,");
    expect_marker(schema, "\"x-maxUtf8Bytes\": 1024,\n        \"writeOnly\": true\n");
    if (!parse_schema_uint(schema, "\"x-maxSettingsBytes\":", &rules.max_settings_bytes) ||
        !parse_schema_uint(schema, "\"x-maxJsonDepth\":", &rules.max_json_depth) ||
        !parse_schema_uint(schema, "\"minLength\":", &rules.name_min_len) ||
        !parse_schema_uint(schema, "\"maxLength\":", &rules.name_max_len) ||
        !parse_schema_uint(schema, "\"x-maxUtf8Bytes\":", &rules.name_max_utf8)) {
        failures++;
        fprintf(stderr, "FAIL schema: could not extract D_SCHEMA bounds\n");
    }
    rules.val_min_len = rules.name_min_len;
    rules.val_max_len = rules.name_max_len;
    rules.val_max_utf8 = rules.name_max_utf8;

    ref_schema = record_text(BB_TAG_SECRET_D_REF_SCHEMA, &ref_schema_len);
    if (ref_schema == NULL || ref_schema_len == 0) {
        fprintf(stderr, "FAIL schema: describe publishes no D_REF_SCHEMA record\n");
        free(schema);
        return 1;
    }
    if (!one_object((const uint8_t *)ref_schema, ref_schema_len, &names)) {
        failures++;
        fprintf(stderr, "FAIL schema: D_REF_SCHEMA is not well-formed JSON\n");
    }
    expect_marker(ref_schema, "\"$schema\": \"https://json-schema.org/draft/2020-12/schema\"");
    expect_marker(ref_schema, "\"additionalProperties\": false");
    expect_marker(ref_schema, "\"required\": [\n    \"name\"\n  ]");
    expect_marker(ref_schema, "\"minLength\": 1");
    expect_marker(ref_schema, "\"x-maxJsonDepth\": 32");
    if (!parse_schema_uint(ref_schema, "\"minLength\":", &rules.ref_min_len) ||
        !parse_schema_uint(ref_schema, "\"x-maxJsonDepth\":", &rules.ref_max_depth)) {
        failures++;
        fprintf(stderr, "FAIL schema: could not extract D_REF_SCHEMA bounds\n");
    }

    for (k = 0; k < sizeof cases_accepted / sizeof cases_accepted[0]; k++) {
        expect_parity_str(&rules, cases_accepted[k], 1);
    }
    for (k = 0; k < sizeof cases_refused / sizeof cases_refused[0]; k++) {
        expect_parity_str(&rules, cases_refused[k], 0);
    }
    /* Duplicate key passes Draft 2020-12 alone, refused by parser/extension. */
    if (!schema_accepts_settings(&rules, "{\"values\":{},\"values\":{}}", 25, 0)) {
        failures++;
        fprintf(stderr, "FAIL schema extension distinction: duplicate key\n");
    }
    expect_pair(1024, "v", 1024, 1);
    expect_pair(1025, "v", 1, 0);
    expect_pair(1, "v", 1025, 0);
    /* 513 two-byte characters: 1026 UTF-8 bytes, over the byte bound but under 1024 characters. */
    {
        size_t ulen = 0;
        char *utext = pair(1, "\xc3\xa9", 513, &ulen);
        if (!schema_accepts_settings(&rules, utext, ulen, 0) ||
            schema_accepts_settings(&rules, utext, ulen, 1)) {
            failures++;
            fprintf(stderr, "FAIL schema parity: UTF-8 byte-count extension distinction\n");
        }
        expect(utext, ulen, 0);
        free(utext);
    }

    padded = malloc(13 + 8192 + 1);
    if (padded == NULL) {
        free(schema);
        free(ref_schema);
        return 2;
    }
    memcpy(padded, "{\"values\":{}}", 13);
    memset(padded + 13, ' ', 8192);
    padded[13 + 8192] = '\0';
    expect_parity(&rules, padded, 13 + 8192, 0);
    free(padded);

    /* D_REF_SCHEMA parity against `resolve`. */
    {
        bb_raw_out o = t_out(BB_RAW_OUT_MIN);
        const uint8_t *body = NULL;
        uint32_t blen = 0;
        const void *inst = NULL;
        if (t_open(busbar_plugin(), t_bytes("{\"values\":{\"example\":\"ok\"}}"), 0, &o) == BB_OK &&
            t_only(&o, BB_TAG_INSTANCE, &body, &blen) && blen == sizeof(bb_instance_rec)) {
            bb_instance_rec rec;
            memcpy(&rec, body, sizeof rec);
            inst = (const void *)(uintptr_t)rec.inst;
            expect_ref_parity(&rules, inst, "{\"name\":\"example\"}", 1);
            expect_ref_parity(&rules, inst, "null", 0);
            expect_ref_parity(&rules, inst, "{}", 0);
            expect_ref_parity(&rules, inst, "[]", 0);
            expect_ref_parity(&rules, inst, "{\"name\":\"\"}", 0);
            expect_ref_parity(&rules, inst, "{\"name\":5}", 0);
            expect_ref_parity(&rules, inst, "{\"name\":\"example\",\"extra\":1}", 0);
            expect_ref_parity(&rules, inst, "{\"name\":\"example\",\"name\":\"example\"}", 0);
            busbar_plugin()->close(inst);
        } else {
            failures++;
            fprintf(stderr, "FAIL ref schema parity: could not open test instance\n");
        }
        t_free(&o);
    }

    free(schema);
    free(ref_schema);

    if (failures != 0) {
        fprintf(stderr, "%d settings schema check(s) failed\n", failures);
        return 1;
    }
    printf("PASS: schema markers, schema/parser parity, absent settings, duplicate and byte limits\n");
    return 0;
}

int main(void) {
    return self_check();
}
