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

/* Repeat the name and value units independently to exercise character and byte limits. */
static char *pair(const char *name, size_t names, const char *value, size_t values, size_t *len) {
    size_t n = strlen(name), v = strlen(value);
    char *text = malloc(32 + n * names + v * values);
    size_t at = 0, k;
    if (text == NULL) {
        exit(2);
    }
    at += (size_t)sprintf(text + at, "{\"values\":{\"");
    for (k = 0; k < names; k++) {
        memcpy(text + at, name, n);
        at += n;
    }
    at += (size_t)sprintf(text + at, "\":\"");
    for (k = 0; k < values; k++) {
        memcpy(text + at, value, v);
        at += v;
    }
    at += (size_t)sprintf(text + at, "\"}}");
    *len = at;
    return text;
}

static void expect_marker(const char *schema, const char *marker) {
    if (strstr(schema, marker) == NULL) {
        failures++;
        fprintf(stderr, "FAIL schema: missing %s\n", marker);
    }
}

struct string_rules {
    size_t min_len;
    size_t max_len;
    size_t max_utf8;
};

struct schema_rules {
    size_t max_settings_bytes;
    size_t max_json_depth;
    struct string_rules name;
    struct string_rules val;
    size_t ref_min_len;
    size_t ref_max_depth;
};

static int parse_schema_uint(const char *json, const char *limit, const char *needle, size_t *out) {
    const char *p = strstr(json, needle);
    unsigned long v = 0;
    char *end = NULL;
    if (p == NULL || p >= limit) {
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

/* Restrict each search to its own subschema, even if a bound is missing. */
static int parse_string_rules(const char *schema, const char *marker, struct string_rules *rules) {
    const char *start = strstr(schema, marker);
    const char *limit;
    struct cursor c;
    if (start == NULL) {
        return 0;
    }
    start += strlen(marker) - 1; /* opening brace */
    c.p = (const uint8_t *)start;
    c.end = c.p + strlen(start);
    if (!schema_skip_json(&c, 0, DEPTH_CAP)) {
        return 0;
    }
    limit = (const char *)c.p;
    return parse_schema_uint(start, limit, "\"minLength\":", &rules->min_len) &&
           parse_schema_uint(start, limit, "\"maxLength\":", &rules->max_len) &&
           parse_schema_uint(start, limit, "\"x-maxUtf8Bytes\":", &rules->max_utf8);
}

static int schema_string(struct cursor *c, const struct string_rules *r, int extensions,
                         uint8_t *buf, size_t cap, size_t *len) {
    size_t chars;
    if (!string(c, buf, cap, len)) {
        return 0;
    }
    chars = utf8_codepoints(buf, *len);
    return chars >= r->min_len && chars <= r->max_len && (!extensions || *len <= r->max_utf8);
}

/* Decoding never expands JSON bytes. Keep prior names packed at the start of the buffer
 * and reuse the space after them for each value. Lengths preserve embedded NULs. */
static int schema_values(struct cursor *c, const struct schema_rules *r, int extensions) {
    size_t cap = (size_t)(c->end - c->p);
    size_t used = 0, count = 0;
    uint8_t *buf;
    size_t *ends;
    int ok = 0;
    if (!literal(c, "{")) {
        return 0;
    }
    ws(c);
    if (literal(c, "}")) {
        return 1;
    }
    buf = malloc(cap);
    /* Even a pair of empty strings needs five bytes plus its separator. */
    ends = extensions ? calloc(cap / 6 + 1, sizeof *ends) : NULL;
    if (buf == NULL || (extensions && ends == NULL)) {
        exit(2);
    }
    for (;;) {
        size_t nlen, vlen;
        if (!schema_string(c, &r->name, extensions, buf + used, cap - used, &nlen)) {
            break;
        }
        if (extensions) {
            size_t start = 0, i;
            for (i = 0; i < count; i++) {
                if (ends[i] - start == nlen && memcmp(buf + start, buf + used, nlen) == 0) {
                    goto done;
                }
                start = ends[i];
            }
            used += nlen;
            ends[count++] = used;
        }
        ws(c);
        if (!literal(c, ":")) {
            break;
        }
        ws(c);
        if (!schema_string(c, &r->val, extensions, buf + used, cap - used, &vlen)) {
            break;
        }
        ws(c);
        if (literal(c, "}")) {
            ok = 1;
            break;
        }
        if (!literal(c, ",")) {
            break;
        }
        ws(c);
    }
done:
    free(ends);
    free(buf);
    return ok;
}

/* Only the extension-aware check enforces byte, depth and duplicate-key limits. */
static int schema_accepts_settings(const struct schema_rules *r, const char *text, size_t len,
                                   int enforce_extensions) {
    struct cursor c = { (const uint8_t *)text, (const uint8_t *)text + len };
    if (enforce_extensions && (len > r->max_settings_bytes || r->max_json_depth < 2)) {
        return 0;
    }
    ws(&c);
    if (!literal(&c, "{")) {
        return 0;
    }
    for (;;) {
        uint8_t key[6];
        size_t n;
        ws(&c);
        if (!string(&c, key, sizeof key, &n) || n != sizeof key || memcmp(key, "values", n) != 0) {
            return 0;
        }
        ws(&c);
        if (!literal(&c, ":")) {
            return 0;
        }
        ws(&c);
        if (!schema_values(&c, r, enforce_extensions)) {
            return 0;
        }
        ws(&c);
        if (literal(&c, "}")) {
            ws(&c);
            return c.p == c.end;
        }
        if (enforce_extensions || !literal(&c, ",")) {
            return 0;
        }
    }
}

/* A reference has exactly one name, with no schema maximum on its decoded length. */
static int schema_accepts_ref(const struct schema_rules *r, const char *text, size_t len) {
    struct cursor c = { (const uint8_t *)text, (const uint8_t *)text + len };
    uint8_t key[4], *name;
    size_t n;
    int ok;
    ws(&c);
    if (r->ref_max_depth < 1 || !literal(&c, "{")) {
        return 0;
    }
    ws(&c);
    if (!string(&c, key, sizeof key, &n) || n != sizeof key || memcmp(key, "name", n) != 0) {
        return 0;
    }
    ws(&c);
    if (!literal(&c, ":")) {
        return 0;
    }
    ws(&c);
    name = malloc(len);
    if (name == NULL) {
        exit(2);
    }
    ok = string(&c, name, len, &n) && utf8_codepoints(name, n) >= r->ref_min_len;
    free(name);
    ws(&c);
    if (!ok || !literal(&c, "}")) {
        return 0;
    }
    ws(&c);
    return c.p == c.end;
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

static void expect_pair(const struct schema_rules *r, const char *name, size_t names,
                        const char *value, size_t values, int standard, int accepted) {
    size_t len;
    char *text = pair(name, names, value, values, &len);
    CHECK(schema_accepts_settings(r, text, len, 0) == standard,
          "standard schema bounds for %zu name and %zu value characters", names, values);
    expect_parity(r, text, len, accepted);
    free(text);
}

enum ref_result { REF_FOUND, REF_ABSENT, REF_INVALID };

static void expect_ref_parity(const struct schema_rules *r, const void *inst, const char *ref_text,
                              enum ref_result expected) {
    bb_bytes cfg = t_config_request(t_bytes(ref_text));
    bb_raw_out o = t_out(BB_RAW_OUT_MIN);
    bb_status s = t_resolve(busbar_plugin()->table, inst, cfg, &o);
    uint32_t status = 0, code = 0;
    char why[256] = { 0 };
    int schema_ok = schema_accepts_ref(r, ref_text, strlen(ref_text));
    int matches = s == BB_OK;
    if (expected != REF_FOUND) {
        uint32_t want = expected == REF_ABSENT ? BB_R_NOT_FOUND : BB_R_INVALID;
        matches = s == BB_REFUSED && t_fail(&o, &status, &code, why, sizeof why) &&
                  status == BB_REFUSED && code == want;
    }
    CHECK(schema_ok == (expected != REF_INVALID) && matches,
          "ref schema parity: expected %d, schema=%d, status=%u, code=%u for %.80s",
          expected, schema_ok, s, code, ref_text);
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
        "{\"values\":{\"a\\u0000b\":\"one\",\"a\\u0000c\":\"two\"}}",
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
        "{\"values\":{}",
        "{\"values\":{\"name\":\"example\"",
        "{\"values\":{\"name\":\"example\"}",
    };
    static const char *const duplicates[] = {
        "{\"values\":{},\"values\":{}}",
        "{\"values\":{\"db\":\"one\",\"db\":\"two\"}}",
        "{\"values\":{\"db\":\"one\",\"api\":\"two\",\"d\\u0062\":\"three\"}}",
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
    expect_marker(schema, "\"x-maxJsonDepth\": 32,");
    expect_marker(schema, "\"x-maxUtf8Bytes\": 1024,\n        \"writeOnly\": true\n");
    if (!parse_schema_uint(schema, schema + schema_len, "\"x-maxSettingsBytes\":", &rules.max_settings_bytes) ||
        !parse_schema_uint(schema, schema + schema_len, "\"x-maxJsonDepth\":", &rules.max_json_depth) ||
        !parse_string_rules(schema, "\"propertyNames\": {", &rules.name) ||
        !parse_string_rules(schema, "\"additionalProperties\": {", &rules.val)) {
        failures++;
        fprintf(stderr, "FAIL schema: could not extract D_SCHEMA bounds\n");
    } else {
        CHECK(rules.max_json_depth == DEPTH_CAP,
              "D_SCHEMA x-maxJsonDepth (%zu) must match DEPTH_CAP (%u)",
              rules.max_json_depth, (unsigned)DEPTH_CAP);
    }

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
    if (!parse_schema_uint(ref_schema, ref_schema + ref_schema_len, "\"minLength\":", &rules.ref_min_len) ||
        !parse_schema_uint(ref_schema, ref_schema + ref_schema_len, "\"x-maxJsonDepth\":", &rules.ref_max_depth)) {
        failures++;
        fprintf(stderr, "FAIL schema: could not extract D_REF_SCHEMA bounds\n");
    } else {
        CHECK(rules.ref_max_depth == DEPTH_CAP,
              "D_REF_SCHEMA x-maxJsonDepth (%zu) must match DEPTH_CAP (%u)",
              rules.ref_max_depth, (unsigned)DEPTH_CAP);
    }

    for (k = 0; k < sizeof cases_accepted / sizeof cases_accepted[0]; k++) {
        expect_parity_str(&rules, cases_accepted[k], 1);
    }
    for (k = 0; k < sizeof cases_refused / sizeof cases_refused[0]; k++) {
        expect_parity_str(&rules, cases_refused[k], 0);
    }
    for (k = 0; k < sizeof duplicates / sizeof duplicates[0]; k++) {
        const char *text = duplicates[k];
        CHECK(schema_accepts_settings(&rules, text, strlen(text), 0), "standard schema: %s", text);
        expect_parity_str(&rules, text, 0);
    }
    expect_pair(&rules, "n", 1, "v", 1, 1, 1);
    expect_pair(&rules, "n", 1024, "v", 1024, 1, 1);
    expect_pair(&rules, "n", 1025, "v", 1, 0, 0);
    expect_pair(&rules, "n", 1, "v", 1025, 0, 0);
    /* 513 two-byte characters exceed the byte bound alone. */
    expect_pair(&rules, "\xc3\xa9", 513, "v", 1, 1, 0);
    expect_pair(&rules, "n", 1, "\xc3\xa9", 513, 1, 0);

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
            char long_ref[sizeof "{\"name\":\"\"}" + 1025] = "{\"name\":\"";
            size_t start = strlen(long_ref);
            memcpy(&rec, body, sizeof rec);
            inst = (const void *)(uintptr_t)rec.inst;
            expect_ref_parity(&rules, inst, "{\"name\":\"example\"}", REF_FOUND);
            expect_ref_parity(&rules, inst, "{\"name\":\"absent\"}", REF_ABSENT);
            memset(long_ref + start, 'n', 1025);
            strcpy(long_ref + start + 1025, "\"}");
            expect_ref_parity(&rules, inst, long_ref, REF_ABSENT);
            expect_ref_parity(&rules, inst, "{\"name\":\"example\"", REF_INVALID);
            expect_ref_parity(&rules, inst, "null", REF_INVALID);
            expect_ref_parity(&rules, inst, "{}", REF_INVALID);
            expect_ref_parity(&rules, inst, "[]", REF_INVALID);
            expect_ref_parity(&rules, inst, "{\"name\":\"\"}", REF_INVALID);
            expect_ref_parity(&rules, inst, "{\"name\":5}", REF_INVALID);
            expect_ref_parity(&rules, inst, "{\"name\":\"example\",\"extra\":1}", REF_INVALID);
            expect_ref_parity(&rules, inst, "{\"name\":\"example\",\"name\":\"example\"}", REF_INVALID);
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
