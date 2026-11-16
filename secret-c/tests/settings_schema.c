/* SPDX-License-Identifier: Apache-2.0 */
/* A focused schema/open probe, driven through the MIN-3 entries by the C test host (host.h). CI builds
 * each test as one translation unit, so the plugin source joins this file. With no arguments it runs
 * every schema/parser pair itself; `--schema` prints the D_SCHEMA record and `--validate <settings>`
 * runs open DRY_RUN (the old `validate`): both keep the single-shot probe modes. */
#define _POSIX_C_SOURCE 200809L
#include "busbar_plugin.h"

#include "busbar_secret_c.c"
#include "host.h"

/* 0 when open DRY_RUN accepts these bytes (BB_OK, no records); 1 when it refuses (exactly one FAIL,
 * REFUSED CONFIG); 2 for any other answer. */
static int validate_text(const char *text, size_t len) {
    bb_raw_out o = t_out(64);
    bb_bytes config;
    uint32_t status = 0, code = 0;
    char why[256];
    int r;
    config.ptr = (const uint8_t *)text;
    config.len = len;
    bb_status s = busbar_plugin()->open(t_host(), config, BB_OPEN_DRY_RUN, &o);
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

/* The D_SCHEMA record of describe, copied into a fresh NUL-ended block (caller frees); NULL if absent. */
static char *schema_text(size_t *len) {
    bb_raw_out o = t_out(64);
    const uint8_t *body;
    uint32_t n;
    char *text = NULL;
    if (busbar_plugin()->describe(t_host(), &o) == BB_OK &&
        t_only(&o, BB_TAG_D_SCHEMA, &body, &n)) {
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

static void expect_str(const char *text, int accepted) {
    expect(text, strlen(text), accepted);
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

static int self_check(void) {
    char *schema;
    char *padded;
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

    size_t schema_len = 0;
    schema = schema_text(&schema_len);
    if (schema == NULL || schema_len == 0) {
        fprintf(stderr, "FAIL schema: describe publishes no D_SCHEMA record\n");
        return 1;
    }
    expect_marker(schema, "\"$schema\": \"https://json-schema.org/draft/2020-12/schema\"");
    expect_marker(schema, "\"additionalProperties\": false");
    expect_marker(schema, "\"required\": [\n    \"values\"\n  ]");
    /* These lexical/byte limits cannot be expressed by standard JSON Schema character counts. */
    expect_marker(schema, "\"x-maxSettingsBytes\": 8192,");
    expect_marker(schema, "\"x-maxUtf8Bytes\": 1024,\n        \"writeOnly\": true\n");
    free(schema);

    for (k = 0; k < sizeof cases_accepted / sizeof cases_accepted[0]; k++) {
        expect_str(cases_accepted[k], 1);
    }
    for (k = 0; k < sizeof cases_refused / sizeof cases_refused[0]; k++) {
        expect_str(cases_refused[k], 0);
    }
    expect_pair(1024, "v", 1024, 1);
    expect_pair(1025, "v", 1, 0);
    expect_pair(1, "v", 1025, 0);
    /* 513 two-byte characters: 1026 UTF-8 bytes, over the byte bound but under 1024 characters. */
    expect_pair(1, "\xc3\xa9", 513, 0);

    padded = malloc(13 + 8192 + 1);
    if (padded == NULL) {
        return 2;
    }
    memcpy(padded, "{\"values\":{}}", 13);
    memset(padded + 13, ' ', 8192);
    padded[13 + 8192] = '\0';
    expect(padded, 13 + 8192, 0);
    free(padded);

    if (failures != 0) {
        fprintf(stderr, "%d settings schema check(s) failed\n", failures);
        return 1;
    }
    printf("PASS: schema markers, schema/parser pairs, absent settings, duplicate and byte limits\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 1) {
        return self_check();
    }
    if (argc == 2 && strcmp(argv[1], "--schema") == 0) {
        size_t len = 0;
        char *schema = schema_text(&len);
        int r;
        if (schema == NULL || len == 0) {
            return 2;
        }
        r = fwrite(schema, 1, len, stdout) == len ? 0 : 2;
        free(schema);
        return r;
    }
    if (argc == 3 && strcmp(argv[1], "--validate") == 0) {
        return validate_text(argv[2], strlen(argv[2]));
    }
    return 2;
}
