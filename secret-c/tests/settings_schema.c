/* SPDX-License-Identifier: Apache-2.0 */
/* A focused lifecycle/schema probe. CI builds each test as one translation unit, so the plugin
 * source joins this file. With no arguments it runs every schema/parser pair itself; `--schema`
 * and `--validate <settings>` keep the single-shot probe modes. */
#include "busbar_plugin.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "busbar_secret_c.c"

static int validate_text(const bb_mech_Door *door, const char *text, size_t len) {
    bb_mech_ValidateIn in;
    bb_mech_OutHead out;
    unsigned char error[256];
    memset(&in, 0, sizeof in);
    memset(&out, 0, sizeof out);
    in.head.size = sizeof in;
    in.settings.ptr = (const uint8_t *)text;
    in.settings.len = len;
    in.settings.fmt = BB_MECH_BLOB_JSON;
    in.err_buf = error;
    in.err_cap = sizeof error;
    out.size = sizeof out;
    door->ops->validate(NULL, &in, &out);
    return out.outcome == BB_MECH_Outcome_Ready ? 0 : 1;
}

static int failures;

static void expect(const bb_mech_Door *door, const char *text, size_t len, int accepted) {
    int got = validate_text(door, text, len);
    if (got != (accepted ? 0 : 1)) {
        failures++;
        fprintf(stderr, "FAIL lifecycle: expected %s for %.80s%s\n",
                accepted ? "accept" : "refuse", text, len > 80 ? "..." : "");
    }
}

static void expect_str(const bb_mech_Door *door, const char *text, int accepted) {
    expect(door, text, strlen(text), accepted);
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

static void expect_pair(const bb_mech_Door *door, size_t name_len, const char *unit,
                        size_t value_len, int accepted) {
    size_t len;
    char *text = pair(name_len, unit, value_len, &len);
    expect(door, text, len, accepted);
    free(text);
}

static void expect_marker(const char *schema, const char *marker) {
    if (strstr(schema, marker) == NULL) {
        failures++;
        fprintf(stderr, "FAIL schema: missing %s\n", marker);
    }
}

static int self_check(const bb_mech_Door *door) {
    const bb_mech_Blob *blob = &door->statement->settings_schema;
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

    if (blob->fmt != BB_MECH_BLOB_JSON || blob->flags != 0 || blob->ptr == NULL || blob->len == 0) {
        fprintf(stderr, "FAIL schema: the Statement publishes no JSON settings schema\n");
        return 1;
    }
    schema = malloc(blob->len + 1);
    if (schema == NULL) {
        return 2;
    }
    memcpy(schema, blob->ptr, blob->len);
    schema[blob->len] = '\0';
    expect_marker(schema, "\"$schema\": \"https://json-schema.org/draft/2020-12/schema\"");
    expect_marker(schema, "\"additionalProperties\": false");
    expect_marker(schema, "\"required\": [\n    \"values\"\n  ]");
    /* These lexical/byte limits cannot be expressed by standard JSON Schema character counts. */
    expect_marker(schema, "\"x-maxSettingsBytes\": 8192,");
    expect_marker(schema, "\"x-maxUtf8Bytes\": 1024,\n        \"writeOnly\": true\n");
    free(schema);

    for (k = 0; k < sizeof cases_accepted / sizeof cases_accepted[0]; k++) {
        expect_str(door, cases_accepted[k], 1);
    }
    for (k = 0; k < sizeof cases_refused / sizeof cases_refused[0]; k++) {
        expect_str(door, cases_refused[k], 0);
    }
    expect_pair(door, 1024, "v", 1024, 1);
    expect_pair(door, 1025, "v", 1, 0);
    expect_pair(door, 1, "v", 1025, 0);
    /* 513 two-byte characters: 1026 UTF-8 bytes, over the byte bound but under 1024 characters. */
    expect_pair(door, 1, "\xc3\xa9", 513, 0);

    padded = malloc(13 + 8192 + 1);
    if (padded == NULL) {
        return 2;
    }
    memcpy(padded, "{\"values\":{}}", 13);
    memset(padded + 13, ' ', 8192);
    padded[13 + 8192] = '\0';
    expect(door, padded, 13 + 8192, 0);
    free(padded);

    if (failures != 0) {
        fprintf(stderr, "%d settings schema check(s) failed\n", failures);
        return 1;
    }
    printf("PASS: schema markers, schema/parser pairs, absent settings, duplicate and byte limits\n");
    return 0;
}

int main(int argc, char **argv) {
    const bb_mech_Door *door = busbar_plugin_door();
    if (argc == 1) {
        return self_check(door);
    }
    if (argc == 2 && strcmp(argv[1], "--schema") == 0) {
        const bb_mech_Blob *schema = &door->statement->settings_schema;
        if (schema->fmt != BB_MECH_BLOB_JSON || schema->flags != 0 || schema->ptr == NULL ||
            schema->len == 0) {
            return 2;
        }
        return fwrite(schema->ptr, 1, schema->len, stdout) == schema->len ? 0 : 2;
    }
    if (argc == 3 && strcmp(argv[1], "--validate") == 0) {
        return validate_text(door, argv[2], strlen(argv[2]));
    }
    return 2;
}
