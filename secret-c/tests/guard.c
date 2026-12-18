/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2026 Busbar Inc and contributors
 *
 * The parser reads only what it is handed, in a plain build with no sanitizer: every input is placed
 * flush against an unreadable page, once just after its last byte and once just before its first, so a
 * read one byte outside it faults. Its walkers step over text an earlier pass accepted without checking
 * again; this is the test that they never step out.
 *
 * The inputs are the same every run: the suite's shapes cut short at every length, changed and widened
 * at every position (each to one of a fixed set of bytes), and settings generated from a fixed seed
 * whose names and materials are known, in every spelling JSON allows, each then resolved and compared.
 * Both placements must answer alike, and every answer must be what the entry may answer: BB_OK with
 * its records, or exactly one FAIL.
 */
#define _DEFAULT_SOURCE  /* MAP_ANON on glibc */
#define _DARWIN_C_SOURCE /* MAP_ANON on macOS */
#include "busbar_plugin.h"

#include "busbar_secret_c.c"
#include "host.h"
#include <sys/mman.h>
#include <unistd.h>

#define SPAN ((size_t)1 << 16) /* room for the largest input; a multiple of every page size in use */

static uint8_t *arena; /* [unreadable page][SPAN bytes][unreadable page] */
static size_t page;

static void open_arena(void) {
    page = (size_t)sysconf(_SC_PAGESIZE);
    arena = mmap(0, SPAN + 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (arena == MAP_FAILED || SPAN % page != 0 || mprotect(arena, page, PROT_NONE) != 0 ||
        mprotect(arena + page + SPAN, page, PROT_NONE) != 0) {
        fprintf(stderr, "guard: no guarded arena\n");
        exit(2);
    }
}

/* These bytes with the unreadable page just after them (at_end) or just before them. */
static bb_bytes flush(const uint8_t *bytes, size_t len, int at_end) {
    bb_bytes b;
    uint8_t *at = at_end ? arena + page + SPAN - len : arena + page;
    if (len > SPAN) {
        exit(2);
    }
    memset(arena + page, 0xA5, SPAN);
    memcpy(at, bytes, len);
    b.ptr = at;
    b.len = len;
    return b;
}

/* What an entry answered: its status and, for a FAIL, the code and detail; for resolve's VALUE, the
 * material. `bad` when the answer is not one the entry may give. */
struct answer {
    bb_status status;
    uint32_t code;
    int bad;
    size_t len;
    uint8_t bytes[MATERIAL_CAP + 256];
};

static void read_answer(bb_status s, const bb_raw_out *o, uint16_t ok_tag, uint32_t ok_len,
                        struct answer *a, const void **inst) {
    const uint8_t *body;
    uint32_t len;
    uint32_t status = 0;
    memset(a, 0, sizeof *a);
    a->status = s;
    if (s == BB_OK && ok_tag == 0) {
        a->bad = o->len != 0;
    } else if (s == BB_OK) {
        a->bad = t_records(o) != 1 || !t_only(o, ok_tag, &body, &len) || len == 0 ||
                 len > MATERIAL_CAP || (ok_len != 0 && len != ok_len);
        if (!a->bad && inst != 0) {
            bb_instance_rec rec;
            memcpy(&rec, body, sizeof rec);
            *inst = (const void *)(uintptr_t)rec.inst;
        } else if (!a->bad) {
            a->len = len;
            memcpy(a->bytes, body, len);
        }
    } else {
        a->bad = (s != BB_REFUSED && s != BB_FAILED) ||
                 !t_fail(o, &status, &a->code, (char *)a->bytes, sizeof a->bytes) || status != s;
        a->len = strlen((const char *)a->bytes);
    }
}

/* open over these bytes at one placement. A real open that succeeds hands back its instance. */
static void open_at(const uint8_t *text, size_t len, int at_end, uint32_t flags, struct answer *a,
                    const void **inst) {
    bb_raw_out o = t_out(4096);
    bb_status s = t_open(busbar_plugin(), flush(text, len, at_end), flags, &o);
    read_answer(s, &o, flags & BB_OPEN_DRY_RUN ? 0 : BB_TAG_INSTANCE, sizeof(bb_instance_rec), a,
                flags & BB_OPEN_DRY_RUN ? 0 : inst);
    t_free(&o);
}

/* resolve over this reference, sent as the loader sends it (one CONFIG record), at one placement. */
static void resolve_at(const void *inst, const uint8_t *reference, size_t len, int at_end,
                       struct answer *a) {
    static uint8_t request[SPAN];
    bb_rec_head head = { BB_TAG_CONFIG, 0, (uint32_t)len };
    size_t padded = (len + 7u) & ~(size_t)7u;
    bb_raw_out o = t_out(4096);
    bb_status s;
    memset(request, 0, sizeof head + padded);
    memcpy(request, &head, sizeof head);
    memcpy(request + sizeof head, reference, len);
    s = t_resolve(busbar_plugin()->table, inst, flush(request, sizeof head + padded, at_end), &o);
    read_answer(s, &o, BB_TAG_SECRET_VALUE, 0, a, 0);
    t_free(&o);
}

static const char *const REFERENCES[] = {
    "{\"name\": \"db\"}",
    "{\"n\\u0061me\":\"\\u0061pi\"}",
    " { \"name\" : \"p\" } ",
    "{\"name\":\"e\",\"x\":[1,{\"y\":\"z\\\\\"}]}",
    "{\"name\":\"r\"}",
};
#define REFERENCE_COUNT (sizeof REFERENCES / sizeof REFERENCES[0])

static size_t inputs;

/* One reference against one instance: both placements answer alike, with an answer resolve may give.
 * Also parse the unpadded reference flush against the guard page so non-multiple-of-8 lengths have
 * zero trailing pad bytes between reference + len and PROT_NONE. */
static void resolve_both(const void *inst, const uint8_t *reference, size_t len, const char *what) {
    struct answer after, before;
    uint8_t name_after[MATERIAL_CAP], name_before[MATERIAL_CAP];
    size_t n_after = 0, n_before = 0;
    const char *why_after, *why_before;
    resolve_at(inst, reference, len, 1, &after);
    resolve_at(inst, reference, len, 0, &before);
    why_after = reference_name(flush(reference, len, 1), name_after, &n_after);
    why_before = reference_name(flush(reference, len, 0), name_before, &n_before);
    inputs++;
    CHECK(!after.bad && !before.bad, "%s: resolve gave an answer it may not give (%zu bytes)", what, len);
    CHECK(memcmp(&after, &before, sizeof after) == 0, "%s: resolve answers differ by placement", what);
    CHECK((why_after == 0) == (why_before == 0), "%s: unpadded reference_name differs by placement", what);
    if (why_after == 0 && why_before == 0) {
        CHECK(n_after == n_before && (n_after > sizeof name_after || memcmp(name_after, name_before, n_after) == 0),
              "%s: unpadded reference_name decoded bytes differ by placement", what);
    }
}

/* One settings text: DRY_RUN and open agree at both placements; what opens is resolved against. */
static void settings_both(const uint8_t *text, size_t len, const char *what) {
    struct answer dry_after, dry_before, real;
    const void *inst = 0;
    size_t k;
    open_at(text, len, 1, BB_OPEN_DRY_RUN, &dry_after, 0);
    open_at(text, len, 0, BB_OPEN_DRY_RUN, &dry_before, 0);
    open_at(text, len, 1, 0, &real, &inst);
    inputs++;
    CHECK(!dry_after.bad && !dry_before.bad && !real.bad,
          "%s: open gave an answer it may not give (%zu bytes)", what, len);
    CHECK(memcmp(&dry_after, &dry_before, sizeof dry_after) == 0,
          "%s: DRY_RUN answers differ by placement", what);
    CHECK(real.status == dry_after.status && real.code == dry_after.code &&
              (real.status == BB_OK || strcmp((const char *)real.bytes, (const char *)dry_after.bytes) == 0),
          "%s: open and DRY_RUN judge differently", what);
    if (inst == 0) {
        return;
    }
    for (k = 0; k < REFERENCE_COUNT; k++) {
        resolve_both(inst, (const uint8_t *)REFERENCES[k], strlen(REFERENCES[k]), what);
    }
    CHECK(busbar_plugin()->close(inst) == BB_OK, "%s: close", what);
}

/* Every cut, change and widening of a text, each handed to `judge`. */
static void every_variant(const char *seed, void (*judge)(const uint8_t *, size_t, const char *)) {
    static const uint8_t CHANGED[] = { '"', '\\', '{', '}', '[', ']', ':', ',', ' ', 'u', '0', 0x00, 0x80, 0xFF };
    static const uint8_t WIDENED[] = { '"', '\\', '{', '[', ',' };
    static uint8_t text[1024];
    size_t len = strlen(seed), at, k;
    if (len + 1 > sizeof text) {
        exit(2);
    }
    for (at = 0; at <= len; at++) {
        judge((const uint8_t *)seed, at, "cut short");
    }
    for (at = 0; at < len; at++) {
        for (k = 0; k < sizeof CHANGED; k++) {
            memcpy(text, seed, len);
            text[at] = CHANGED[k];
            judge(text, len, "one byte changed");
        }
        for (k = 0; k < sizeof WIDENED; k++) {
            memcpy(text, seed, at);
            text[at] = WIDENED[k];
            memcpy(text + at + 1, seed + at, len - at);
            judge(text, len + 1, "one byte added");
        }
        memcpy(text, seed, at);
        memcpy(text + at, seed + at + 1, len - at - 1);
        judge(text, len - 1, "one byte removed");
    }
}

static void every_variant_of_the_settings_stays_inside_them(void) {
    static const char *const SETTINGS[] = {
        "{\"values\": {\"db\": \"s3cr3t\", \"api\": \"k\\u00e9y\"}}",
        "{\"values\":{\"e\":\"q\\\"b\\\\s\\/\\bf\\fn\\nr\\rt\\t\\u20ace\",\"p\":\"a\\ud83d\\ude00b\"}}",
        "{\"values\":{\"r\":\"caf\xC3\xA9 \xF0\x9F\x98\x80\",\"\xC3\xA9\":\"\xE2\x82\xAC\"}}",
        " {\n\t\"values\" : { \"db\" : \"x\" , \"ab\" : \"y\\\\\" , \"\\u0070\" : \"z\" }\r\n} ",
        "{\"values\":{\"db\":\"x\"},\"x\":[1,-2.5e+3,true,false,null,{\"k\":[]},\"s\"]}",
        "{\"values\":{}}",
    };
    size_t k;
    for (k = 0; k < sizeof SETTINGS / sizeof SETTINGS[0]; k++) {
        every_variant(SETTINGS[k], settings_both);
    }
}

static const void *resolving_instance;

static void reference_both(const uint8_t *text, size_t len, const char *what) {
    resolve_both(resolving_instance, text, len, what);
}

static void every_variant_of_a_reference_stays_inside_it(void) {
    static const char settings[] =
        "{\"values\":{\"db\":\"s3cr3t\",\"api\":\"k\\u00e9y\",\"p\":\"a\\ud83d\\ude00b\",\"e\":\"\\\\\",\"r\":\"z\"}}";
    struct answer a;
    size_t k;
    open_at((const uint8_t *)settings, sizeof settings - 1, 1, 0, &a, &resolving_instance);
    CHECK(resolving_instance != 0, "the instance to resolve against opens");
    if (resolving_instance == 0) {
        return;
    }
    for (k = 0; k < REFERENCE_COUNT; k++) {
        every_variant(REFERENCES[k], reference_both);
    }
    CHECK(busbar_plugin()->close(resolving_instance) == BB_OK, "close");
}

/* One decoded character and the ways JSON may write it; the first that is not NULL is used when the
 * draw names none. */
static const struct spelled {
    const char *bytes;
    size_t len;
    const char *spell[3];
} SPELLED[] = {
    { "a", 1, { "a", "\\u0061", 0 } },
    { "Z", 1, { "Z", "\\u005A", 0 } },
    { "7", 1, { "7", 0, 0 } },
    { " ", 1, { " ", "\\u0020", 0 } },
    { "\"", 1, { "\\\"", "\\u0022", 0 } },
    { "\\", 1, { "\\\\", "\\u005c", 0 } },
    { "/", 1, { "/", "\\/", "\\u002F" } },
    { "\n", 1, { "\\n", "\\u000a", 0 } },
    { "\t", 1, { "\\t", "\\u0009", 0 } },
    { "\b", 1, { "\\b", 0, 0 } },
    { "\f", 1, { "\\f", 0, 0 } },
    { "\r", 1, { "\\r", 0, 0 } },
    { "\x01", 1, { "\\u0001", 0, 0 } },
    { "\xC3\xA9", 2, { "\xC3\xA9", "\\u00e9", "\\u00E9" } },
    { "\xE2\x82\xAC", 3, { "\xE2\x82\xAC", "\\u20ac", 0 } },
    { "\xF0\x9F\x98\x80", 4, { "\xF0\x9F\x98\x80", "\\ud83d\\ude00", "\\uD83D\\uDE00" } },
};
#define SPELLED_COUNT (sizeof SPELLED / sizeof SPELLED[0])

static uint64_t drawn = 0x9E3779B97F4A7C15u;

static uint32_t draw(uint32_t below) {
    drawn ^= drawn << 13;
    drawn ^= drawn >> 7;
    drawn ^= drawn << 17;
    return (uint32_t)(drawn >> 33) % below;
}

struct text {
    uint8_t bytes[8192];
    size_t len;
};

static void put(struct text *t, const char *bytes, size_t len) {
    if (len > sizeof t->bytes - t->len) {
        exit(2);
    }
    memcpy(t->bytes + t->len, bytes, len);
    t->len += len;
}

static void put_space(struct text *t) {
    static const char *const SPACE[] = { "", "", " ", "\n\t", "\r " };
    const char *s = SPACE[draw(5)];
    put(t, s, strlen(s));
}

/* A quoted string of `count` drawn characters after `lead`: its JSON text into json, its decoding
 * into plain (a NULL plain writes the same decoding again in a fresh spelling). */
static void put_string(struct text *json, struct text *plain, const char *lead, const uint8_t *chosen,
                       size_t count) {
    size_t k;
    put(json, "\"", 1);
    put(json, lead, strlen(lead));
    if (plain != 0) {
        put(plain, lead, strlen(lead));
    }
    for (k = 0; k < count; k++) {
        const struct spelled *c = &SPELLED[chosen[k]];
        const char *spell = c->spell[draw(3)];
        if (spell == 0) {
            spell = c->spell[0];
        }
        put(json, spell, strlen(spell));
        if (plain != 0) {
            put(plain, c->bytes, c->len);
        }
    }
    put(json, "\"", 1);
}

#define ENTRIES 12
#define CHARS 20

static void generated_settings_serve_what_they_hold(void) {
    size_t round;
    for (round = 0; round < 400; round++) {
        static struct text settings, reference;
        static struct text name[ENTRIES], material[ENTRIES];
        static uint8_t name_chars[ENTRIES][CHARS], material_chars[ENTRIES][CHARS];
        size_t name_count[ENTRIES], material_count[ENTRIES];
        size_t entries = 1 + draw(ENTRIES), k, j;
        struct answer a;
        const void *inst = 0;
        settings.len = 0;
        put_space(&settings);
        put(&settings, "{", 1);
        put_space(&settings);
        put(&settings, "\"values\"", 8);
        put_space(&settings);
        put(&settings, ":", 1);
        put_space(&settings);
        put(&settings, "{", 1);
        for (k = 0; k < entries; k++) {
            char lead[16];
            snprintf(lead, sizeof lead, "k%u_", (unsigned)k);
            name_count[k] = draw(7);
            material_count[k] = 1 + draw(CHARS);
            for (j = 0; j < name_count[k]; j++) {
                name_chars[k][j] = (uint8_t)draw(SPELLED_COUNT);
            }
            for (j = 0; j < material_count[k]; j++) {
                material_chars[k][j] = (uint8_t)draw(SPELLED_COUNT);
            }
            name[k].len = material[k].len = 0;
            put_space(&settings);
            put_string(&settings, &name[k], lead, name_chars[k], name_count[k]);
            put_space(&settings);
            put(&settings, ":", 1);
            put_space(&settings);
            put_string(&settings, &material[k], "", material_chars[k], material_count[k]);
            put_space(&settings);
            if (k + 1 < entries) {
                put(&settings, ",", 1);
            }
        }
        put(&settings, "}", 1);
        put_space(&settings);
        put(&settings, "}", 1);
        put_space(&settings);
        int side;
        for (side = 0; side < 2; side++) {
            inst = 0;
            open_at(settings.bytes, settings.len, side, 0, &a, &inst);
            inputs++;
            CHECK(inst != 0, "generated settings %zu open (side %d): '%s'",
                  round, side, (const char *)a.bytes);
            if (inst == 0) {
                continue;
            }
            for (k = 0; k < entries; k++) {
                char lead[16];
                int ref_side;
                snprintf(lead, sizeof lead, "k%u_", (unsigned)k);
                reference.len = 0;
                put(&reference, "{\"name\":", 8);
                put_string(&reference, 0, lead, name_chars[k], name_count[k]);
                put(&reference, "}", 1);
                for (ref_side = 0; ref_side < 2; ref_side++) {
                    resolve_at(inst, reference.bytes, reference.len, ref_side, &a);
                    CHECK(a.status == BB_OK && !a.bad && a.len == material[k].len &&
                              memcmp(a.bytes, material[k].bytes, a.len) == 0,
                          "generated settings %zu (side %d): name %zu of %zu (ref side %d) serves its own material (status %u, %zu bytes)",
                          round, side, k, entries, ref_side, (unsigned)a.status, a.len);
                }
            }
            for (k = 0; k < 2; k++) {
                resolve_at(inst, (const uint8_t *)"{\"name\":\"k0\"}", 13, (int)k, &a);
                CHECK(a.status == BB_REFUSED && a.code == BB_R_NOT_FOUND && !a.bad,
                      "generated settings %zu (side %d): a name it does not hold is NOT_FOUND (ref side %zu)",
                      round, side, k);
            }
            CHECK(busbar_plugin()->close(inst) == BB_OK, "close");
        }
    }
}

int main(void) {
    open_arena();
    every_variant_of_the_settings_stays_inside_them();
    every_variant_of_a_reference_stays_inside_it();
    generated_settings_serve_what_they_hold();
    if (failures == 0) {
        printf("secret-c guard: %zu inputs, each flush against an unreadable page\n", inputs);
    }
    return t_done("secret-c guard");
}
