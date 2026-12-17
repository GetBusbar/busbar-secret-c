/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2026 Busbar Inc and contributors
 *
 * THE C HEADER WITNESS, rehomed from core per the owner ruling "core is built and tested solo": this
 * plugin is the external C image that witnesses busbar_plugin.h (ABI-MIN3-INTERFACE §7.8). Driven by
 * the C test host (host.h), written against the public header alone, so no unsafe is involved.
 *
 * It holds what the image itself answers: the stamp (format, size, kind, kind ABI, mechanism, crypto,
 * name, former names), describe (the methods mask, one settings schema, one reference schema and
 * nothing else), and one opened instance answering a reference with host-owned bytes that close then
 * wipes. The loader's own refusals (another kind ABI, a stamp naming another kind) are core behaviour
 * and stay tested in core against its in-tree fixtures.
 *
 * TEST-VALUE (ported from the old c_abi_witness.c): kept, re-expressed over the MIN-3 entries. Dropped:
 * the includes-only-the-public-header scan (the plugin now includes libc for malloc and limits, and the
 * header's own C-HEADER driver judges the header) and the door/Statement agreement (there is no door:
 * the stamp is the one statement, checked here).
 */
#define _POSIX_C_SOURCE 200809L
#include "busbar_plugin.h"

#include "busbar_secret_c.c"
#include "host.h"

static void the_stamp_states_the_headers_mechanism_and_secret_kind(void) {
    const bb_plugin *p = busbar_plugin();
    const bb_stamp *s;
    static const uint8_t magic[16] = { 'B', 'U', 'S', 'B', 'A', 'R', 0, 'P',
                                       'L', 'U', 'G', 'S', 'T', 'A', 'M', 'P' };
    CHECK(p != 0 && p->stamp != 0, "the image exports busbar_plugin with a stamp");
    if (p == 0 || p->stamp == 0) {
        return;
    }
    s = p->stamp;
    CHECK(memcmp(s->magic, magic, sizeof magic) == 0, "stamp magic");
    CHECK(s->format == BB_STAMP_FORMAT, "stamp format %u", (unsigned)s->format);
    CHECK(s->size == sizeof(bb_stamp), "stamp size %u", (unsigned)s->size);
    CHECK(s->kind == BB_KIND_SECRET, "stamp kind %u", (unsigned)s->kind);
    CHECK(s->kind_abi == BB_SECRET_ABI, "stamp kind ABI %u", (unsigned)s->kind_abi);
    CHECK(s->core_abi == BB_CORE, "stamp core %u", (unsigned)s->core_abi);
    CHECK(s->kind_minor == BB_SECRET_MINOR && s->core_minor == BB_CORE_MINOR,
          "stamp second numbers %u %u", (unsigned)s->kind_minor, (unsigned)s->core_minor);
    CHECK(s->layout == BB_SECRET_FP && s->core_layout == BB_GENERIC_FP, "stamp wire fingerprints");
    CHECK(s->kind_revision == BB_SECRET_REVISION, "stamp kind revision %u", (unsigned)s->kind_revision);
    CHECK(s->engine_min.major == 0 && s->engine_max.major == 0xFFFF, "the stamp names no engine range");
    CHECK(memcmp(s->crypto, "external", 8) == 0, "stamp crypto is external");
    CHECK(strcmp((const char *)s->name, "busbar-secret-c") == 0, "stamp name '%s'", (const char *)s->name);
    {
        /* The loader composes its own target from the closed table of ABI-1.6.0 §2.3.2 and refuses
         * an image naming any other spelling. */
        static const char *const targets[] = { "x86_64-linux-gnu", "aarch64-linux-gnu",
                                               "x86_64-macos-none", "aarch64-macos-none",
                                               "x86_64-windows-msvc" };
        size_t k, zero = 0;
        int canonical = 0;
        for (k = 0; k < sizeof targets / sizeof targets[0]; k++) {
            canonical |= strcmp((const char *)s->target, targets[k]) == 0;
        }
        CHECK(canonical, "stamp target '%s' is a canonical spelling", (const char *)s->target);
        for (k = 0; k < sizeof s->build_id; k++) {
            zero += s->build_id[k] == 0;
        }
#ifdef BB_BUILD_ID_BYTES
        CHECK(s->flags == 0 && zero < sizeof s->build_id, "a release build states its build id: flags %u",
              (unsigned)s->flags);
#else
        CHECK(s->flags == 1 && zero == sizeof s->build_id,
              "a local build says STAMP_LOCAL_BUILD with a zero build id: flags %u", (unsigned)s->flags);
#endif
    }
    CHECK(p->table != 0 && p->entries == BB_SECRET_ENTRIES && p->size == sizeof(bb_plugin),
          "the header states its size and its one table entry");
    CHECK(p->former_names.len == sizeof "secret-c" - 1 &&
              memcmp(p->former_names.ptr, "secret-c", p->former_names.len) == 0,
          "former_names is secret-c");
    CHECK(p->health != 0 && p->drain != 0, "the generic lifecycle entries health and drain are stated");
}

static void describe_answers_the_methods_and_both_schemas(void) {
    bb_raw_out o = t_out(BB_RAW_OUT_MIN);
    const uint8_t *body;
    uint32_t len;
    bb_mask_rec mask;
    CHECK(t_describe(busbar_plugin(), &o) == BB_OK, "describe is BB_OK");
    CHECK(t_records(&o) == 3, "describe answers three records: %zu", t_records(&o));
    CHECK(t_only(&o, BB_TAG_D_METHODS, &body, &len) && len == sizeof mask, "one D_METHODS");
    if (t_only(&o, BB_TAG_D_METHODS, &body, &len) && len == sizeof mask) {
        memcpy(&mask, body, sizeof mask);
        CHECK(mask.mask == BB_SECRET_REQUIRED, "the methods mask is M_RESOLVE: %llu",
              (unsigned long long)mask.mask);
    }
    CHECK(t_only(&o, BB_TAG_D_SCHEMA, &body, &len) && t_contains(body, len, "\"values\""),
          "one settings schema naming values");
    CHECK(t_only(&o, BB_TAG_SECRET_D_REF_SCHEMA, &body, &len) && t_contains(body, len, "\"name\""),
          "one reference schema naming name");
    t_free(&o);
}

static void an_instance_exchanges_host_owned_bytes(void) {
    const bb_plugin *p = busbar_plugin();
    const bb_entry *vt = p->table;
    bb_raw_out o = t_out(BB_RAW_OUT_MIN);
    const uint8_t *body;
    uint32_t len;
    bb_instance_rec rec;
    const void *inst;
    bb_bytes request;

    CHECK(t_open(p, t_bytes("{\"values\":{\"probe\":\"c-abi-bytes\"}}"), 0, &o) == BB_OK,
          "open is BB_OK");
    CHECK(t_records(&o) == 1 && t_only(&o, BB_TAG_INSTANCE, &body, &len) && len == sizeof rec,
          "open answers one INSTANCE");
    if (!t_only(&o, BB_TAG_INSTANCE, &body, &len) || len != sizeof rec) {
        t_free(&o);
        return;
    }
    memcpy(&rec, body, sizeof rec);
    inst = (const void *)(uintptr_t)rec.inst;
    t_free(&o);

    o = t_out(BB_RAW_OUT_MIN);
    request = t_config_request(t_bytes("{\"name\":\"probe\"}"));
    CHECK(t_resolve(vt, inst, request, &o) == BB_OK,
          "resolve is BB_OK");
    t_drop_request(request);
    CHECK(t_records(&o) == 1 && t_only(&o, BB_TAG_SECRET_VALUE, &body, &len) &&
              len == strlen("c-abi-bytes") && memcmp(body, "c-abi-bytes", len) == 0,
          "one VALUE with the material's bytes, in the host's buffer");
    t_free(&o);

    
    /* The generic lifecycle: health answers one HEALTH (OK, no reason); drain needs its head and answers OK. */
    {
        bb_health_rec health;
        bb_drain_head drain = { 1000 };
        bb_call call = t_call(NULL, 0, NULL, 0);
        o = t_out(BB_RAW_OUT_MIN);
        CHECK(p->health(inst, t_host(), &call, &o) == BB_OK, "health is BB_OK");
        CHECK(t_records(&o) == 1 && t_only(&o, BB_TAG_HEALTH, &body, &len) && len == sizeof health,
              "health answers one HEALTH with no reason");
        if (t_only(&o, BB_TAG_HEALTH, &body, &len) && len == sizeof health) {
            memcpy(&health, body, sizeof health);
            CHECK(health.state == BB_HEALTH_OK, "the instance is healthy: %u", (unsigned)health.state);
        }
        CHECK(p->health(NULL, t_host(), &call, &o) == BB_FAULT, "health without an instance is a FAULT");
        t_free(&o);

        o = t_out(BB_RAW_OUT_MIN);
        call = t_call(&drain, sizeof drain, NULL, 0);
        CHECK(p->drain(inst, t_host(), &call, &o) == BB_OK && t_records(&o) == 0, "drain is BB_OK, no records");
        CHECK(p->drain(NULL, t_host(), &call, &o) == BB_FAULT, "drain without an instance is a FAULT");
        call = t_call(NULL, 0, NULL, 0);
        CHECK(p->drain(inst, t_host(), &call, &o) == BB_FAULT, "drain without its head is a FAULT");
        CHECK(p->drain(inst, t_host(), NULL, &o) == BB_FAULT, "drain without a call is a FAULT");
        t_free(&o);
    }

    CHECK(p->close(inst) == BB_OK, "close is BB_OK");
}

int main(void) {
    the_stamp_states_the_headers_mechanism_and_secret_kind();
    describe_answers_the_methods_and_both_schemas();
    an_instance_exchanges_host_owned_bytes();
    return t_done("secret-c header witness");
}
