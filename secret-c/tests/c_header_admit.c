/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2026 Busbar Inc and contributors
 *
 * THE C HEADER WITNESS, rehomed from core per the owner ruling "core is built and tested solo": this
 * plugin is the external C image that witnesses busbar_plugin.h. Driven by the C test host (host.h),
 * written against the public header alone, so no unsafe is involved.
 *
 * It holds what the image itself answers: the door (magic, mechanism version, size, kind, kind ABI,
 * layout fingerprint, the table), the Statement (name, version, settings schema, `declares`, the
 * `secret-c` alias), the table's every slot, and one opened instance answering a reference into the
 * host's own buffer, which close then wipes. The loader's own refusals (another kind ABI, a door naming
 * another kind) are core behaviour and stay tested in core against its in-tree fixtures.
 */
#define _POSIX_C_SOURCE 200809L
#include "busbar_plugin.h"

#include "busbar_secret_c.c"
#include "host.h"

static void the_door_states_the_headers_mechanism_and_secret_kind(void) {
    const bb_mech_Door *d = busbar_plugin_door();
    const bb_mech_Statement *st;
    const bb_secret_Ops *ops;
    CHECK(d != 0, "the image exports busbar_plugin_door");
    if (d == 0) {
        return;
    }
    CHECK(strcmp(BB_MECH_DOOR_SYMBOL, "busbar_plugin_door") == 0, "the one symbol");
    CHECK(d->magic == BB_MECH_DOOR_MAGIC, "door magic");
    CHECK(d->mechanism_version == BB_MECH_MECHANISM_VERSION, "door mechanism %u",
          (unsigned)d->mechanism_version);
    CHECK(d->size == sizeof(bb_mech_Door), "door size %u", (unsigned)d->size);
    CHECK(d->kind == BB_MECH_KindCode_Secret, "door kind %u", (unsigned)d->kind);
    CHECK(d->kind_abi == BB_SECRET_ABI_VERSION, "door kind ABI %u", (unsigned)d->kind_abi);
    CHECK(d->layout == BB_SECRET_LAYOUT_FINGERPRINT, "door layout fingerprint");
    CHECK(d->ready == 0 && d->migrate == 0, "no ready and no migrate: a secret opens as it is");

    st = d->statement;
    CHECK(st != 0 && st->size >= sizeof(bb_mech_Statement), "the Statement is whole");
    if (st == 0) {
        return;
    }
    CHECK(st->kind == d->kind && st->kind_abi == d->kind_abi, "the Statement agrees with the door");
    CHECK(st->name.len == strlen("busbar-secret-c") &&
              memcmp(st->name.ptr, "busbar-secret-c", st->name.len) == 0,
          "Statement name");
    CHECK(st->version.len == strlen("1.6.0") && memcmp(st->version.ptr, "1.6.0", st->version.len) == 0,
          "Statement version");
    CHECK(st->max_inflight > 0, "the Statement bounds its in-flight calls");
    CHECK(st->settings_schema.fmt == BB_MECH_BLOB_JSON && st->settings_schema.flags == 0 &&
              t_contains(st->settings_schema.ptr, st->settings_schema.len, "\"values\""),
          "a public JSON settings schema naming values");
    CHECK(t_contains(st->extensions.ptr, st->extensions.len, "declares"),
          "the extensions state `declares`");
    CHECK(st->rewrites_len == 1 && st->rewrites[0].class_ == BB_MECH_REWRITE_ALIAS &&
              st->rewrites[0].from.len == strlen("secret-c") &&
              memcmp(st->rewrites[0].from.ptr, "secret-c", st->rewrites[0].from.len) == 0 &&
              st->rewrites[0].to.len == 0,
          "the alias secret-c");
    CHECK(st->secret_refs_len == 0 && st->families_len == 0 && st->diag_ids_len == 0 &&
              st->kind_tail == 0 && st->marks == 0,
          "nothing else is stated");

    ops = (const bb_secret_Ops *)d->ops;
    CHECK(ops->head.size == sizeof(bb_secret_Ops) && ops->head.slots == BB_SECRET_SLOTS,
          "the table's size and slots");
    CHECK(ops->head.validate && ops->head.open && ops->head.refresh && ops->head.retire &&
              ops->head.tick && ops->head.drive && ops->head.cancel && ops->head.release &&
              ops->head.close && ops->resolve && ops->check,
          "every slot is wired");
}

static void a_malformed_call_is_a_fault(void) {
    bb_mech_InHead in;
    bb_mech_OutHead out;
    t_in(&in, sizeof in, BB_MECH_SLOT_TICK); /* the wrong slot for resolve's entry */
    t_out(&out, sizeof out);
    CHECK(t_ops()->head.close(0, &in, &out) == BB_MECH_Outcome_Fault && out.outcome == BB_MECH_Outcome_Fault,
          "an in naming another slot is FAULT");
}

static void an_instance_exchanges_host_owned_bytes(void) {
    void *inst = 0;
    uint8_t buf[64];
    bb_secret_ResolveOut out;
    char why[256];
    CHECK(t_settings(T_OPEN, t_bytes("{\"values\":{\"probe\":\"c-abi-bytes\"}}"), &inst, why,
                     sizeof why, 0, 0),
          "open is READY: %s", why);
    if (inst == 0) {
        return;
    }
    memset(buf, 0, sizeof buf);
    CHECK(t_resolve(inst, t_bytes("{\"name\":\"probe\"}"), buf, sizeof buf, &out) ==
              BB_MECH_Outcome_Ready,
          "resolve is READY");
    CHECK(out.secret.len == strlen("c-abi-bytes") && memcmp(buf, "c-abi-bytes", out.secret.len) == 0,
          "the material's bytes, in the host's buffer");
    CHECK(t_close(inst) == BB_MECH_Outcome_Ready, "close is READY");
}

int main(void) {
    the_door_states_the_headers_mechanism_and_secret_kind();
    a_malformed_call_is_a_fault();
    an_instance_exchanges_host_owned_bytes();
    return t_done("secret-c header witness");
}
