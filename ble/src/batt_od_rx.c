/*
 * batt_od_rx.c  --  VanMoof S6 "ble" ECU (nRF52840, NCS 2.9.1 / Zephyr 3.7.99)
 *
 * The battery CAN Object-Dictionary receive handlers: the per-object endpoints
 * the vm CAN OD transport (ble/src/vmtp_can_od.c) dispatches to for class 0xA4
 * (battery) objects, registered in the OD object registry (0x959ec). Each one
 * bridges a battery datum arriving from the pack over CAN to the matching
 * power/battery SSP2 topic the phone reads (whose get-side is od_battery.c):
 *
 *   CAN class 0xA4 node 0x05 -> SSP2 0x221 (status; also recomputes app SOC)
 *   CAN class 0xA4 node 0x07 -> SSP2 0x222 (pack measurement)
 *   CAN class 0xA4 node 0x09 -> SSP2 0x226 (power/battery/cell)
 *   CAN class 0xA4 node 0x0A -> SSP2 0x227 (power/battery/health)
 *   CAN class 0xA4 node 0x0B -> SSP2 0x228 (power/battery/lifetime)
 *
 * A handler is invoked as fn(ctx, reg, od_header, msg), where msg->data/len is
 * the received payload. The simple bridges validate the length and republish;
 * the status/pack handlers also normalise fields into a measurement record for
 * the battery store (batt_record_process).
 *
 * Behaviour-oriented reconstruction from Ghidra (image base 0xC000, Cortex-M4F);
 * not byte-identical. Self-contained: <stdint.h>/<stddef.h> + the externs below.
 * OEM handler address is in each function's banner.
 */

#include <stdint.h>
#include <stddef.h>

#define SSP2_EINVAL   (-22)   /* 0xffffffea */

/* ---- the CAN OD handler invocation descriptor (from vmtp_can_od.c) --------- */
struct can_od_msg {
    const void *data;
    int         len;
    uint32_t    zero;
    uint32_t    arg;
};

/* ---- SSP2 publish path + battery store ------------------------------------ */
extern uint8_t *od_build_publish3(uint16_t topic, const void *data, unsigned len); /* 0x6c9d6 */
extern int      app_node_submit(void *msg);                   /* 0x55564 */
extern void     batt_record_process(const void *record);      /* 0x29028 */
extern void     od_get_battery_app_soc(const void *req);      /* od_battery.c */
extern void    *ble_memset(void *d, int c, unsigned n);       /* 0x7b2ba */

/* ---- battery app-SOC state (RAM) + logging -------------------------------- */
extern uint8_t  g_batt_app_soc;          /* 0x200030e7 (DAT_2a878) */
extern uint8_t  g_batt_src_cached;       /* flag @ DAT_2a874: use cached data when set */
extern uint16_t g_batt_cached[];         /* DAT_2a888: cached pack sample */
extern uint32_t g_batt_rx_count;         /* DAT_2a884: publish divider */
struct vm_log_mod { uint32_t level; };
extern struct vm_log_mod *const g_batt_log;   /* DAT_2a87c */
extern const char *const g_batt_soc_msg;      /* DAT_2a880 */
extern void vm_logf(struct vm_log_mod *m, int level, const char *fmt, ...);

/* ---- status/fault path (status_a/_b): DTC bit-deltas + comms watchdog ----- */
extern void batt_publish_bit_deltas(void *prev, const void *cur, int nbits,
                                    int cls, int dtc_base);   /* batt_mgmt.c */
extern void z_add_timeout(void *to, void *ignored,
                          uint32_t t_lo, uint32_t t_hi);      /* 0x637f8 (vendor) */
extern uint8_t  g_batt_status_a_timer[];      /* DAT_2a700: status_a comms watchdog */
extern uint8_t *const g_batt_status_a_state;  /* DAT_2a704: delta state, indexed [-1..5] */
extern uint8_t  g_batt_status_a_counter;      /* DAT_2a708: 0x22c event counter */
extern uint8_t *const g_batt_status_b_state;  /* DAT_2a7c8: delta state, indexed [-1..5] */

/* =========================================================================
 * batt_od_rx_status  --  0x2a7cc   (CAN 0xA4/0x05 -> SSP2 0x221)
 *
 * Normalise the pack sample into a measurement record, recompute the app-facing
 * state-of-charge ((raw - 2) scaled to 0..100%), and on a change store + log it
 * and refresh the SOC topic. Republish the raw payload on 0x221 every call, and
 * refresh the SOC topic every 4th.
 * ========================================================================= */
void batt_od_rx_status(void *ctx, void *reg, const uint8_t *od, struct can_od_msg *msg)
{
    const uint16_t *src = g_batt_cached;
    uint8_t  rec[0x24];
    int      scaled;
    uint8_t  soc;
    uint32_t n;

    (void)ctx;
    (void)reg;
    (void)od;
    if (g_batt_src_cached == 0)
        src = msg->data;

    ble_memset(rec, 0, sizeof rec);
    rec[0] = 5;
    *(uint16_t *)(rec + 4) = src[0];
    *(uint16_t *)(rec + 6) = src[1];
    *(int32_t  *)(rec + 8) = (int16_t)src[2];
    batt_record_process(rec);

    scaled = (int)(src[0] - 2) * 100;
    if (scaled < 0x60)
        soc = 0;
    else if (scaled < 0x2580)
        soc = (uint8_t)(scaled / 0x60);
    else
        soc = 100;

    if (g_batt_app_soc != soc) {
        g_batt_app_soc = soc;
        if ((g_batt_log->level & 7) > 2)
            vm_logf(g_batt_log, 3, g_batt_soc_msg);
        od_get_battery_app_soc(NULL);
    }

    n = g_batt_rx_count++;
    if ((n & 3) == 0)
        od_get_battery_app_soc(NULL);

    app_node_submit(od_build_publish3(0x221, msg->data, (unsigned)msg->len));
}

/* =========================================================================
 * batt_od_rx_pack  --  0x6ca34   (CAN 0xA4/0x07 -> SSP2 0x222)
 *
 * Byte-swap the pack measurement (two u16 pairs) into a record for the battery
 * store, then republish the raw payload on 0x222.
 * ========================================================================= */
void batt_od_rx_pack(void *ctx, void *reg, const uint8_t *od, struct can_od_msg *msg)
{
    const uint16_t *src = msg->data;
    uint8_t rec[0x24];

    (void)ctx;
    (void)reg;
    (void)od;
    ble_memset(rec, 0, sizeof rec);
    rec[0] = 7;
    *(uint16_t *)(rec + 4) = src[1];
    *(uint16_t *)(rec + 6) = src[0];
    *(uint16_t *)(rec + 8) = src[3];
    *(uint16_t *)(rec + 0xa) = src[2];
    batt_record_process(rec);

    app_node_submit(od_build_publish3(0x222, msg->data, (unsigned)msg->len));
}

/* =========================================================================
 * batt_od_rx_cell / _health / _lifetime  --  0x6ca9e / 0x6cabe / 0x6cade
 *   (CAN 0xA4/0x09|0x0A|0x0B -> SSP2 0x226 / 0x227 / 0x228)
 *
 * Length-checked pass-through bridges: republish the received payload on the
 * matching power/battery SSP2 topic, or -EINVAL on a wrong length.
 * ========================================================================= */
int batt_od_rx_cell(void *ctx, void *reg, const uint8_t *od, struct can_od_msg *msg)
{
    (void)ctx; (void)reg; (void)od;
    if (msg->len != 0x1a)
        return SSP2_EINVAL;
    return app_node_submit(od_build_publish3(0x226, msg->data, 0x1a));
}

int batt_od_rx_health(void *ctx, void *reg, const uint8_t *od, struct can_od_msg *msg)
{
    (void)ctx; (void)reg; (void)od;
    if (msg->len != 8)
        return SSP2_EINVAL;
    return app_node_submit(od_build_publish3(0x227, msg->data, 8));
}

int batt_od_rx_lifetime(void *ctx, void *reg, const uint8_t *od, struct can_od_msg *msg)
{
    (void)ctx; (void)reg; (void)od;
    if (msg->len != 0xd)
        return SSP2_EINVAL;
    return app_node_submit(od_build_publish3(0x228, msg->data, 0xd));
}

/* =========================================================================
 * batt_od_rx_0x223  --  0x6c9fc   (CAN 0xA4/0x06 -> SSP2 0x223)
 *
 * Record a single-field (u16) sample for the battery store, then republish the
 * raw payload on 0x223.
 * ========================================================================= */
void batt_od_rx_0x223(void *ctx, void *reg, const uint8_t *od, struct can_od_msg *msg)
{
    const uint16_t *src = msg->data;
    uint8_t rec[0x24];

    (void)ctx; (void)reg; (void)od;
    ble_memset(rec, 0, sizeof rec);
    rec[0] = 4;
    *(uint16_t *)(rec + 4) = src[0];
    batt_record_process(rec);

    app_node_submit(od_build_publish3(0x223, msg->data, (unsigned)msg->len));
}

/* =========================================================================
 * batt_od_rx_0x225  --  0x6ca7e   (CAN 0xA4/0x08 -> SSP2 0x225)
 *
 * Length-checked (8) pass-through bridge to topic 0x225; -EINVAL otherwise.
 * ========================================================================= */
int batt_od_rx_0x225(void *ctx, void *reg, const uint8_t *od, struct can_od_msg *msg)
{
    (void)ctx; (void)reg; (void)od;
    if (msg->len != 8)
        return SSP2_EINVAL;
    return app_node_submit(od_build_publish3(0x225, msg->data, 8));
}

/* =========================================================================
 * batt_od_rx_status_a  --  0x2a638   (CAN 0xA4/0x03 -> SSP2 0x22c + 0x220)
 *
 * The primary battery status/fault frame. Re-arm the comms watchdog, record a
 * type-6 measurement, publish a [counter, byte] event on 0x22c, then diff five
 * status bytes against the stored previous sample and emit the corresponding
 * DTC set/clear deltas (class 0xA4, code bases 0x20..0x40). Store the new raw
 * sample and republish it on 0x220.
 * ========================================================================= */
void batt_od_rx_status_a(void *ctx, void *reg, const uint8_t *od, struct can_od_msg *msg)
{
    const uint8_t *d  = msg->data;
    uint8_t       *st = g_batt_status_a_state;
    uint8_t        rec[0x24];
    uint8_t        ev[2];
    uint8_t        c;

    (void)ctx; (void)od;
    z_add_timeout(g_batt_status_a_timer, reg, 0x8000, 0);

    ble_memset(rec, 0, sizeof rec);
    rec[0] = 6;
    *(uint32_t *)(rec + 4) = *(const uint32_t *)d;
    *(uint16_t *)(rec + 8) = *(const uint16_t *)(d + 4);
    rec[0xa] = d[6];
    batt_record_process(rec);

    c = g_batt_status_a_counter;
    g_batt_status_a_counter = (uint8_t)(c + 1);
    ev[0] = c;
    ev[1] = d[6];
    app_node_submit(od_build_publish3(0x22c, ev, 2));

    batt_publish_bit_deltas(&st[0], &d[1], 6, 0xa4, 0x20);
    batt_publish_bit_deltas(&st[1], &d[2], 7, 0xa4, 0x28);
    batt_publish_bit_deltas(&st[2], &d[3], 7, 0xa4, 0x30);
    batt_publish_bit_deltas(&st[3], &d[4], 8, 0xa4, 0x38);
    batt_publish_bit_deltas(&st[4], &d[5], 6, 0xa4, 0x40);
    *(uint32_t *)(st - 1) = *(const uint32_t *)d;
    *(uint16_t *)(st + 3) = *(const uint16_t *)(d + 4);
    st[5] = d[6];

    app_node_submit(od_build_publish3(0x220, d, (unsigned)msg->len));
}

/* =========================================================================
 * batt_od_rx_status_b  --  0x2a734   (CAN 0xA4/0x04 -> SSP2 0x224)
 *
 * The secondary battery status/fault frame: as status_a but no watchdog and no
 * 0x22c event, four status bytes diffed against the stored sample (class 0xA4,
 * code bases 0x00..0x18), raw republished on 0x224.
 * ========================================================================= */
void batt_od_rx_status_b(void *ctx, void *reg, const uint8_t *od, struct can_od_msg *msg)
{
    const uint8_t *d  = msg->data;
    uint8_t       *st = g_batt_status_b_state;
    uint8_t        rec[0x24];

    (void)ctx; (void)reg; (void)od;
    ble_memset(rec, 0, sizeof rec);
    rec[0] = 8;
    *(uint32_t *)(rec + 4) = *(const uint32_t *)d;
    *(uint16_t *)(rec + 8) = *(const uint16_t *)(d + 4);
    rec[0xa] = d[6];
    batt_record_process(rec);

    batt_publish_bit_deltas(&st[0], &d[1], 6, 0xa4, 0x00);
    batt_publish_bit_deltas(&st[1], &d[2], 7, 0xa4, 0x08);
    batt_publish_bit_deltas(&st[2], &d[3], 7, 0xa4, 0x10);
    batt_publish_bit_deltas(&st[3], &d[4], 2, 0xa4, 0x18);
    *(uint32_t *)(st - 1) = *(const uint32_t *)d;
    *(uint16_t *)(st + 3) = *(const uint16_t *)(d + 4);
    st[5] = d[6];

    app_node_submit(od_build_publish3(0x224, d, (unsigned)msg->len));
}
