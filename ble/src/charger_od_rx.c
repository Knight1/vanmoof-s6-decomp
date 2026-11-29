/*
 * charger_od_rx.c  --  VanMoof S6 "ble" ECU (nRF52840, NCS 2.9.1 / Zephyr 3.7.99)
 *
 * The charger CAN Object-Dictionary receive handlers: the per-object endpoints
 * the vm CAN OD transport (ble/src/vmtp_can_od.c) dispatches to for class 0xA7
 * (charger) objects, registered in the OD object registry (0x959ec). Like the
 * battery handlers (ble/src/batt_od_rx.c), each bridges a datum arriving from
 * the LiteON charger over CAN to the matching power/charger SSP2 topic:
 *
 *   CAN class 0xA7 node 0x11 -> SSP2 0x24a + 0x240 (status/fault; charger_od_rx_status)
 *   CAN class 0xA7 node 0x12 -> SSP2 0x241 (measurement; this file)
 *   CAN class 0xA7 node 0x87 -> device-serial store (device_serial_store, shared)
 *
 * A handler is invoked as fn(ctx, reg, od_header, msg), where msg->data/len is
 * the received payload. The measurement bridge validates the length, records the
 * sample into the shared measurement store (batt_record_process) and republishes
 * the raw payload. Publishing goes through a byte-identical od_build_publish twin
 * (0x6cb36) rather than the 0x6c9d6 variant the battery handlers use.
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

/* ---- SSP2 publish path + measurement store -------------------------------- */
extern uint8_t *od_build_publish_g(uint16_t topic, const void *data, unsigned len); /* 0x6cb36: od_build_publish twin */
extern int      app_node_submit(void *msg);               /* 0x55564 */
extern void     batt_record_process(const void *record);  /* 0x29028 (shared pack/charger store) */
extern void    *ble_memset(void *d, int c, unsigned n);   /* 0x7b2ba */

/* ---- status/fault path: DTC bit-deltas + comms watchdog ------------------- */
extern void batt_publish_bit_deltas(void *prev, const void *cur, int nbits,
                                    int cls, int dtc_base);   /* batt_mgmt.c */
extern void k_timer_start_impl(void *t, uint32_t ign, int t_lo, int t_hi,
                               uint32_t cb, uint32_t arg);     /* 0x64594 (vendor) */
extern uint8_t  g_charger_status_timer[];      /* DAT_2aa0c: charger comms watchdog */
extern uint8_t *const g_charger_status_state;  /* DAT_2aa10: delta state, indexed [-2..3] */
extern uint8_t  g_charger_status_counter;      /* DAT_2aa14: 0x24a event counter */

/* =========================================================================
 * charger_od_rx_0x241  --  0x6cb5c   (CAN 0xA7/0x12 -> SSP2 0x241)
 *
 * Record the measurement (two u32 fields, record type 0x0b) into the shared
 * store, then republish the raw 8-byte payload on 0x241; -EINVAL on a wrong
 * length.
 * ========================================================================= */
int charger_od_rx_0x241(void *ctx, void *reg, const uint8_t *od, struct can_od_msg *msg)
{
    const uint32_t *src = msg->data;
    uint8_t rec[0x24];

    (void)ctx; (void)reg; (void)od;
    if (msg->len != 8)
        return SSP2_EINVAL;

    ble_memset(rec, 0, sizeof rec);
    rec[0] = 0x0b;
    *(uint32_t *)(rec + 4) = src[0];
    *(uint32_t *)(rec + 8) = src[1];
    batt_record_process(rec);

    return app_node_submit(od_build_publish_g(0x241, msg->data, (unsigned)msg->len));
}

/* =========================================================================
 * charger_od_rx_status  --  0x2a964   (CAN 0xA7/0x11 -> SSP2 0x24a + 0x240)
 *
 * The charger status/fault frame (analogue of batt_od_rx_status_a). Record a
 * type-0x0a measurement, re-arm the comms watchdog, publish a [counter, 0] event
 * on 0x24a, diff two status bytes against the stored previous sample and emit DTC
 * deltas (class 0xA7, code bases 0x00/0x08), store the raw sample and republish
 * it on 0x240. -EINVAL on a wrong length.
 * ========================================================================= */
int charger_od_rx_status(void *ctx, void *reg, const uint8_t *od, struct can_od_msg *msg)
{
    const uint8_t *d;
    uint8_t       *st;
    uint8_t        rec[0x24];
    uint8_t        ev[2];
    uint8_t        c;

    (void)ctx; (void)reg; (void)od;
    if (msg->len != 6)
        return SSP2_EINVAL;

    d  = msg->data;
    st = g_charger_status_state;

    ble_memset(rec, 0, sizeof rec);
    rec[0] = 0x0a;
    *(uint32_t *)(rec + 4) = *(const uint32_t *)d;
    *(uint16_t *)(rec + 8) = *(const uint16_t *)(d + 4);
    k_timer_start_impl(g_charger_status_timer, 0, 0x8000, 0, 0, 0);
    batt_record_process(rec);

    c = g_charger_status_counter;
    g_charger_status_counter = (uint8_t)(c + 1);
    ev[0] = c;
    ev[1] = 0;
    app_node_submit(od_build_publish_g(0x24a, ev, 2));

    batt_publish_bit_deltas(&st[0], &d[2], 5, 0xa7, 0x00);
    batt_publish_bit_deltas(&st[2], &d[4], 8, 0xa7, 0x08);
    *(uint32_t *)(st - 2) = *(const uint32_t *)d;
    *(uint16_t *)(st + 2) = *(const uint16_t *)(d + 4);

    return app_node_submit(od_build_publish_g(0x240, d, (unsigned)msg->len));
}
