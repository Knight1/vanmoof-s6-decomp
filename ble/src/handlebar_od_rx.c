/*
 * handlebar_od_rx.c  --  VanMoof S6 "ble" ECU (nRF52840, NCS 2.9.1 / Zephyr 3.7.99)
 *
 * The handlebar CAN Object-Dictionary receive handler: the endpoint the vm CAN
 * OD transport (ble/src/vmtp_can_od.c) dispatches to for class 0xC0 (handlebar)
 * button events, registered in the OD object registry (0x959ec, object
 * 0xC0/0x08). It turns a raw button press/release from the handlebar ECU into
 * the input/button SSP2 topic (0x190) the phone and the rest of the bike see,
 * and runs a per-button "stuck" watchdog:
 *
 *   payload = [id:1][event:1][value:1]   event 0 = press, 1 = release
 *
 *   press   -> arm the stuck-detection timer for that button's slot
 *   release -> stop the timer; if the button had latched "stuck", log it as
 *              unstuck, clear the latch and send the CAN clear for the slot
 *   always  -> publish [id, event, value] on topic 0x190
 *
 * The four buttons each own a slot (0x38 bytes) holding the timer, the CAN OD
 * id to clear on unstuck, the stuck latch and the button id. A guard skips the
 * watchdog for a press of button 2 or 3 while the handlebar is in mode 1 (those
 * presses are consumed as a chord elsewhere, e.g. unlock).
 *
 * Behaviour-oriented reconstruction from Ghidra (image base 0xC000, Cortex-M4F);
 * not byte-identical. Self-contained: <stdint.h>/<stddef.h> + the externs below.
 * OEM handler address is in the function's banner.
 */

#include <stdint.h>
#include <stddef.h>

/* ---- the CAN OD handler invocation descriptor (from vmtp_can_od.c) --------- */
struct can_od_msg {
    const void *data;
    int         len;
    uint32_t    zero;
    uint32_t    arg;
};

/* ---- per-button slot (0x38 bytes), 4 of them @ 0x20009b38 ----------------- */
struct btn_slot {
    uint8_t  timer[0x30];   /* +0x00: stuck-detection timer/work object */
    uint16_t od_id;         /* +0x30: CAN OD id to clear on unstuck */
    uint8_t  stuck;         /* +0x32: "stuck" latch (set by the timer callback) */
    uint8_t  id;            /* +0x33: button id this slot tracks */
    uint8_t  tail[4];       /* +0x34: remainder of the slot */
};
extern struct btn_slot g_btn_slots[4];        /* DAT_27078 -> 0x20009b38 */

/* ---- handlebar state + timer + CAN + SSP2 publish ------------------------- */
extern uint8_t handlebar_mode_get(void);                      /* 0x272cc: *DAT_272d4 */
extern void    btn_stuck_timer_start(void *slot, unsigned id,
                                     unsigned timeout, int arg); /* 0x63790 */
extern void    btn_stuck_timer_stop(void *slot);               /* 0x7aad4 (vendor) */
extern void    ps_canbus_od_send(uint16_t od_id);              /* named */
extern uint8_t *ssp2_msg_alloc(unsigned pool, uint16_t topic, uint8_t type); /* 0x77cfc */
extern int      app_node_submit(void *msg);                    /* 0x55564 */

/* ---- logging -------------------------------------------------------------- */
struct vm_log_mod { uint32_t level; };
extern struct vm_log_mod *const g_btn_log;    /* DAT_2707c -> 0x2000321c */
static const char S_UNSTUCK[] = "button with id: %d is unstuck";
extern void vm_logf(struct vm_log_mod *m, int level, const char *fmt, ...);

/* =========================================================================
 * handlebar_button_rx  --  0x26fbc   (CAN 0xC0/0x08 -> SSP2 0x190)
 * ========================================================================= */
void handlebar_button_rx(void *ctx, void *reg, const uint8_t *od, struct can_od_msg *msg)
{
    const uint8_t *d  = msg->data;
    uint8_t  id  = d[0];
    uint8_t  ev  = d[1];
    uint8_t  val = d[2];
    uint8_t *out;

    (void)ctx; (void)reg; (void)od;

    /* Skip the stuck watchdog for a press of button 2/3 while in mode 1. */
    if (handlebar_mode_get() != 1 || ev != 0 || (uint8_t)(id - 2) > 1) {
        for (int i = 0; i < 4; i++) {
            struct btn_slot *s = &g_btn_slots[i];
            if (s->id != id)
                continue;

            if (ev == 0) {
                /* press: arm the per-button stuck-detection timer */
                btn_stuck_timer_start(s, s->id, 0xf0000, 0);
            } else if (ev == 1) {
                /* release: stop the timer; clear a latched "stuck" */
                btn_stuck_timer_stop(s);
                if (s->stuck != 0) {
                    if ((g_btn_log->level & 7) > 2)
                        vm_logf(g_btn_log, 3, S_UNSTUCK, s->id);
                    s->stuck = 0;
                    ps_canbus_od_send(s->od_id);
                }
            }
            break;
        }
    }

    /* always: publish the button event on 0x190 */
    out = ssp2_msg_alloc(6, 0x190, 1);
    if (out != NULL) {
        out[5] = id;
        out[6] = ev;
        *(uint32_t *)(out + 7) = val;
    }
    app_node_submit(out);
}
