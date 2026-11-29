/*
 * light_control.c  --  VanMoof S6 "ble" ECU (nRF52840, NCS 2.9.1 / Zephyr 3.7.99)
 *
 * The bike light control logic: the small state machine that turns the rider's
 * light setting (off / on / auto) and the ambient-light reading into a brightness
 * level, and mirrors it to the front and rear light ECUs over the CAN object
 * dictionary. The phone-facing OD get/set for the light topic (0x130) lives in
 * ble/src/od_light.c (od_get_light_state); this file is the controller behind it.
 *
 * Shared light state struct @ 0x200132ce (published as the 0x130 payload):
 *   +0  mode   current brightness level (0 off, 1, 2)
 *   +1  lux    last ambient reading (u16)
 *   +3  flag   day/night latch (0 = dark, 1 = bright), hysteresis-driven
 * g_light_sync_enabled @ 0x200132cd gates mirroring to the lights.
 *
 *   light_state_refresh     push the current level to front + rear lights
 *   light_mode_set          set the level (if changed) and refresh
 *   light_sync_enable_set   enable/disable mirroring and refresh
 *   light_auto_update       fold a new lux reading into the level (auto mode)
 *   frontlight_od_rx_refresh CAN 0xC4/0x0A trigger -> refresh
 *
 * Behaviour-oriented reconstruction from Ghidra (image base 0xC000, Cortex-M4F);
 * not byte-identical. Self-contained: <stdint.h>/<stddef.h> + the externs below.
 * OEM address is in each function's banner.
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

/* ---- light state + settings ----------------------------------------------- */
extern uint8_t  g_light_state[];        /* 0x200132ce: [0]=mode [1..2]=lux [3]=day/night */
extern uint8_t  g_light_sync_enabled;   /* 0x200132cd: mirror-to-lights gate */
extern uint16_t g_light_thresh[];       /* 0x200030e9: {dark_below, bright_above} */
extern uint8_t  g_light_switch[];       /* 0x200030ed: [0]=setting(0/1/2/3=auto) [1]=auto sub */

/* ---- OD transport to the light ECUs --------------------------------------- */
extern uint8_t g_light_node[];          /* 0x7bb18 (flash): +0x10 = transport ctx ptr */
extern const uint8_t g_frontlight_od_obj[]; /* 0x95be4: registry entry, frontlight 0xC4/0x0B */
extern const uint8_t g_rearlight_od_obj[];  /* 0x95fbc: registry entry, rearlight */
extern void od_read_request(void *ctx, const void *obj, int a2,
                            const void *data, unsigned len, int a5, int a6); /* 0x79bb2 */
extern void od_get_light_state(const void *req);   /* od_light.c (0x130 GET) */

/* =========================================================================
 * light_state_refresh  --  0x2d060
 *
 * Mirror the current brightness to both light ECUs. When mirroring is disabled,
 * or when the level is 0 (off), send 0; otherwise send the level (1 or 2).
 * ========================================================================= */
void light_state_refresh(void)
{
    uint8_t state = 0;
    void   *ctx;

    if (g_light_sync_enabled != 0) {
        uint8_t mode = g_light_state[0];
        if (mode == 1 || mode == 2)
            state = mode;
        /* mode is only ever 0/1/2; the OEM's out-of-range path would send an
           uninitialised byte, we send 0. */
    }

    ctx = *(void *const *)(g_light_node + 0x10);
    od_read_request(ctx, g_frontlight_od_obj, 0, &state, 1, 0, 0);
    od_read_request(ctx, g_rearlight_od_obj,  0, &state, 1, 0, 0);
}

/* =========================================================================
 * light_mode_set  --  0x2d224
 *
 * Set the brightness level; on a change, store it and re-mirror to the lights.
 * ========================================================================= */
void light_mode_set(uint8_t mode)
{
    if (g_light_state[0] != mode) {
        g_light_state[0] = mode;
        light_state_refresh();
    }
}

/* =========================================================================
 * light_sync_enable_set  --  0x2d36c
 *
 * Enable/disable mirroring to the light ECUs, then refresh.
 * ========================================================================= */
void light_sync_enable_set(uint8_t enable)
{
    g_light_sync_enabled = enable;
    light_state_refresh();
}

/* =========================================================================
 * light_auto_update  --  0x2d238
 *
 * Fold a new ambient-light reading into the brightness level. Update the lux
 * field and the hysteresis day/night latch (dark below thresh[0], bright above
 * thresh[1], otherwise unchanged), then pick the level from the rider's setting:
 *   0 off, 1 level-1, 2 level-2, 3 auto (dark -> 2; bright -> 1 if the auto sub-
 *   setting is 1, else 0); any other setting leaves the level alone. Publish 0x130.
 * ========================================================================= */
void light_auto_update(unsigned lux)
{
    uint8_t setting;
    uint8_t do_set = 1;
    uint8_t level  = 0;

    *(uint16_t *)(g_light_state + 1) = (uint16_t)lux;
    if (lux < g_light_thresh[0])
        g_light_state[3] = 0;               /* dark */
    else if (g_light_thresh[1] < lux)
        g_light_state[3] = 1;               /* bright */

    setting = g_light_switch[0];
    if (setting == 3) {                     /* auto */
        if (g_light_state[3] == 0)
            level = 2;                      /* dark -> brightest */
        else if (g_light_switch[1] == 1)
            level = 1;
        else
            level = 0;
    } else if (setting == 1) {
        level = 1;
    } else if (setting == 2) {
        level = 2;
    } else if (setting != 0) {
        do_set = 0;                         /* invalid setting: publish only */
    }

    if (do_set)
        light_mode_set(level);
    od_get_light_state(NULL);
}

/* =========================================================================
 * frontlight_od_rx_refresh  --  0x6cd8e   (CAN 0xC4/0x0A)
 *
 * Trigger a light-state refresh from a frontlight CAN object, return 0.
 * ========================================================================= */
int frontlight_od_rx_refresh(void *ctx, void *reg, const uint8_t *od, struct can_od_msg *msg)
{
    (void)ctx; (void)reg; (void)od; (void)msg;
    light_state_refresh();
    return 0;
}
