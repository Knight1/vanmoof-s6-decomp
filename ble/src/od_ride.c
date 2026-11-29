/*
 * od_ride.c  --  VanMoof S6 "ble" ECU (nRF52840, NCS 2.9.1 / Zephyr 3.7.99)
 *
 * The ride-settings Object-Dictionary command surface: the get/set handlers the
 * APP topic node (ble/src/ssp2_node.c) dispatches to for the ride topics.
 * Topics (1.8.8):
 *
 *   0x110 ride/assist                  get/set u8 pedal-assist level (0..4)
 *   0x11a ride/range_estimator_params  get/set a 40-byte (10 x u32) parameter
 *                                       block for the EMA range estimator
 *
 * The assist level and the range-estimator block are persisted settings the
 * motor/range engines consume; applying a change and the confirmation sound are
 * left extern.
 *
 * Behaviour-oriented reconstruction from Ghidra (image base 0xC000, Cortex-M4F);
 * not byte-identical. Self-contained: <stdint.h>/<stddef.h> + the externs below.
 * OEM handler address is in each function's banner.
 */

#include <stdint.h>
#include <stddef.h>

#define SSP2_PUBLISH    1

/* ---- ride settings (RAM) -------------------------------------------------- */
extern uint8_t  g_ride_assist;        /* 0x200030e2: pedal-assist level 0..4 */
extern uint32_t g_range_params[10];   /* 0x200fee4: EMA range-estimator params */

/* ---- SSP2 message path + shared helpers ----------------------------------- */
extern uint8_t *ssp2_msg_alloc(unsigned pool, uint16_t topic,
                               uint8_t type, uint8_t qos);   /* 0x77cfc */
extern int      app_node_submit(void *msg);                  /* 0x55564 */
/* od_build_publish4 (0x6c614): ssp2_msg_alloc(len, topic, PUBLISH) + copy data;
 * returns the message (another twin of od_build_publish). The assist handlers
 * then tweak the header's qos/retain bits before submitting. */
extern uint8_t *od_build_publish4(uint16_t topic, const void *data, unsigned len);

/* ---- ride engine (other modules) ------------------------------------------ */
extern void ride_assist_apply(void);   /* 0x26ca8: push the new assist level */
extern void range_params_apply(void);  /* 0x32748: recompute the range estimator */
extern void play_setting_saved(void);  /* 0x267d8: play the "setting saved" sound */

/* =========================================================================
 * od_get_ride_assist  --  0x6c638   (ride/assist, od 0x110 GET)
 *
 * Publish the pedal-assist level, with the response's qos/retain header bits
 * cleared (a plain GET reply).
 * ========================================================================= */
void od_get_ride_assist(const uint8_t *req)
{
    uint8_t  level = g_ride_assist;
    uint8_t *msg;

    (void)req;
    msg = od_build_publish4(0x110, &level, 1);
    if (msg != NULL) {
        msg[0] &= 0xcf;                  /* clear qos/retain (bits 4..5) */
        app_node_submit(msg);
    }
}

/* =========================================================================
 * od_set_ride_assist  --  0x6c66c   (ride/assist, od 0x110 SET)
 *
 * Accept a level 0..4, store it, apply it, and echo with the retain bit set.
 * ========================================================================= */
void od_set_ride_assist(const uint8_t *req)
{
    uint8_t  level;
    uint8_t *msg;

    if (req[5] < 5) {
        g_ride_assist = req[5];
        ride_assist_apply();

        level = g_ride_assist;
        msg = od_build_publish4(0x110, &level, 1);
        if (msg != NULL) {
            msg[0] = (uint8_t)((msg[0] & 0xcf) | 0x10);  /* retain (SET echo) */
            app_node_submit(msg);
        }
    }
}

/* =========================================================================
 * od_get_range_params  --  0x326f0   (ride/range_estimator_params, od 0x11a GET)
 *
 * Publish the 40-byte (10 x u32) range-estimator parameter block.
 * ========================================================================= */
void od_get_range_params(const uint8_t *req)
{
    uint8_t *msg = ssp2_msg_alloc(0x28, 0x11a, SSP2_PUBLISH, 0);

    (void)req;
    if (msg != NULL) {
        int i;
        for (i = 0; i < 10; i++)
            *(uint32_t *)(msg + 5 + i * 4) = g_range_params[i];
    }
    app_node_submit(msg);
}

/* =========================================================================
 * od_set_range_params  --  0x32768   (ride/range_estimator_params, od 0x11a SET)
 *
 * Store the 40-byte parameter block, recompute the estimator, play the
 * setting-saved sound.
 * ========================================================================= */
void od_set_range_params(const uint8_t *req)
{
    int i;

    for (i = 0; i < 10; i++)
        g_range_params[i] = *(const uint32_t *)(req + 5 + i * 4);

    range_params_apply();
    play_setting_saved();
}
