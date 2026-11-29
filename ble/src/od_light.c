/*
 * od_light.c  --  VanMoof S6 "ble" ECU (nRF52840, NCS 2.9.1 / Zephyr 3.7.99)
 *
 * The light-settings Object-Dictionary command surface: the get/set handlers the
 * APP topic node (ble/src/ssp2_node.c) dispatches to for the bike-light topics.
 * Topics (1.8.8):
 *
 *   0x130 light/state                get  -> 4-byte light state (read-only)
 *   0x131 light/setting/mode         get/set u16 light mode
 *   0x132 light/setting/thresholds   get/set 4-byte day/night thresholds
 *
 * The three settings back onto RAM globals the light engine consumes; a mode or
 * threshold write applies the change through the light engine, echoes the new
 * value, and plays the setting-saved sound (the thresholds also persist to
 * settings). The light engine itself (apply/refresh) is left extern.
 *
 * Behaviour-oriented reconstruction from Ghidra (image base 0xC000, Cortex-M4F);
 * not byte-identical. Self-contained: <stdint.h>/<stddef.h> + the externs below.
 * OEM handler address is in each function's banner.
 */

#include <stdint.h>
#include <stddef.h>

#define SSP2_PUBLISH    1

/* ---- light settings (RAM) ------------------------------------------------- */
extern uint32_t g_light_state;        /* 0x200132ce */
extern uint16_t g_light_mode;         /* 0x200030ed */
extern uint32_t g_light_thresholds;   /* 0x200030e9 */
extern const void *const g_light_thresholds_key;  /* pool 0x2d2f4: settings key */

/* ---- SSP2 message path + shared publish helper ---------------------------- */
extern uint8_t *ssp2_msg_alloc(unsigned pool, uint16_t topic,
                               uint8_t type, uint8_t qos);   /* 0x77cfc */
extern int      app_node_submit(void *msg);                  /* 0x55564 */
/* od_build_publish6 (0x6cd98): a 6th byte-identical twin of od_build_publish. */
extern uint8_t *od_build_publish6(uint16_t topic, const void *data, unsigned len);

/* ---- light engine / settings / audio (other modules) ---------------------- */
extern void light_config_apply(void);      /* 0x2b864: apply the light config */
extern void light_config_refresh(void);    /* 0x2d238: refresh the light output */
extern void light_mode_apply_extra(void);  /* 0x2d118: mode-only follow-up */
extern int  settings_write_key(const void *key, const void *data, unsigned len); /* 0x574c8 */
extern void play_setting_saved(void);      /* 0x267d8 */

/* forward decls (setters echo via the matching getter) */
void od_get_light_mode(const uint8_t *req);
void od_get_light_thresholds(const uint8_t *req);

/* =========================================================================
 * od_get_light_state  --  0x2d0c4   (light/state, od 0x130 GET)
 *
 * Publish the 4-byte light state. (Ghidra name was od_get_config_0x130.)
 * ========================================================================= */
void od_get_light_state(const uint8_t *req)
{
    (void)req;
    app_node_submit(od_build_publish6(0x130, &g_light_state, 4));
}

/* =========================================================================
 * od_get_light_mode  --  0x2d0e0   (light/setting/mode, od 0x131 GET)
 *
 * Publish the u16 light mode.
 * ========================================================================= */
void od_get_light_mode(const uint8_t *req)
{
    (void)req;
    app_node_submit(od_build_publish6(0x131, &g_light_mode, 2));
}

/* =========================================================================
 * od_set_light_mode  --  0x2d29c   (light/setting/mode, od 0x131 SET)
 *
 * Store the mode, apply it through the light engine, echo it, and play the
 * setting-saved sound. (Ghidra name was od_set_config_0x131.)
 * ========================================================================= */
void od_set_light_mode(const uint8_t *req)
{
    g_light_mode = *(const uint16_t *)(req + 5);

    light_config_apply();
    light_config_refresh();
    od_get_light_mode(req);
    light_mode_apply_extra();
    play_setting_saved();
}

/* =========================================================================
 * od_get_light_thresholds  --  0x2d0fc   (light/setting/thresholds, od 0x132 GET)
 *
 * Publish the 4-byte day/night light thresholds.
 * ========================================================================= */
void od_get_light_thresholds(const uint8_t *req)
{
    (void)req;
    app_node_submit(od_build_publish6(0x132, &g_light_thresholds, 4));
}

/* =========================================================================
 * od_set_light_thresholds  --  0x2d2c4   (light/setting/thresholds, od 0x132 SET)
 *
 * Store the thresholds, apply them, persist to settings, echo, and play the
 * setting-saved sound.
 * ========================================================================= */
void od_set_light_thresholds(const uint8_t *req)
{
    g_light_thresholds = *(const uint32_t *)(req + 5);

    light_config_apply();
    light_config_refresh();
    settings_write_key(g_light_thresholds_key, &g_light_thresholds, 4);
    od_get_light_thresholds(req);
    play_setting_saved();
}
