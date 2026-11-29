/*
 * od_alarm.c  --  VanMoof S6 "ble" ECU (nRF52840, NCS 2.9.1 / Zephyr 3.7.99)
 *
 * The theft-alarm Object-Dictionary command surface. These are the get/set
 * handlers the APP topic node (ble/src/ssp2_node.c) dispatches to for the
 * alarm topics; the broker (ble/src/ssp2_broker.c) routes GET/SET here after
 * the node OWNs them at boot. Topics (1.8.8 dictionary):
 *
 *   0x170 alarm/event              get  -> the 9-byte alarm event record
 *   0x171 alarm/setting/sensitivity get/set u16 motion-sensor sensitivity
 *   0x172 alarm/setting/enabled     get/set u8 bool
 *   0x175 alarm/action/snooze       set  u32 seconds (0 = cancel)
 *   0x176 alarm/stolen              get/set u8 bool (stolen mode)
 *
 * Each setter writes the backing global, persists it through the settings
 * backend, echoes the new value with the matching getter, and plays a UX
 * confirmation sound. Each getter publishes the current value. See
 * docs/od-dispatch.md and docs/topics.md.
 *
 * Alarm state lives in a handful of RAM globals (addresses verified in Ghidra):
 *   g_alarm_enabled      u8     @0x20003102
 *   g_alarm_sensitivity  u16    @0x200030e4
 *   g_alarm_stolen       u8     @0x200135b5
 *   g_alarm_event        u8[9]  @0x200135b6  (cleared by clear_event_and_sleep)
 *
 * The alarm *engine* (motion detection, the trigger state machine, the shared
 * auto-sleep timer) is not here; the snooze command reuses the shared sleep
 * primitives (inactivity_timer_set 0x319f8, clear_event_and_sleep 0x31a50,
 * also driven by the elock and power-on paths), and stolen mode is applied by
 * alarm_stolen_set. Those, the settings backend and the audio player are left
 * extern.
 *
 * Behaviour-oriented reconstruction from Ghidra (image base 0xC000, Cortex-M4F);
 * not byte-identical. Self-contained: <stdint.h>/<stddef.h> + the externs below.
 * OEM handler address is in each function's banner.
 */

#include <stdint.h>
#include <stddef.h>

#define SSP2_PUBLISH   1

/* ---- alarm state (RAM) ---------------------------------------------------- */
extern uint8_t  g_alarm_enabled;        /* 0x20003102 */
extern uint16_t g_alarm_sensitivity;    /* 0x200030e4 */
extern uint8_t  g_alarm_stolen;         /* 0x200135b5 */
extern uint8_t  g_alarm_event[9];       /* 0x200135b6 */

/* ---- SSP2 message path (ble/src/ssp2_broker.c, ssp2_node.c) ---------------- */
extern uint8_t *ssp2_msg_alloc(unsigned pool, uint16_t topic,
                               uint8_t type, uint8_t qos);   /* 0x77cfc */
extern int      app_node_submit(void *msg);                  /* 0x55564 */

/* od_build_publish (0x6d4be): ssp2_msg_alloc(len, topic, PUBLISH) then copy
 * `len` bytes of `data` into the payload (msg+5); returns the message. Shared
 * across OD getters. */
extern uint8_t *od_build_publish(uint16_t topic, const void *data, unsigned len);

/* ---- persistence / UX / engine (vendor glue or other modules) ------------- */
/* settings_store (0x38234): write `len` bytes to a settings backend area. */
extern int   settings_store(void *area, const void *data, unsigned len);
/* audio_play (named): play a sound file at a volume, loop count. */
extern void  audio_play(const char *path, int volume, int loops);
/* alarm_sensor_apply (0x5cb58): push the new sensitivity to the motion sensor. */
extern int   alarm_sensor_apply(void *ctx, uint8_t lo, uint8_t hi);
/* alarm_stolen_set (named): drive stolen mode (also disables FMNA when stolen). */
extern void  alarm_stolen_set(int stolen);
/* Shared sleep/timer engine (also used by elock + power-on), reused by snooze:
 *   inactivity_timer_set 0x319f8 - arm (secs>0) or cancel (0) the auto-sleep
 *     timer, stopping any active sound.
 *   clear_event_and_sleep 0x31a50 - zero g_alarm_event, cancel the timer, and
 *     request power-off when not charging. */
extern void  inactivity_timer_set(uint32_t seconds);
extern void  clear_event_and_sleep(void);

/* Opaque backing objects (settings areas, confirmation sounds, sensor ctx,
 * and the 2-byte persist scratch the OEM stages the sensitivity through). */
extern void       *const g_alarm_enabled_area;   /* 0x31974 */
extern void       *const g_alarm_sens_area;      /* 0x28df8 */
extern void       *const g_alarm_sens_ctx;       /* 0x28df0 */
extern uint8_t           g_alarm_sens_stage[2];  /* 0x28df4 */
extern const char *const g_snd_alarm_enabled;    /* 0x31978 */
extern const char *const g_snd_alarm_sens;       /* 0x28dfc */

/* forward decls (setters echo via the matching getter) */
void od_get_alarm_enabled(const uint8_t *req);
void od_get_alarm_sensitivity(const uint8_t *req);
void od_get_alarm_stolen(const uint8_t *req);

/* =========================================================================
 * od_get_alarm_enabled  --  0x31884   (alarm/setting/enabled, od 0x172 GET)
 *
 * Publish the enabled flag. The OEM emits a 4-byte response whose first byte is
 * the flag (the upper 3 bytes are request-register residue and unused by the
 * app); reproduced as the flag padded with zeros.
 * ========================================================================= */
void od_get_alarm_enabled(const uint8_t *req)
{
    uint8_t resp[4];

    resp[0] = g_alarm_enabled;
    resp[1] = 0;
    resp[2] = 0;
    resp[3] = 0;
    app_node_submit(od_build_publish(*(const uint16_t *)(req + 1), resp, 4));
}

/* =========================================================================
 * od_set_alarm_enabled  --  0x31944   (alarm/setting/enabled, od 0x172 SET)
 *
 * Store the enabled bool, persist it, echo it back, and play the toggle sound.
 * (Ghidra name was the generic audio_play_on_config_event.)
 * ========================================================================= */
void od_set_alarm_enabled(const uint8_t *req)
{
    g_alarm_enabled = (req[5] != 0);
    settings_store(g_alarm_enabled_area, &g_alarm_enabled, 1);
    od_get_alarm_enabled(req);
    audio_play(g_snd_alarm_enabled, 0xd, 1);
}

/* =========================================================================
 * od_get_alarm_sensitivity  --  0x28d94   (alarm/setting/sensitivity, 0x171 GET)
 *
 * Publish the u16 sensitivity.
 * ========================================================================= */
void od_get_alarm_sensitivity(const uint8_t *req)
{
    uint8_t *msg = ssp2_msg_alloc(2, 0x171, SSP2_PUBLISH, 0);

    (void)req;
    if (msg != NULL)
        *(uint16_t *)(msg + 5) = g_alarm_sensitivity;
    app_node_submit(msg);
}

/* =========================================================================
 * od_set_alarm_sensitivity  --  0x28e00   (alarm/setting/sensitivity, 0x171 SET)
 *
 * Store the u16 sensitivity, push it to the motion sensor, persist it, echo it,
 * and play the confirmation sound.
 * ========================================================================= */
void od_set_alarm_sensitivity(const uint8_t *req)
{
    uint8_t lo, hi;

    g_alarm_sensitivity = *(const uint16_t *)(req + 5);
    lo = ((uint8_t *)&g_alarm_sensitivity)[0];
    hi = ((uint8_t *)&g_alarm_sensitivity)[1];

    alarm_sensor_apply(g_alarm_sens_ctx, lo, hi);

    g_alarm_sens_stage[0] = lo;
    g_alarm_sens_stage[1] = hi;
    settings_store(g_alarm_sens_area, g_alarm_sens_stage, 2);

    od_get_alarm_sensitivity(req);
    audio_play(g_snd_alarm_sens, 0xd, 1);
}

/* =========================================================================
 * od_get_alarm_event  --  0x318ac   (alarm/event, od 0x170 GET)
 *
 * Publish the 9-byte alarm event record (the last trigger: cause + context).
 * ========================================================================= */
void od_get_alarm_event(const uint8_t *req)
{
    (void)req;
    app_node_submit(od_build_publish(0x170, g_alarm_event, 9));
}

/* =========================================================================
 * od_get_alarm_stolen  --  0x318c8   (alarm/stolen, od 0x176 GET)
 *
 * Publish the stolen-mode flag (1 byte).
 * ========================================================================= */
void od_get_alarm_stolen(const uint8_t *req)
{
    uint8_t resp = g_alarm_stolen;

    (void)req;
    app_node_submit(od_build_publish(0x176, &resp, 1));
}

/* =========================================================================
 * od_set_alarm_stolen  --  0x6d4e2   (alarm/stolen, od 0x176 SET)
 *
 * Enter/leave stolen mode via the engine (alarm_stolen_set also disables FMNA
 * when stolen), then echo the new state.
 * ========================================================================= */
void od_set_alarm_stolen(const uint8_t *req)
{
    alarm_stolen_set(req[5] != 0);
    od_get_alarm_stolen(req);
}

/* =========================================================================
 * od_set_alarm_snooze  --  0x6d4fa   (alarm/action/snooze, od 0x175 SET)
 *
 * Snooze the alarm: arm the shared auto-sleep timer for the requested number of
 * seconds (0 cancels), then clear the active event and let the bike sleep.
 * ========================================================================= */
void od_set_alarm_snooze(const uint8_t *req)
{
    inactivity_timer_set(*(const uint32_t *)(req + 5));
    clear_event_and_sleep();
}
