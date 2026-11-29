/*
 * od_misc.c  --  VanMoof S6 "ble" ECU (nRF52840, NCS 2.9.1 / Zephyr 3.7.99)
 *
 * The remaining thin Object-Dictionary accessors the APP topic node
 * (ble/src/ssp2_node.c) dispatches to: ambient sensors, lock/elock state, and
 * the bell-sound selection. Each is a small read/write over state the sensor,
 * elock (ble/src/elock*.c) and audio-bell (ble/src/audio_bell.c) engines own.
 * Topics (1.8.8):
 *
 *   0x13a ambient_sensor/light        get  -> scaled light-sensor reading
 *   0x13b ambient_sensor/temperature  get  -> charge-readiness (temperature) word
 *   0x16a elock/state                 get  -> no-op stub (published elsewhere)
 *   0x160 lock/state                  get/set the lock state byte; the SET's
 *                                       unlock path timestamps and notifies over CAN
 *   0x142 sound/setting/bell          get/set the primary bell index   }  one pair
 *   0x143 sound/setting/bell2         get/set the secondary bell index  }  of handlers
 *
 * Behaviour-oriented reconstruction from Ghidra (image base 0xC000, Cortex-M4F);
 * not byte-identical. Self-contained: <stdint.h>/<stddef.h> + the externs below.
 * OEM handler address is in each function's banner.
 */

#include <stdint.h>
#include <stddef.h>

#define SSP2_PUBLISH    1

/* ---- state (RAM) ---------------------------------------------------------- */
extern uint8_t g_lock_state;        /* 0x20013226 */
extern uint8_t g_bell_indices[2];   /* 0x200131de: [bell, bell2] */

/* The unlock-event CAN message: an 8-byte buffer carrying the packed unlock
 * timestamp, sent through the elock CAN channel. */
extern uint32_t     g_elock_unlock_evt[2];   /* 0x20009cb0 (pool 0x288dc): packed timestamp */
extern const uint8_t g_elock_can_desc[];     /* pool 0x288e0; +0x10 = CAN channel */
extern const void   *const g_elock_evt_tmpl; /* pool 0x288e4 -> 0x95bb4 (OD object) */
extern const uint8_t g_elock_unlock_data[];  /* pool 0x288e8 -> 0x7ccb8: the 8-byte OD payload sent */

/* ---- SSP2 message path + shared publish helper ---------------------------- */
extern uint8_t *ssp2_msg_alloc(unsigned pool, uint16_t topic,
                               uint8_t type, uint8_t qos);   /* 0x77cfc */
extern int      app_node_submit(void *msg);                  /* 0x55564 */
/* od_build_publish5 (0x6c818): a 5th byte-identical twin of od_build_publish. */
extern uint8_t *od_build_publish5(uint16_t topic, const void *data, unsigned len);

/* ---- sensor / elock / audio engines (other modules) ----------------------- */
extern int      ambient_light_read(uint32_t *out);  /* 0x2b798 */
extern uint32_t ambient_light_scale(uint32_t raw);  /* 0x7b606 */
extern uint32_t ps_charge_readiness(void);          /* named (power_state_smf) */
extern void     elock_report_lock_state(uint8_t state); /* named (elock_report) */
extern int64_t  uptime_ticks(void);                 /* 0x64484 (Zephyr) */
extern int      od_read_request(void *chan, const void *tmpl, int a,
                                const void *data, unsigned len, int b, int c); /* named */
extern int      audio_set_bell_index(int which, uint8_t index);  /* named */
extern void     audio_play_current_bell(int which, int loops);   /* named */

/* forward decl (the bell setter echoes via the getter) */
void od_get_bell(const uint8_t *req);

/* =========================================================================
 * od_get_ambient_light  --  0x6cc38   (ambient_sensor/light, od 0x13a GET)
 *
 * Read the light sensor, scale it, and publish (only when the read succeeds).
 * ========================================================================= */
void od_get_ambient_light(const uint8_t *req)
{
    uint32_t raw;

    (void)req;
    if (ambient_light_read(&raw) == 0) {
        uint32_t lux = ambient_light_scale(raw);
        uint8_t *msg = ssp2_msg_alloc(4, 0x13a, SSP2_PUBLISH, 0);
        if (msg != NULL)
            *(uint32_t *)(msg + 5) = lux;
        app_node_submit(msg);
    }
}

/* =========================================================================
 * od_get_ambient_temp  --  0x6cc6c   (ambient_sensor/temperature, od 0x13b GET)
 *
 * Publish the charge-readiness word (the ambient/pack temperature reading).
 * ========================================================================= */
void od_get_ambient_temp(const uint8_t *req)
{
    uint32_t temp = ps_charge_readiness();
    uint8_t *msg = ssp2_msg_alloc(4, 0x13b, SSP2_PUBLISH, 0);

    (void)req;
    if (msg != NULL)
        *(uint32_t *)(msg + 5) = temp;
    app_node_submit(msg);
}

/* =========================================================================
 * od_get_elock_state  --  0x6c816   (elock/state, od 0x16a GET)
 *
 * No-op stub: the OEM handler returns immediately. The elock state is published
 * from the elock report path (ble/src/elock_report.c), not from this read.
 * ========================================================================= */
void od_get_elock_state(const uint8_t *req)
{
    (void)req;
}

/* =========================================================================
 * od_get_lock_state  --  0x28558   (lock/state, od 0x160 GET)
 *
 * Publish the lock state byte.
 * ========================================================================= */
void od_get_lock_state(const uint8_t *req)
{
    (void)req;
    app_node_submit(od_build_publish5(0x160, &g_lock_state, 1));
}

/* =========================================================================
 * od_set_lock_state  --  0x6c85a   (lock/state, od 0x160 SET)
 *
 * Drive the lock FSM to the requested state. On an unlock (state 0), capture a
 * timestamp, pack it into the unlock-event buffer, and send it over the elock
 * CAN channel.
 * ========================================================================= */
void od_set_lock_state(const uint8_t *req)
{
    elock_report_lock_state(req[5]);

    if (req[5] == 0) {                       /* unlocking */
        uint64_t v = (uint64_t)uptime_ticks() * 1000;
        uint32_t lo = (uint32_t)v;
        uint32_t hi = (uint32_t)(v >> 32);

        g_elock_unlock_evt[0] = (lo >> 0xf) | (hi << 0x11);
        g_elock_unlock_evt[1] = hi >> 0xf;

        od_read_request(*(void *const *)(g_elock_can_desc + 0x10),
                        g_elock_evt_tmpl, 0, g_elock_unlock_data, 8, 0, 0);
    }
}

/* =========================================================================
 * od_get_bell  --  0x26920   (sound/setting/bell + bell2, od 0x142 / 0x143 GET)
 *
 * Publish the selected bell index for the requested topic (0x142 -> primary,
 * 0x143 -> secondary) on that same topic.
 * ========================================================================= */
void od_get_bell(const uint8_t *req)
{
    uint16_t topic = *(const uint16_t *)(req + 1);
    uint8_t  index = (topic == 0x142) ? g_bell_indices[0] : g_bell_indices[1];
    uint8_t *msg   = ssp2_msg_alloc(1, topic, SSP2_PUBLISH, 0);

    if (msg != NULL)
        msg[5] = index;
    app_node_submit(msg);
}

/* =========================================================================
 * od_set_bell  --  0x6c5a8   (sound/setting/bell + bell2, od 0x142 / 0x143 SET)
 *
 * Select a bell index (which = 0 for 0x142, 1 for 0x143); on success echo the
 * value and play the chosen bell as a preview.
 * ========================================================================= */
void od_set_bell(const uint8_t *req)
{
    int which = (*(const uint16_t *)(req + 1) != 0x142);

    if (audio_set_bell_index(which, req[5]) == 0) {
        od_get_bell(req);
        audio_play_current_bell(which, 1);
    }
}
