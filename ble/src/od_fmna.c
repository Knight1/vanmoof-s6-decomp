/*
 * od_fmna.c  --  VanMoof S6 "ble" ECU (nRF52840, NCS 2.9.1 / Zephyr 3.7.99)
 *
 * The Apple Find My (FMNA) Object-Dictionary command surface: the get/set
 * handlers the APP topic node (ble/src/ssp2_node.c) dispatches to for the FMNA
 * topics, plus the two VanMoof engine actions they drive. Topics (1.8.8):
 *
 *   0x279 fmna/version          get  -> version code + 256-byte descriptor
 *   0x280 fmna/state            get  -> [stolen, +3 status bytes] (when enabled)
 *   0x281 fmna/setting/enabled  get/set u8 bool
 *   0x283 fmna/action/factory_reset set -> unpair (refused in stolen mode)
 *   0x284 fmna/feature/enabled  get/set u8 bool
 *
 * One tri-state flag backs the whole surface: g_fmna_enabled @0x200135e3
 * (0xff = uninitialised/unavailable, 0 = disabled, 1 = enabled). Both the
 * "setting/enabled" (0x281) and "feature/enabled" (0x284) topics read and write
 * that same flag through fmna_set_enabled, so they are redundant aliases. Each
 * setter persists the flag, enables/disables the FMNA app with a UX sound, and
 * echoes the new value. See docs/od-dispatch.md and docs/topics.md.
 *
 * In scope here: the VanMoof OD glue (publish/echo, persistence, stolen-mode
 * gating, UX sounds). The Apple FMNA protocol library (app enable/disable, the
 * reset primitives, the version formatter) is vendor and left extern.
 *
 * Behaviour-oriented reconstruction from Ghidra (image base 0xC000, Cortex-M4F);
 * not byte-identical. Self-contained: <stdint.h>/<stddef.h> + the externs below.
 * OEM handler address is in each function's banner.
 */

#include <stdint.h>
#include <stddef.h>

#define SSP2_PUBLISH   1
#define FMNA_EACCES    (-13)   /* 0xfffffff3: refused in stolen mode */

/* ---- FMNA state (RAM) ----------------------------------------------------- */
/* tri-state: 0xff uninitialised, 0 disabled, 1 enabled. */
extern uint8_t g_fmna_enabled;        /* 0x200135e3 */
/* second factory-reset guard byte (must be 0 to allow a reset). */
extern uint8_t g_fmna_reset_guard;    /* pool 0x33690 */
/* opaque source the version descriptor is formatted from. */
extern const void *const g_fmna_sw_version;   /* pool 0x3377c */

/* ---- SSP2 message path ---------------------------------------------------- */
extern uint8_t *ssp2_msg_alloc(unsigned pool, uint16_t topic,
                               uint8_t type, uint8_t qos);   /* 0x77cfc */
extern int      app_node_submit(void *msg);                  /* 0x55564 */
/* od_build_publish2 (0x6d586): ssp2_msg_alloc(len, topic, PUBLISH) + copy data
 * into the payload; returns the message. A byte-identical twin of
 * od_build_publish (0x6d4be) that the FMNA getters happen to call. */
extern uint8_t *od_build_publish2(uint16_t topic, const void *data, unsigned len);

/* ---- persistence / UX / FMNA library (other modules or vendor) ------------ */
extern int   settings_store(const void *area, const void *data, unsigned len); /* 0x38234 */
extern void  audio_play(const char *path, int volume, int loops);
/* app_fmna_app_state_get (0x338c4): build [stolen, +3 status bytes] and publish
 * it on topic 0x280. The state getter reuses it behind an enabled guard. */
extern void  app_fmna_app_state_get(void);
extern int   fmna_stolen_mode_get(void);          /* named: 0 = not stolen */
extern int   fmna_app_enable(int on);             /* named: Apple FMNA lib */
extern int   fmna_app_disable(void);              /* 0x6d5aa */
extern void  fmna_format_version(void *buf, unsigned max, const void *src,
                                 int a, int b, int c);        /* 0x673e8 */
extern int   fmna_reset_prepare(void);            /* 0x38500 */
extern int   fmna_reset_commit(void);             /* 0x61ee0 */

struct vm_log_mod { uint32_t level; };
extern struct vm_log_mod *const g_fmna_reset_log; /* 0x6257c */
extern void vm_logf(struct vm_log_mod *m, int level, const char *fmt, ...);
extern void vm_log (struct vm_log_mod *m, int level, const char *tok);
extern const char *const g_fmna_reset_stolen_msg;
extern const char *const g_fmna_reset_err_fmt;

/* forward decls (setters echo via the matching getter) */
void od_get_fmna_enabled(const uint8_t *req);
void od_get_fmna_feature_enabled(const uint8_t *req);

/* =========================================================================
 * fmna_set_enabled  --  0x33ce4
 *
 * Store the enabled flag, persist it ("fmna_en"), then enable or disable the
 * FMNA app and play the matching sound. Returns the persistence error, else the
 * enable/disable error, else 0. Shared by the 0x281 and 0x284 setters.
 * ========================================================================= */
int fmna_set_enabled(int enabled)
{
    const char *snd;
    int rc, er;

    g_fmna_enabled = (uint8_t)enabled;
    rc = settings_store("fmna_en", &g_fmna_enabled, 1);
    if (rc != 0)
        return rc;

    if (g_fmna_enabled == 1) {
        er = fmna_app_enable(1);
        snd = "/audio/53_findmy_enabled.wav";
    } else {
        er = fmna_app_disable();
        snd = "/audio/54_findmy_disabled.wav";
    }
    if (er != 0)
        return er;

    audio_play(snd, 0xd, 1);
    return 0;
}

/* =========================================================================
 * fmna_factory_reset  --  0x62538
 *
 * Unpair / factory-reset the FMNA accessory, but refuse while the bike is in
 * stolen mode (-EACCES). Otherwise run the reset in two steps.
 * ========================================================================= */
int fmna_factory_reset(void)
{
    int rc;

    if (fmna_stolen_mode_get() != 0) {
        if (g_fmna_reset_log->level & 7)
            vm_log(g_fmna_reset_log, 1, g_fmna_reset_stolen_msg);
        return FMNA_EACCES;
    }

    rc = fmna_reset_prepare();
    if (rc == 0)
        return fmna_reset_commit();

    if (g_fmna_reset_log->level & 7)
        vm_logf(g_fmna_reset_log, 1, g_fmna_reset_err_fmt, rc);
    return rc;
}

/* =========================================================================
 * od_get_fmna_version  --  0x33744   (fmna/version, od 0x279 GET)
 *
 * Publish [version code : u16 = 5][256-byte FMNA version descriptor].
 * ========================================================================= */
void od_get_fmna_version(const uint8_t *req)
{
    uint8_t resp[264];

    (void)req;
    fmna_format_version(resp + 2, 0x100, g_fmna_sw_version, 1, 0, 1);
    *(uint16_t *)resp = 5;
    app_node_submit(od_build_publish2(0x279, resp, 0x102));
}

/* =========================================================================
 * od_get_fmna_state  --  0x338b0   (fmna/state, od 0x280 GET)
 *
 * When FMNA is enabled, publish the app state via app_fmna_app_state_get
 * ([stolen, +3 status bytes]). This OD entry is a guarded secondary entry into
 * app_fmna_app_state_get (0x338c4), not a standalone function in Ghidra.
 * ========================================================================= */
void od_get_fmna_state(const uint8_t *req)
{
    (void)req;
    if (g_fmna_enabled == 1)
        app_fmna_app_state_get();
}

/* =========================================================================
 * od_get_fmna_enabled  --  0x336f4   (fmna/setting/enabled, od 0x281 GET)
 * ========================================================================= */
void od_get_fmna_enabled(const uint8_t *req)
{
    uint8_t resp = (g_fmna_enabled == 1);

    (void)req;
    app_node_submit(od_build_publish2(0x281, &resp, 1));
}

/* =========================================================================
 * od_set_fmna_enabled  --  0x33d38   (fmna/setting/enabled, od 0x281 SET)
 *
 * Only acts when FMNA is initialised (flag != 0xff); echoes the new value.
 * ========================================================================= */
void od_set_fmna_enabled(const uint8_t *req)
{
    if ((int8_t)g_fmna_enabled != -1) {
        fmna_set_enabled(req[5] != 0);
        od_get_fmna_enabled(req);
    }
}

/* =========================================================================
 * od_set_fmna_factory_reset  --  0x33674   (fmna/action/factory_reset, 0x283 SET)
 *
 * Trigger a factory reset only while FMNA is enabled and the reset guard is clear.
 * ========================================================================= */
void od_set_fmna_factory_reset(const uint8_t *req)
{
    (void)req;
    if (g_fmna_enabled == 1 && g_fmna_reset_guard == 0)
        fmna_factory_reset();
}

/* =========================================================================
 * od_get_fmna_feature_enabled  --  0x33720   (fmna/feature/enabled, od 0x284 GET)
 *
 * Alias of the enabled flag (same g_fmna_enabled byte).
 * ========================================================================= */
void od_get_fmna_feature_enabled(const uint8_t *req)
{
    uint8_t resp = g_fmna_enabled;

    (void)req;
    app_node_submit(od_build_publish2(0x284, &resp, 1));
}

/* =========================================================================
 * od_set_fmna_feature_enabled  --  0x6d5bc   (fmna/feature/enabled, od 0x284 SET)
 *
 * Same action as the 0x281 setter (writes g_fmna_enabled via fmna_set_enabled),
 * echoed via the feature getter.
 * ========================================================================= */
void od_set_fmna_feature_enabled(const uint8_t *req)
{
    fmna_set_enabled((int8_t)req[5]);
    od_get_fmna_feature_enabled(req);
}
