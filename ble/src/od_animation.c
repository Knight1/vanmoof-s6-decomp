/*
 * od_animation.c  --  VanMoof S6 "ble" ECU (nRF52840, NCS 2.9.1 / Zephyr 3.7.99)
 *
 * The LED-animation Object-Dictionary command surface: the handlers the APP topic
 * node (ble/src/ssp2_node.c) dispatches to for the animation topics. Topics
 * (1.8.8):
 *
 *   0x150 animation/handlebar  set  -> stream an LED animation to the handlebar
 *                                       over CAN (upload frames, then play)
 *   0x151 animation/colors     get/set the 16-byte colour config (4 x u32)
 *
 * The colours are a local persisted setting (g_anim_colors @0x200021c0). The
 * handlebar animation is not stored: the setter powers on the handlebar LED
 * actuator, writes a clear frame, streams the payload's 8-byte frames over CAN,
 * sends a "play" command, and powers the actuator back off. See
 * docs/od-dispatch.md and docs/topics.md.
 *
 * Behaviour-oriented reconstruction from Ghidra (image base 0xC000, Cortex-M4F);
 * not byte-identical. The CAN transport, settings backend and actuator power
 * domain are left extern. Self-contained: <stdint.h>/<stddef.h> + the externs
 * below. OEM handler address is in each function's banner.
 */

#include <stdint.h>
#include <stddef.h>

#define SSP2_PUBLISH    1

/* ---- colour config (RAM) -------------------------------------------------- */
extern uint32_t g_anim_colors[4];     /* 0x200021c0: 4 x u32 colour slots */
extern const void *const g_anim_colors_key;   /* pool 0x30eb4: settings key */

/* ---- handlebar CAN descriptor + animation templates (flash const) --------- */
extern const uint8_t g_handlebar_can_desc[];  /* pool 0x30fc4; +0x10 = CAN channel */
extern const void   *const g_hb_frame_tmpl;   /* pool 0x30fc8: frame-write template */
extern const void   *const g_hb_play_tmpl;    /* pool 0x30fd0: play-command template */

/* ---- SSP2 message path ---------------------------------------------------- */
extern uint8_t *ssp2_msg_alloc(unsigned pool, uint16_t topic,
                               uint8_t type, uint8_t qos);   /* 0x77cfc */
extern int      app_node_submit(void *msg);                  /* 0x55564 */

/* ---- CAN / settings / actuator power (other modules) ---------------------- */
extern int  vm_can_od_send(void *chan, const void *tmpl,
                           const void *data, unsigned n);    /* 0x79b92 */
extern int  od_read_request(void *chan, const void *tmpl, int a,
                            const void *data, unsigned len, int b, int c); /* named */
extern int  settings_write_key(const void *key, const void *data, unsigned len); /* 0x574c8 */
extern void actuator_power_domain_enable(int domain);        /* named */
extern void can_power_off(int domain);                       /* named */

/* ---- logging -------------------------------------------------------------- */
struct vm_log_mod { uint32_t level; };
extern struct vm_log_mod *const g_anim_log;   /* 0x30fbc */
extern void vm_logf(struct vm_log_mod *m, int level, const char *fmt, ...);
extern void vm_log (struct vm_log_mod *m, int level, const char *tok);

static const char S_INVALID_FMT[] = "Invalid animation format";       /* 0x30fc0 */
static const char S_ERR_FRAME[]   = "Error writing frame, err=%d";    /* 0x30fcc */
static const char S_ERR_PLAY[]    = "Error writing play frame, err=%d";/* 0x30fd4 */

/* forward decl (the setter echoes via the getter) */
void od_get_anim_colors(const uint8_t *req);

/* =========================================================================
 * od_get_anim_colors  --  0x30e48   (animation/colors, od 0x151 GET)
 *
 * Publish the 16-byte colour config (4 x u32).
 * ========================================================================= */
void od_get_anim_colors(const uint8_t *req)
{
    uint8_t *msg = ssp2_msg_alloc(0x10, 0x151, SSP2_PUBLISH, 0);

    (void)req;
    if (msg != NULL) {
        *(uint32_t *)(msg + 5)    = g_anim_colors[0];
        *(uint32_t *)(msg + 9)    = g_anim_colors[1];
        *(uint32_t *)(msg + 0xd)  = g_anim_colors[2];
        *(uint32_t *)(msg + 0x11) = g_anim_colors[3];
    }
    app_node_submit(msg);
}

/* =========================================================================
 * od_set_anim_colors  --  0x30e80   (animation/colors, od 0x151 SET)
 *
 * Store the 4 colour words, persist them, and echo the new config.
 * ========================================================================= */
void od_set_anim_colors(const uint8_t *req)
{
    g_anim_colors[0] = *(const uint32_t *)(req + 5);
    g_anim_colors[1] = *(const uint32_t *)(req + 9);
    g_anim_colors[2] = *(const uint32_t *)(req + 0xd);
    g_anim_colors[3] = *(const uint32_t *)(req + 0x11);

    settings_write_key(g_anim_colors_key, g_anim_colors, 0x10);
    od_get_anim_colors(req);
}

/* =========================================================================
 * od_set_anim_handlebar  --  0x30eec   (animation/handlebar, od 0x150 SET)
 *
 * Upload an LED animation to the handlebar over CAN. Payload:
 *   [5]    format/mode (low 2 bits)
 *   [6]    play parameter
 *   [7..8] animation byte count (must be a multiple of 8)
 *   [9..]  the animation frames, 8 bytes each
 * Power on the actuator, write a clear frame, stream each frame, send the play
 * command, power off. Invalid (unaligned) sizes are logged and dropped.
 * ========================================================================= */
void od_set_anim_handlebar(const uint8_t *req)
{
    uint16_t nbytes = *(const uint16_t *)(req + 7);
    uint32_t frame[2];
    uint8_t  cmd[3];
    void    *chan;
    unsigned off;
    int      rc;

    if ((nbytes & 7) != 0) {                 /* frames must be 8-byte aligned */
        if (g_anim_log->level & 7)
            vm_log(g_anim_log, 1, S_INVALID_FMT);
        return;
    }

    cmd[0] = req[5] & 3;                      /* format/mode */
    cmd[1] = req[6];                          /* play parameter */
    cmd[2] = 0;

    actuator_power_domain_enable(4);
    chan = *(void *const *)(g_handlebar_can_desc + 0x10);

    frame[0] = 0;                            /* clear frame */
    frame[1] = 0;
    vm_can_od_send(chan, g_hb_frame_tmpl, frame, 8);

    for (off = 0; off < nbytes; off += 8) {
        frame[0] = *(const uint32_t *)(req + off + 9);
        frame[1] = *(const uint32_t *)(req + off + 0xd);
        rc = vm_can_od_send(chan, g_hb_frame_tmpl, frame, 8);
        if (rc != 0 && (g_anim_log->level & 7))
            vm_logf(g_anim_log, 1, S_ERR_FRAME, rc);
    }

    rc = od_read_request(chan, g_hb_play_tmpl, 0, cmd, 3, 0, 0);
    if (rc != 0 && (g_anim_log->level & 7))
        vm_logf(g_anim_log, 1, S_ERR_PLAY, rc);

    can_power_off(4);
}
