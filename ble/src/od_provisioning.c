/*
 * od_provisioning.c  --  VanMoof S6 "ble" ECU (nRF52840, NCS 2.9.1 / Zephyr 3.7.99)
 *
 * The bike provisioning / lifecycle Object-Dictionary command surface: the
 * handlers the APP topic node (ble/src/ssp2_node.c) dispatches to for setup,
 * factory-reset, and the welcome cue. Topics (1.8.8):
 *
 *   0x036 provisioning/apple_fmna  get -> provisioning state byte
 *                                  set -> store the Apple Find My UUID / token /
 *                                         serial to settings
 *   0x037 factory/reset            set -> full factory reset (settings, DTCs,
 *                                         FMNA) then reboot
 *   0x10d bike/welcome             set -> play the welcome cue
 *
 * The Apple FMNA accessory is provisioned with three secrets saved under fixed
 * settings keys: a 16-byte UUID ("fmna_provisioning_998"), a variable-length
 * token padded to 1024 bytes ("fmna_provisioning_999"), and an optional 16-byte
 * serial ("fmna_provisioning_997"). The SET validates sizes, saves each, and
 * publishes 0 (ok) / 1 (fail) on topic 0x36.
 *
 * Behaviour-oriented reconstruction from Ghidra (image base 0xC000, Cortex-M4F);
 * not byte-identical. Self-contained: <stdint.h>/<stddef.h> + the externs below.
 * OEM handler address is in each function's banner.
 */

#include <stdint.h>
#include <stddef.h>

#define SSP2_PUBLISH    1

/* ---- SSP2 message path ---------------------------------------------------- */
extern uint8_t *ssp2_msg_alloc(unsigned pool, uint16_t topic,
                               uint8_t type, uint8_t qos);   /* 0x77cfc */
extern int      app_node_submit(void *msg);                  /* 0x55564 */

/* ---- settings / mem / lifecycle (other modules, vendor) ------------------- */
extern int   settings_store(const void *area, const void *data, unsigned len);  /* 0x38234 */
extern int   settings_read_provisioning(uint8_t *out);  /* 0x382f4 (provisioning flag) */
extern void *ble_memset(void *d, int c, unsigned n);    /* 0x7b2ba */
extern void *ble_memcpy(void *d, const void *s, unsigned n); /* 0x7b26a */
extern void  settings_factory_reset(void);  /* 0x57538 */
extern void  reset_user_state(void);        /* 0x2daf4 */
extern void  dtc_clear_all(void);           /* named */
extern int   fmna_factory_reset(void);      /* named (od_fmna.c) */
extern void  work_submit(void *work);       /* 0x636b4: submit a work item */
extern void *const g_reset_work;            /* pool 0x31e04: the reset work item */

/* ---- welcome cue (audio/actuator, named) ---------------------------------- */
extern void  actuator_power_domain_enable(int domain);
extern void  audio_player_reset(void);
extern void  audio_enqueue_play_cmd(const char *path, int volume, int loops, int arg);
extern const char *const g_welcome_sound;   /* pool 0x3215c */
extern int   g_welcome_arg;                 /* pool 0x32158 */

/* ---- logging -------------------------------------------------------------- */
struct vm_log_mod { uint32_t level; };
extern struct vm_log_mod *const g_prov_log;   /* 0x306e4 */
extern void vm_log(struct vm_log_mod *m, int level, const char *tok);

static const char S_UUID_SIZE[]  = "UUID size is not correct";
static const char S_TOKEN_SIZE[] = "token size is not correct";
static const char S_SAVE_UUID[]  = "failed to save UUID";
static const char S_SAVE_TOKEN[] = "failed to save token";
static const char S_SAVE_SERIAL[] = "failed to save serial";
static const char S_PROV_OK[]    = "provisioning successful";

/* =========================================================================
 * od_get_fmna_provisioning  --  0x305b4   (provisioning/apple_fmna, od 0x36 GET)
 *
 * Publish the provisioning state byte: on a successful settings read, (flag^1)<<1
 * (so flag 0 -> 2, flag 1 -> 0); on a read error, 2.
 * ========================================================================= */
void od_get_fmna_provisioning(const uint8_t *req)
{
    uint8_t  flag = 0;
    uint8_t  state;
    uint8_t *msg;

    (void)req;
    if (settings_read_provisioning(&flag) == 0)
        state = (uint8_t)(((flag ^ 1) & 1) << 1);
    else
        state = 2;

    msg = ssp2_msg_alloc(1, 0x36, SSP2_PUBLISH, 0);
    if (msg != NULL)
        msg[5] = state;
    app_node_submit(msg);
}

/* =========================================================================
 * od_set_fmna_provisioning  --  0x305fc   (provisioning/apple_fmna, od 0x36 SET)
 *
 * Provision the Apple Find My accessory: validate the UUID (16 bytes) and token
 * (non-empty) sizes, then save the UUID, the token (padded to 1024 bytes) and,
 * when present, the serial. Publish 0 on success, 1 on any failure.
 *
 * Payload layout (offsets from the message base, payload starts at +5):
 *   +0x05 u16 serial size   +0x07 serial bytes
 *   +0x17 u16 UUID size (must be 0x10)   +0x19 UUID (16 bytes)
 *   +0x29 u16 token size    +0x2b token bytes
 * ========================================================================= */
void od_set_fmna_provisioning(const uint8_t *req)
{
    const char *err    = NULL;
    uint8_t     result = 1;                 /* default: failure */
    uint16_t    token_size;

    if (*(const uint16_t *)(req + 0x17) != 0x10) {
        err = S_UUID_SIZE;
    } else if ((token_size = *(const uint16_t *)(req + 0x29)) == 0) {
        err = S_TOKEN_SIZE;
    } else if (settings_store("fmna_provisioning_998", req + 0x19, 0x10) < 0) {
        err = S_SAVE_UUID;
    } else {
        uint8_t token[0x400];

        ble_memset(token, 0, sizeof token);
        ble_memcpy(token, req + 0x2b, token_size);
        if (settings_store("fmna_provisioning_999", token, 0x400) < 0) {
            err = S_SAVE_TOKEN;
        } else {
            uint16_t serial_size = *(const uint16_t *)(req + 5);
            uint8_t  serial[0x10];
            int      ok = 1;

            ble_memset(serial, 0, sizeof serial);
            if (serial_size != 0) {
                ble_memcpy(serial, req + 7, serial_size);
                if (settings_store("fmna_provisioning_997", serial, 0x10) < 0) {
                    err = S_SAVE_SERIAL;
                    ok = 0;
                }
            }
            if (ok) {
                if ((g_prov_log->level & 7) > 2)
                    vm_log(g_prov_log, 3, S_PROV_OK);
                result = 0;                 /* success */
            }
        }
    }

    if (result != 0 && (g_prov_log->level & 7))
        vm_log(g_prov_log, 1, err);

    {
        uint8_t *msg = ssp2_msg_alloc(1, 0x36, SSP2_PUBLISH, 0);
        if (msg != NULL)
            msg[5] = result;
        app_node_submit(msg);
    }
}

/* =========================================================================
 * od_set_factory_reset  --  0x31ddc   (factory/reset, od 0x37 SET)
 *
 * On the confirmation value 1, wipe everything (settings, per-user state, DTCs,
 * FMNA pairing) and schedule the reset work (which performs the reboot).
 * ========================================================================= */
void od_set_factory_reset(const uint8_t *req)
{
    if (*(const uint32_t *)(req + 5) == 1) {
        settings_factory_reset();
        reset_user_state();
        dtc_clear_all();
        fmna_factory_reset();
        work_submit(g_reset_work);
    }
}

/* =========================================================================
 * od_set_welcome  --  0x3213c   (bike/welcome, od 0x10d SET)
 *
 * Play the welcome cue: power the handlebar actuator, reset the audio player,
 * and enqueue the welcome sound. (Ghidra name was vm_state_restore_distance,
 * which is a misnomer: this is the bike/welcome handler.)
 * ========================================================================= */
void od_set_welcome(const uint8_t *req)
{
    (void)req;
    actuator_power_domain_enable(4);
    audio_player_reset();
    audio_enqueue_play_cmd(g_welcome_sound, 0xe, 1, g_welcome_arg);
}
