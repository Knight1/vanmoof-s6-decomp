/*
 * od_battery.c  --  VanMoof S6 "ble" ECU (nRF52840, NCS 2.9.1 / Zephyr 3.7.99)
 *
 * The battery / charger Object-Dictionary reader surface: the get/set handlers
 * the APP topic node (ble/src/ssp2_node.c) dispatches to for the power/battery
 * and power/charger topics. These are thin accessors over the battery state the
 * batt_mgmt / power_state engines maintain; the engines themselves are in
 * batt_mgmt.c, batt_telemetry.c, power_state*.c. Topics (1.8.8):
 *
 *   0x226 power/battery/cell          get  }
 *   0x227 power/battery/health        get  }  all four publish the battery
 *   0x228 power/battery/lifetime      get  }  state blob via ps_publish_state_evt2
 *   0x22b power/battery/info_request   get  }  (shared thunk, request code 0x40)
 *   0x22a power/battery/app_soc        get  -> the app-facing state-of-charge byte
 *   0x22d power/battery/max_charge_soc get/set u8 percent (0..100), persisted +applied
 *   0x24b power/charger/info_request   get  -> trigger a CAN info request to the charger
 *
 * Behaviour-oriented reconstruction from Ghidra (image base 0xC000, Cortex-M4F);
 * not byte-identical. Self-contained: <stdint.h>/<stddef.h> + the externs below.
 * OEM handler address is in each function's banner.
 */

#include <stdint.h>
#include <stddef.h>

#define SSP2_PUBLISH          1
#define BATT_MAX_CHARGE_SOC   0x58   /* byte offset in g_batt_mgmt */

/* ---- battery state (RAM) -------------------------------------------------- */
extern uint8_t g_batt_app_soc;   /* 0x200030e7: app-facing state-of-charge % */
extern uint8_t g_batt_mgmt[];    /* 0x2000a188: battery-manager block; +0x58 = max charge % */

/* ---- charger CAN descriptor (flash const) --------------------------------- */
/* g_charger_can_desc+0x10 is the CAN channel; g_charger_req_tmpl is the request
 * object the info-request is sent as. */
extern const uint8_t g_charger_can_desc[];     /* 0x7bb18 */
extern const void   *const g_charger_req_tmpl; /* pool 0x2a960 */

/* ---- SSP2 message path + shared helpers ----------------------------------- */
extern uint8_t *ssp2_msg_alloc(unsigned pool, uint16_t topic,
                               uint8_t type, uint8_t qos);   /* 0x77cfc */
extern int      app_node_submit(void *msg);                  /* 0x55564 */
/* od_build_publish3 (0x6c9d6): ssp2_msg_alloc(len, topic, PUBLISH) + copy data
 * (when non-NULL) into the payload; returns the message. A NULL-tolerant twin of
 * od_build_publish (0x6d4be). */
extern uint8_t *od_build_publish3(uint16_t topic, const void *data, unsigned len);

/* ---- battery / charger engine (other modules) ----------------------------- */
/* ps_publish_state_evt2 (named): publish the battery state blob for request code. */
extern void ps_publish_state_evt2(int code);
/* play_setting_saved (0x267d8): play the generic "setting saved" confirmation
 * sound (shared across setting writes, e.g. ride/range_estimator_params). */
extern void play_setting_saved(void);
/* vm_can_od_send (0x79b92): send an OD object over a CAN channel. */
extern int  vm_can_od_send(void *chan, const void *tmpl, const void *req, unsigned n);

/* forward decl (the setter echoes via the getter) */
void od_get_battery_max_charge_soc(const uint8_t *req);

/* =========================================================================
 * od_battery_info_request  --  0x6cafe
 *   (power/battery cell/health/lifetime/info_request, od 0x226/0x227/0x228/0x22b)
 *
 * All four battery-info topics funnel here: publish the battery state blob via
 * the shared power-state publisher (request code 0x40).
 * ========================================================================= */
void od_battery_info_request(const uint8_t *req)
{
    (void)req;
    ps_publish_state_evt2(0x40);
}

/* =========================================================================
 * od_get_battery_app_soc  --  0x2a70c   (power/battery/app_soc, od 0x22a GET)
 *
 * Publish the app-facing state-of-charge percent as a 4-byte value.
 * ========================================================================= */
void od_get_battery_app_soc(const uint8_t *req)
{
    int soc = g_batt_app_soc;

    (void)req;
    app_node_submit(od_build_publish3(0x22a, &soc, 4));
}

/* =========================================================================
 * od_get_battery_max_charge_soc  --  0x28ee8   (power/battery/max_charge_soc, 0x22d GET)
 *
 * Publish the max-charge-% limit (g_batt_mgmt+0x58) as a 4-byte value.
 * ========================================================================= */
void od_get_battery_max_charge_soc(const uint8_t *req)
{
    uint8_t *msg = ssp2_msg_alloc(4, 0x22d, SSP2_PUBLISH, 0);

    (void)req;
    if (msg != NULL)
        *(uint32_t *)(msg + 5) = g_batt_mgmt[BATT_MAX_CHARGE_SOC];
    app_node_submit(msg);
}

/* =========================================================================
 * od_set_battery_max_charge_soc  --  0x28f10   (power/battery/max_charge_soc, 0x22d SET)
 *
 * Accept a 0..100 percent, store it, echo it, and play the setting-saved sound.
 * ========================================================================= */
void od_set_battery_max_charge_soc(const uint8_t *req)
{
    if (req[5] < 0x65) {                 /* 0..100 */
        g_batt_mgmt[BATT_MAX_CHARGE_SOC] = req[5];
        od_get_battery_max_charge_soc(req);
        play_setting_saved();
    }
}

/* =========================================================================
 * od_charger_info_request  --  0x2a938   (power/charger/info_request, od 0x24b GET)
 *
 * Trigger a fresh charger-info read by sending an OD info-request object to the
 * charger over its CAN channel (not a local publish).
 * ========================================================================= */
void od_charger_info_request(const uint8_t *req)
{
    uint32_t request[3];

    (void)req;
    request[0] = 4;        /* info-request descriptor */
    request[1] = 0;
    request[2] = 0;
    vm_can_od_send(*(void *const *)(g_charger_can_desc + 0x10),
                   g_charger_req_tmpl, request, 5);
}
