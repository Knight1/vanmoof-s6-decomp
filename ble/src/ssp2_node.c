/*
 * ssp2_node.c  --  VanMoof S6 "ble" ECU (nRF52840, NCS 2.9.1 / Zephyr 3.7.99)
 *
 * The ble ECU's SSP2 topic node (OEM name "APP").
 *
 * The broker runs one internal node that owns and answers most of the bike's
 * topics. It is driven by two const tables in flash:
 *
 *   get/set table  @0x95620 .. 0x9598c  (12-byte rows)
 *       { uint16_t id; uint16_t pad; get_handler; set_handler; }
 *   publish table  @0x95458 .. 0x95620  (8-byte rows)
 *       { uint16_t id; uint16_t pad; publish_handler; }
 *
 * At start (app_node_attach) the node OWNs every get/set topic and SUBSCRIBEs to
 * every publish topic, so the broker routes those topics here. A message is
 * dispatched (app_node_dispatch) by walking the table that matches its type:
 * GET -> get handler, SET -> set handler, PUBLISH -> publish handler. The id
 * tables, per-row handlers and the topic names: docs/od-dispatch.md,
 * docs/topics.md.
 *
 * Behaviour-oriented reconstruction from Ghidra (image base 0xC000, Cortex-M4F);
 * not byte-identical. Self-contained: <stdint.h>/<stddef.h> + the externs below.
 */

#include <stdint.h>
#include <stddef.h>

#define SSP2_TYPE(m)   ((m)[0] & 7u)
#define SSP2_TOPIC(m)  (*(const uint16_t *)((m) + 1))

#define SSP2_PUBLISH    1
#define SSP2_SUBSCRIBE  2
#define SSP2_GET        4
#define SSP2_SET        5
#define SSP2_OWN        6

#define SSP2_EINVAL   (-22)   /* 0xffffffea */

/* ---- OD tables (const, in flash) ------------------------------------------ */
typedef void (*od_handler)(const uint8_t *msg);

struct od_rw_row {            /* 12 bytes */
    uint16_t   id;           /* +0x00 SSP2 topic id        */
    uint16_t   pad;          /* +0x02                      */
    od_handler get;          /* +0x04 read, NULL = none    */
    od_handler set;          /* +0x08 write, NULL = none   */
};

struct od_pub_row {          /* 8 bytes */
    uint16_t   id;           /* +0x00                      */
    uint16_t   pad;          /* +0x02                      */
    od_handler publish;      /* +0x04                      */
};

/* bounds are the exact literals the OEM loops use */
extern const struct od_rw_row  g_od_rw_table[];        /* 0x95620 */
extern const struct od_rw_row  g_od_rw_table_end[];    /* 0x9598c */
extern const struct od_pub_row g_od_pub_table[];       /* 0x95458 */
extern const struct od_pub_row g_od_pub_table_end[];   /* 0x95620 */

/* settings-loader function-pointer array run after registration (empty in
 * v1.8.8: start == end). */
extern void (*const g_od_loaders[])(void);             /* 0x9598c */
extern void (*const g_od_loaders_end[])(void);         /* 0x9598c */

/* ---- node object + SSP2 submit path --------------------------------------- */
/* node state block: +0x20 "attached" flag, +0x21 "started/owning" flag,
 * +0x1c the node's broker-client handle (its deliver vtable is at +0x18). */
extern uint8_t g_app_node[];                           /* 0x2011c20 */

/* ssp2_msg_alloc (0x77cfc): build an SSP2 control message {pool, topic, type,
 * qos}. app_node_submit (0x55564): hand it to the broker through the node's
 * client (+0x1c) deliver callback (+0x18), gated on the node's started flag
 * (+0x21). Shared with ble/src/ssp2_broker.c. */
extern uint8_t *ssp2_msg_alloc(unsigned pool, uint16_t topic,
                               uint8_t type, uint8_t qos);  /* 0x77cfc */
extern int      app_node_submit(void *msg);                 /* 0x55564 */

/* -------------------------------------------------------------------------
 * app_node_dispatch  --  0x554b4
 *
 * Route a message to the node's handlers: for every table row whose id equals
 * the message topic, call the handler for the message type (GET/SET from the
 * get/set table, PUBLISH from the publish table). A topic can have several rows.
 * ------------------------------------------------------------------------- */
int app_node_dispatch(void *node, void *arg, const uint8_t *msg)
{
    uint16_t topic;

    (void)node;
    (void)arg;
    if (msg == NULL)
        return SSP2_EINVAL;

    topic = SSP2_TOPIC(msg);

    switch (SSP2_TYPE(msg)) {
    case SSP2_GET: {
        const struct od_rw_row *r;
        for (r = g_od_rw_table; r < g_od_rw_table_end; r++)
            if (r->id == topic && r->get != NULL)
                r->get(msg);
        break;
    }
    case SSP2_SET: {
        const struct od_rw_row *r;
        for (r = g_od_rw_table; r < g_od_rw_table_end; r++)
            if (r->id == topic && r->set != NULL)
                r->set(msg);
        break;
    }
    case SSP2_PUBLISH: {
        const struct od_pub_row *r;
        for (r = g_od_pub_table; r < g_od_pub_table_end; r++)
            if (r->id == topic && r->publish != NULL)
                r->publish(msg);
        break;
    }
    default:
        break;
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * app_node_attach  --  0x555a4
 *
 * Register the node with the broker: SUBSCRIBE to every publish-table topic and
 * OWN every get/set-table topic (each as an SSP2 control message submitted
 * through the node's broker client), then run the settings loaders. Requires the
 * node to be attached (+0x20); sets "started".
 * ------------------------------------------------------------------------- */
int app_node_attach(void)
{
    const struct od_pub_row *p;
    const struct od_rw_row  *r;
    void (*const *ld)(void);

    if (g_app_node[0x20] == 0)
        return SSP2_EINVAL;

    g_app_node[0x21] = 1;

    for (p = g_od_pub_table; p < g_od_pub_table_end; p++)
        app_node_submit(ssp2_msg_alloc(0, p->id, SSP2_SUBSCRIBE, 0));

    for (r = g_od_rw_table; r < g_od_rw_table_end; r++)
        app_node_submit(ssp2_msg_alloc(0, r->id, SSP2_OWN, 0));

    for (ld = g_od_loaders; ld < g_od_loaders_end; ld++)
        if (*ld != NULL)
            (*ld)();

    return 0;
}

/* -------------------------------------------------------------------------
 * app_node_detach  --  0x55548
 *
 * Clear the node's "started" flag (stops it answering); fails if the node was
 * never attached.
 * ------------------------------------------------------------------------- */
int app_node_detach(void)
{
    if (g_app_node[0x20] != 0) {
        g_app_node[0x21] = 0;
        return 0;
    }
    return SSP2_EINVAL;
}
