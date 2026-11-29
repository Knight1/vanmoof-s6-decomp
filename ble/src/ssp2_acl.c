/*
 * ssp2_acl.c  --  VanMoof S6 "ble" ECU (nRF52840, NCS 2.9.1 / Zephyr 3.7.99)
 *
 * Access-control layer of the SSP2 broker.
 *
 * The phone-BLE and USB-serial transports each own a broker *client* that is
 * wrapped by this ACL layer (OEM log modules "acl_up" / "acl_down" / "acl").
 * Every message a client sends into the broker passes the UP handler
 * (ssp2_client_up_handler); every message the broker delivers to a client
 * passes the DOWN handler (ssp2_client_down_handler). Both gate on a per-role
 * access list (acl_check) and on a link-security requirement.
 *
 *   authentication  (0xff00, any type)  -> run the certificate login, then pick
 *                                          the role ACL + link-security needs
 *   security_updated(0xff02, GET)       -> publish the current security level
 *   everything else                     -> acl_check + link-security gate,
 *                                          forward into the broker or EACCES(-13)
 *
 * After a successful login the certificate 'r' byte (session+0x20) selects the
 * ACL: (r & 0xfc) is looked up in the role table @0x7f15c; (r & 3) adds a
 * link-security requirement. Full topic/role/ACL map: docs/topics.md.
 *
 * Connection object. Two views of the same per-connection block are used:
 *   - the UP handler and security-change path receive `cl` (= conn + 0x20);
 *   - the DOWN handler, broker and publish path receive `conn` (the base).
 * Offsets below are quoted relative to whichever pointer the OEM routine holds,
 * exactly as the decompiler shows them (faithful byte offsets, not a tidy
 * struct). Relative to conn:  +0x1c broker-ingress layer, +0x3c client-send
 * layer, +0x48 auth session (cert 'r' @ +0x68), +0xc0 auth state (2 = logged
 * in), +0xc8 link-security reached mask, +0xcc required mask, +0xd0 active ACL,
 * +0xd4 pre-login/default ACL.
 *
 * Behaviour-oriented reconstruction from Ghidra (image base 0xC000, Cortex-M4F);
 * not byte-identical. Self-contained: <stdint.h>/<stddef.h> + the externs below.
 */

#include <stdint.h>
#include <stddef.h>

/* ---- SSP2 message / types ------------------------------------------------- */
/* A message starts with [type | qos<<3 | retain<<4] at byte 0, topic (u16 LE)
 * at bytes 1..2. */
#define SSP2_TYPE(m)    ((m)[0] & 7u)
#define SSP2_TOPIC(m)   (*(const uint16_t *)((m) + 1))

#define SSP2_ACK         0
#define SSP2_PUBLISH     1
#define SSP2_SUBSCRIBE   2
#define SSP2_UNSUBSCRIBE 3
#define SSP2_GET         4
#define SSP2_SET         5
#define SSP2_OWN         6
#define SSP2_SYNC        7

#define TOPIC_AUTHENTICATION  0xff00
#define TOPIC_SECURITY_UPDATED 0xff02

/* ---- errno (negative) ----------------------------------------------------- */
#define SSP2_EACCES   (-13)    /* 0xfffffff3 : refused by ACL / link security   */
#define SSP2_ENODEV   (-32)    /* 0xffffffe0 : no next-layer callback           */
#define SSP2_ENOTSUP  (-134)   /* 0xffffff7a : transport has no link security   */

/* ---- field accessors (faithful raw offsets) ------------------------------- */
#define U8(p, off)   (*((uint8_t *)(p) + (off)))
#define U32(p, off)  (*(uint32_t *)((uint8_t *)(p) + (off)))
#define PTR(p, off)  (*(void **)((uint8_t *)(p) + (off)))
/* read a stored function pointer directly (no object->function cast) */
#define DELIVER_AT(p, off)  (*(ssp2_deliver_fn *)((uint8_t *)(p) + (off)))
#define RAISE_AT(p, off)    (*(ssp2_raise_fn *)((uint8_t *)(p) + (off)))

/* ---- access list ---------------------------------------------------------- */
/* An ACL entry: topic + a 5-bit permission mask. topic 0xffff ("allow_all")
 * matches every topic and type. Only 0x03 (R: subscribe+get) and 0x0f (RW: also
 * publish+set) occur in the tables; no entry grants OWN. */
struct acl_entry {
    uint16_t topic;    /* +0x00, 0xffff = allow_all                            */
    uint8_t  flags;    /* +0x02 bit0 SUB/UNSUB, 1 GET, 2 PUB, 3 SET, 4 OWN     */
    uint8_t  pad;      /* +0x03                                                */
};

/* A role ACL = {class, entries, count}. This whole struct is what the active
 * ACL pointer (conn+0xd0) points at, and it is a row of the role table. */
struct ssp2_acl {
    uint32_t klass;                   /* +0x00 role class (r & 0xfc)           */
    const struct acl_entry *entries;  /* +0x04                                 */
    uint32_t count;                   /* +0x08                                 */
};

/* Role table @0x7f15c: u32 count (7), then 7 {class, entries, count} rows.
 * class 0x04 Owner / 0x08 Guest / 0x10 Doctor / 0x20,0x30,0x40 allow_all /
 * 0x50 provisioning. */
extern const uint32_t        g_ssp2_role_count;    /* 0x7f15c */
extern const struct ssp2_acl g_ssp2_role_table[];  /* 0x7f160 */

/* ---- vendor / sibling externs --------------------------------------------- */
extern void *aem_event_alloc(int chan, int id, int sz);   /* 0x77cfc */
extern void  vmtp_pkt_unref(void *buf);                   /* 0x5661c */
extern void  ssp2_session_reset(void *conn);              /* 0x77670 */

/* The certificate-login handler (vmtp_auth.c). conn-handle, session, response
 * channel, record. Returns 0 while the exchange is still in progress or done,
 * non-zero on a hard error. */
extern int vmtp_auth_record_handler(void *conn_handle, uint8_t *session,
                                    void *rsp_chan, uint8_t *rec);  /* 0x56fd4 */

/* logging: the "acl" module logs "role not defined %d" on an unknown class. */
extern uint8_t *g_acl_log;                                /* DAT_00055448 (0x2003190) */
extern void vm_logf(void *mod, int level, const char *fmt, ...);  /* 0x6efea */

/* Deliver / forward callbacks are indirect through the layer vtables. */
typedef int (*ssp2_deliver_fn)(void *layer, void *arg, void *msg);
typedef int (*ssp2_raise_fn)(void *ops, void *chan, uint32_t mask);

/* -------------------------------------------------------------------------
 * acl_check  --  0x776d4
 *
 * Does `acl` permit `type` on `topic`? Walk the entries: an allow_all entry
 * (topic 0xffff) permits everything; otherwise the matching entry's flag bit
 * for the message type decides. Unknown type or no matching entry -> 0 (deny).
 * ------------------------------------------------------------------------- */
int acl_check(const struct ssp2_acl *acl, uint16_t topic, int type)
{
    uint32_t i;

    for (i = 0; i != acl->count; i++) {
        const struct acl_entry *e = &acl->entries[i];

        if (e->topic == 0xffff)
            return 1;                                   /* allow_all          */
        if (e->topic != topic)
            continue;

        switch (type) {
        case SSP2_SUBSCRIBE:
        case SSP2_UNSUBSCRIBE: return e->flags & 1;             /* bit0        */
        case SSP2_PUBLISH:     return (e->flags & 7) >> 2;      /* bit2        */
        case SSP2_GET:         return (e->flags & 3) >> 1;      /* bit1        */
        case SSP2_SET:         return (e->flags & 0xf) >> 3;    /* bit3        */
        case SSP2_OWN:         return (e->flags & 0x1f) >> 4;   /* bit4        */
        default:               return 0;
        }
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * ssp2_publish_security  --  0x7773e
 *
 * Publish the connection's current link-security level on topic 0xff02:
 * payload = [reached:u8, required:u8]. Sent straight down the response channel
 * (broker+0x1c -> chan, chan+0x1c -> ops, ops+0x18 -> deliver), then the event
 * is unref'd. `conn` is the connection base.
 * ------------------------------------------------------------------------- */
void ssp2_publish_security(void *conn, void *broker)
{
    uint8_t *ev = aem_event_alloc(2, TOPIC_SECURITY_UPDATED, 1);
    void *chan, *ops;
    ssp2_deliver_fn deliver;

    if (ev == NULL)
        return;

    ev[5] = (uint8_t)U32(conn, 0xc8);      /* reached mask  */
    ev[6] = (uint8_t)U32(conn, 0xcc);      /* required mask */

    chan = PTR(broker, 0x1c);
    ops  = PTR(chan, 0x1c);
    if (ops != NULL) {
        deliver = DELIVER_AT(ops, 0x18);
        if (deliver != NULL)
            deliver(ops, chan, ev);
    }
    vmtp_pkt_unref(ev);
}

/* -------------------------------------------------------------------------
 * ssp2_security_reached  --  0x7777c
 *
 * The transport reports that `mask` link-security bits are now satisfied: OR
 * them into the reached mask, re-publish the security level, then forward the
 * change to the broker's client-side callback (layer+0x14). `cl` = conn+0x20.
 * ------------------------------------------------------------------------- */
int ssp2_security_reached(void *cl, void *broker, uint32_t mask)
{
    void *conn = (uint8_t *)cl - 0x20;
    void *layer;
    ssp2_raise_fn cb;

    U32(cl, 0xa8) |= mask;                 /* reached mask (= conn+0xc8) */
    ssp2_publish_security(conn, broker);

    layer = PTR(cl, -4);                   /* = conn+0x1c */
    if (layer != NULL) {
        cb = RAISE_AT(layer, 0x14);
        if (cb != NULL)
            return cb(layer, conn, mask);
    }
    return SSP2_ENODEV;
}

/* -------------------------------------------------------------------------
 * ssp2_client_drop_owned  --  0x776ae
 * ssp2_client_drop_subs   --  0x77688
 *
 * Session teardown helpers used before a re-login: reset the auth session, then
 * ask the broker to drop this client's owned topics (layer+0x10) or its
 * subscriptions (layer+0xc). `cl` = conn+0x20; the broker layer is conn+0x1c.
 * ------------------------------------------------------------------------- */
int ssp2_client_drop_owned(void *cl)
{
    void *conn = (uint8_t *)cl - 0x20;
    void *layer;
    ssp2_deliver_fn cb;

    ssp2_session_reset(conn);
    layer = PTR(cl, -4);
    if (layer != NULL) {
        cb = DELIVER_AT(layer, 0x10);
        if (cb != NULL)
            return cb(layer, conn, NULL);
    }
    return SSP2_ENODEV;
}

int ssp2_client_drop_subs(void *cl)
{
    void *conn = (uint8_t *)cl - 0x20;
    void *layer;
    ssp2_deliver_fn cb;

    ssp2_session_reset(conn);
    layer = PTR(cl, -4);
    if (layer != NULL) {
        cb = DELIVER_AT(layer, 0xc);
        if (cb != NULL)
            return cb(layer, conn, NULL);
    }
    return SSP2_ENODEV;
}

/* -------------------------------------------------------------------------
 * ssp2_select_role  --  inlined tail of the up-handler
 *
 * After a login, set the link-security requirement from (cert_r & 3) and pick
 * the role ACL from (cert_r & 0xfc). An unknown class leaves the connection
 * with no ACL (every topic then refused) and logs "role not defined".
 * ------------------------------------------------------------------------- */
static void ssp2_select_role(void *cl)
{
    uint8_t cert_r = U8(cl, 0x48);         /* session+0x20 */
    uint8_t klass  = cert_r & 0xfc;
    uint32_t i;

    /* link-security required = 1 | ((r & 3) << 1) ; the base bit (1) is set in
     * the reached mask so only bits >=1 ever gate. */
    U32(cl, 0xac) |= (uint32_t)(cert_r & 3) << 1;
    U32(cl, 0xa8) |= 1;

    for (i = 0; i != g_ssp2_role_count; i++) {
        if (g_ssp2_role_table[i].klass == klass) {
            PTR(cl, 0xb0) = (void *)&g_ssp2_role_table[i];
            return;
        }
    }

    PTR(cl, 0xb0) = NULL;
    if ((g_acl_log[0] & 6) != 0)
        vm_logf(g_acl_log, 2, "role not defined %d", klass);
}

/* -------------------------------------------------------------------------
 * ssp2_acl_gate  --  inlined common path of the up-handler (LAB_000553f6)
 *
 * Forward an ordinary message into the broker iff the connection has an ACL,
 * the type is not SYNC, the ACL permits it, and the required link-security bits
 * (all but bit0) are reached. Otherwise EACCES.
 * ------------------------------------------------------------------------- */
static int ssp2_acl_gate(void *cl, void *conn, uint8_t *msg)
{
    void *acl = PTR(cl, 0xb0);
    void *layer;
    ssp2_deliver_fn recv;

    if (acl != NULL &&
        SSP2_TYPE(msg) != SSP2_SYNC &&
        acl_check(acl, SSP2_TOPIC(msg), (int)SSP2_TYPE(msg)) != 0 &&
        (U32(cl, 0xac) & 0xfffffffeu & ~U32(cl, 0xa8)) == 0) {

        layer = PTR(cl, -4);               /* broker ingress (= conn+0x1c) */
        if (layer != NULL) {
            recv = DELIVER_AT(layer, 0x18);
            if (recv != NULL)
                return recv(layer, conn, msg);
        }
        return SSP2_ENODEV;
    }
    return SSP2_EACCES;
}

/* -------------------------------------------------------------------------
 * ssp2_client_up_handler  --  0x552f8   (OEM "acl_up")
 *
 * Inbound side of an ACL-wrapped client (BLE phone / USB). `cl` = conn+0x20,
 * `broker` the response channel, `msg` the SSP2 message.
 * ------------------------------------------------------------------------- */
int ssp2_client_up_handler(void *cl, void *broker, uint8_t *msg)
{
    void *conn = (uint8_t *)cl - 0x20;
    uint16_t topic = SSP2_TOPIC(msg);
    int rc;

    if (topic == TOPIC_SECURITY_UPDATED) {
        if (SSP2_TYPE(msg) == SSP2_GET) {
            ssp2_publish_security(conn, broker);
            vmtp_pkt_unref(msg);
            return 0;
        }
        return ssp2_acl_gate(cl, conn, msg);
    }

    if (topic != TOPIC_AUTHENTICATION)
        return ssp2_acl_gate(cl, conn, msg);

    /* ---- authentication (0xff00) ---- */
    if (U8(cl, 0xa0) == 2) {               /* re-login: tear the old session down */
        ssp2_client_drop_owned(cl);
        ssp2_client_drop_subs(cl);
    }

    rc = vmtp_auth_record_handler(PTR(cl, 0x24), (uint8_t *)cl + 0x28, broker, msg);
    if (rc != 0)
        return rc;

    if (U8(cl, 0xa0) == 2) {               /* now fully logged in */
        ssp2_select_role(cl);
        ssp2_publish_security(conn, broker);

        /* ask the transport to raise the link to the required level; a transport
         * without link security (USB) answers -134 and the requirement drops to
         * the base bit only. */
        {
            void *chan = PTR(broker, 0x1c);
            void *ops  = PTR(chan, 0x1c);
            if (ops != NULL) {
                ssp2_raise_fn raise = RAISE_AT(ops, 0x14);
                if (raise != NULL &&
                    raise(ops, chan, U32(cl, 0xac)) == SSP2_ENOTSUP)
                    U32(cl, 0xac) = 1;
            }
        }
    } else {
        PTR(cl, 0xb0) = PTR(cl, 0xb4);     /* still pre-login: use default ACL */
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * ssp2_client_down_handler  --  0x777b0   (OEM "acl_down")
 *
 * Outbound side: the broker hands a message to the client. Once logged in and
 * link-secure it passes unfiltered; before that, only a PUBLISH whose topic has
 * the GET bit in the pre-login ACL is delivered. `conn` is the connection base;
 * delivery is forwarded to the client-send layer (conn+0x3c, slot +0x18) with
 * the client handle (conn+0x20).
 * ------------------------------------------------------------------------- */
int ssp2_client_down_handler(void *conn, void *unused, uint8_t *msg)
{
    void *layer;
    ssp2_deliver_fn send;

    (void)unused;

    if (U8(conn, 0xc0) == 2 &&
        (U32(conn, 0xcc) & 0xfffffffeu & ~U32(conn, 0xc8)) == 0) {
        /* authenticated + link-secure: deliver anything */
        layer = PTR(conn, 0x3c);
    } else {
        void *acl = PTR(conn, 0xd0);
        if (SSP2_TYPE(msg) != SSP2_PUBLISH ||
            acl == NULL ||
            acl_check(acl, SSP2_TOPIC(msg), SSP2_GET) == 0)
            return SSP2_EACCES;
        layer = PTR(conn, 0x3c);
    }

    if (layer == NULL)
        return SSP2_ENODEV;
    send = DELIVER_AT(layer, 0x18);
    if (send == NULL)
        return SSP2_ENODEV;
    return send(layer, (uint8_t *)conn + 0x20, msg);
}
