/*
 * ssp2_broker.c  --  VanMoof S6 "ble" ECU (nRF52840, NCS 2.9.1 / Zephyr 3.7.99)
 *
 * The SSP2 broker engine: the routing core of VanMoof's proprietary pub/sub
 * broker. It sits between the per-client access-control layer (ble/src/ssp2_acl.c)
 * and the on-device topic node (ble/src/ssp2_node.c):
 *
 *     client transport --(up)--> ssp2_acl gate --> ssp2_broker_recv
 *                                                        |  (enqueue)
 *                                                        v
 *                                                  ssp2_broker_thread
 *                                                        |  (route by type)
 *                                                        v
 *                                   ssp2_broker_deliver --> client->deliver (+0x18)
 *                                   which, for a client, is the ssp2_acl down-handler.
 *
 * The broker object (passed as `broker`) is a single RAM control block. Only the
 * fields this engine touches are modelled, by byte offset:
 *
 *   +0xdd  u8     started flag (recv rejects until set)
 *   +0xde  u8     running flag (thread loops while non-zero)
 *   +0xe0  ...    the inbound message queue (Zephyr k_queue; vendor)
 *   +0xf8  void*[16]   client table: one connection/client object per slot
 *   +0x138 u8[16]      per-client "monitor" flags (1 = also receive own publishes)
 *   +0x148 void*[16]   per-client trace/meta record pointers
 *   +0x188 ...    the ownership lock (Zephyr; vendor)
 *   +0x19c u16[0x8a]   per-topic subscriber masks (bit c = client c subscribed)
 *   +0x2b0 u8[0x8a]    per-topic owner (client index, 0xff = unowned)
 *   +0x33a u16         synced-clients mask (bit c = client c has SYNCed)
 *
 * Topics are addressed two ways: by their 16-bit id on the wire, and by a dense
 * dictionary index 0..0x89 into the tables above. g_ssp2_topic_table (@0x80514)
 * maps one to the other.
 *
 * A queued element is an 8-byte envelope followed by the SSP2 message. recv
 * stamps the envelope with the source client index (+4) and topic index (+6);
 * the SSP2 message proper begins at envelope+8:
 *   msg[0]       type (bits 0..2) | qos<<3 | retain<<4
 *   msg[1..2]    topic id (LE)
 *   msg[3..4]    payload length (LE)
 *   msg[5..]     payload
 * Topic ids inside OWN/SUBSCRIBE/SYNC payload lists are big-endian u16.
 *
 * Behaviour-oriented reconstruction from Ghidra (image base 0xC000, Cortex-M4F);
 * not byte-identical. Self-contained: <stdint.h>/<stddef.h> + the externs below.
 * Zephyr queue/lock/mem primitives and the logging/trace path are vendor, left
 * extern. OEM addresses are in each function's banner.
 */

#include <stdint.h>
#include <stddef.h>

/* ---- SSP2 message types (payload byte 0, low 3 bits) ---------------------- */
#define SSP2_ACK         0
#define SSP2_PUBLISH     1
#define SSP2_SUBSCRIBE   2
#define SSP2_UNSUBSCRIBE 3
#define SSP2_GET         4
#define SSP2_SET         5
#define SSP2_OWN         6
#define SSP2_SYNC        7

/* ---- broker object field offsets ------------------------------------------ */
#define BRK_STARTED   0xdd    /* u8  */
#define BRK_RUNNING   0xde    /* u8  */
#define BRK_MSGQ      0xe0    /* inbound queue */
#define BRK_CLIENTS   0xf8    /* void*[16] */
#define BRK_MONITOR   0x138   /* u8[16]  */
#define BRK_META      0x148   /* void*[16] */
#define BRK_LOCK      0x188   /* ownership lock */
#define BRK_SUBMASK   0x19c   /* u16[0x8a] */
#define BRK_OWNER     0x2b0   /* u8[0x8a], 0xff = unowned */
#define BRK_SYNCED    0x33a   /* u16 */

#define SSP2_NCLIENT  16
#define SSP2_NTOPIC   0x8au   /* dictionary size */

/* Error codes returned on the up path (negative errno, as the OEM uses them). */
#define SSP2_EINVAL   (-22)   /* 0xffffffea: unknown client (client_index) */
#define SSP2_ENOMSG   (-61)   /* 0xffffffc3: null message (recv) */
#define SSP2_EACCES   (-13)   /* 0xfffffff3 (ACL layer) */
#define SSP2_ENODEV   (-34)   /* 0xffffffde: dropped / no route */
#define SSP2_EPIPE    (-32)   /* 0xffffffe0 / 0xffffffffe0: client gone */
#define SSP2_ENOTCONN (-107)  /* 0xffffff95: not connected */
#define SSP2_EDROP    (-128)  /* 0xffffff80: client asked to be dropped */

/* ---- byte-offset accessors into the broker block -------------------------- */
#define BRK_U8(b, off)   (*((uint8_t  *)(b) + (off)))
#define BRK_U16(b, off)  (*(uint16_t *)((uint8_t *)(b) + (off)))
#define BRK_PTR(b, off)  (*(void    **)((uint8_t *)(b) + (off)))

/* A client's downward deliver callback lives at client+0x18. Read it as a
 * function pointer directly (matches the ssp2_acl.c idiom; no object->function
 * cast, so -Wpedantic stays clean). Signature: fn(client, broker, msg). */
typedef int (*ssp2_deliver_fn)(void *client, void *broker, const void *msg);
#define DELIVER_AT(p, off)  (*(ssp2_deliver_fn *)((uint8_t *)(p) + (off)))

/* ---- the topic dictionary (const, in flash @0x80514) ---------------------- */
extern const uint16_t g_ssp2_topic_table[];   /* SSP2_NTOPIC + 1 entries */

/* ---- vendor primitives (Zephyr / glue), left extern ----------------------- */
extern uint8_t *ble_pkt_buf_alloc(unsigned size);        /* msg buffer (+8 headroom) */
extern void     ble_pkt_buf_free(void *msg);             /* 0x5661c: unref, frees msg-8 */
extern void     ssp2_msgq_put(void *msgq, void *qelem);  /* 0x7a8aa: k_queue append */
extern void    *ssp2_msgq_get(void *msgq, uint32_t a,
                              uint32_t timeout, uint32_t c); /* 0x63280: k_queue get */
extern void     broker_lock(void *lock, uint32_t a,
                            uint32_t b, uint32_t c);      /* 0x63118 */
extern void     broker_unlock(void *lock);               /* 0x63208 */

/* OEM 0x7b2ba: small init/zero thunk (vendor); primes a poll event / zeroes a
 * record. OEM 0x7b45c: byte copy. OEM 0x76c74: CRC16. */
extern void     ssp2_rt_init(void *dst, int fill, unsigned len);
extern void     ssp2_rt_copy(void *dst, const void *src, unsigned len);
extern uint16_t ssp2_rt_crc16(const void *data, unsigned len);

/* logging / AEM trace (vendor). A log module's first word holds its enabled
 * level mask in the low 3 bits. */
struct vm_log_mod { uint32_t level; };
extern struct vm_log_mod *const g_ssp2_log;        /* DAT_00055ba4 */
extern struct vm_log_mod *const g_ssp2_log_alt;    /* DAT_00055d80 */
extern struct vm_log_mod *const g_ssp2_xport_log;  /* DAT_0005571c (recv) */
extern const char *const g_ssp2_fmt_owned;         /* "topic already owned" */
extern const char *const g_ssp2_fmt_badsync;       /* malformed SYNC */
extern const char *const g_ssp2_fmt_unktype;       /* unknown message type */
extern const char *const g_ssp2_fmt_empty_own;
extern const char *const g_ssp2_fmt_empty_sub;
extern void vm_logf(struct vm_log_mod *m, int level, const char *fmt, ...);
extern void vm_log (struct vm_log_mod *m, int level, const char *tok);
extern int  ssp2_xport_log_pub(struct vm_log_mod *m, int level, const void *tok,
                               unsigned type, unsigned len, void *ctx, void *msg);
extern void aem_trace_submit(struct vm_log_mod *m, uint32_t code,
                             const void *rec, int flag);
extern const void *const g_ssp2_tr_a;   /* opaque trace string tokens */
extern const void *const g_ssp2_tr_b;
extern const void *const g_ssp2_tr_sa;
extern const void *const g_ssp2_tr_sb;
extern const void *const g_ssp2_tr_sc;
extern const void *const g_ssp2_tr_sd;
extern const void *const g_ssp2_tr_flag0;
extern const void *const g_ssp2_tr_flag1;

/* The broker thread registers with a task-watchdog object and feeds it each
 * loop. The object holds a pointer to its ops vtable at +8 (vendor). */
struct ssp2_wd_ops {
    void  (*arm)(void *wd, int mode);        /* vtable +0x00 */
    void  *reserved;                         /* vtable +0x04 */
    void *(*reg)(void *wd, void *ev);        /* vtable +0x08 */
    void  (*feed)(void *wd, void *token);    /* vtable +0x0c */
};
extern void *const g_ssp2_broker_wd;         /* DAT_00055ba0 */

/* ssp2_msg_alloc (OEM 0x77cfc) and app_node_submit (OEM 0x55564): the SSP2
 * message constructor and the APP node's submit path. Shared with ssp2_node.c. */
extern uint8_t *ssp2_msg_alloc(unsigned pool, uint16_t topic,
                               uint8_t type, uint8_t qos);

/* forward decls (deliver <-> drop are mutually recursive via the queue) */
void ssp2_broker_drop_client(void *broker, unsigned client_idx);
static void ssp2_broker_drop_notify(void *broker, unsigned client_idx, uint8_t flag);
void ssp2_broker_forward_to_peers(void *broker, uint8_t *qe);
void ssp2_broker_sync_ack(void *broker, unsigned client_idx, uint8_t flag);

/* ---- small payload helpers ------------------------------------------------ */
static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

/* Append one topic id to a freshly-built OWN/SUBSCRIBE/SYNC packet, big-endian,
 * advancing the message length field (msg[3..4]). */
static void msg_put_topic_be(uint8_t *msg, uint16_t topic)
{
    uint16_t len = *(uint16_t *)(msg + 3);
    msg[len + 5]     = (uint8_t)(topic >> 8);
    *(uint16_t *)(msg + 3) = (uint16_t)(len + 2);
    msg[(uint16_t)(len + 1) + 5] = (uint8_t)topic;
}

/* =========================================================================
 * ssp2_topic_to_index  --  0x54790
 *
 * Linear lookup of a topic id in the dictionary. Returns the dense index
 * 0..0x89, or -1 if the topic is not in the table.
 * ========================================================================= */
int ssp2_topic_to_index(uint16_t topic)
{
    int i;

    for (i = 0; i < (int)SSP2_NTOPIC; i++)
        if (g_ssp2_topic_table[i] == topic)
            return i;
    return -1;
}

/* =========================================================================
 * ssp2_index_to_topic  --  0x547b0
 *
 * Inverse of ssp2_topic_to_index: dictionary index -> topic id. Accepts
 * indices 0..0x8a; returns -1 for anything larger.
 * ========================================================================= */
int ssp2_index_to_topic(unsigned index)
{
    if (index < SSP2_NTOPIC + 1)
        return g_ssp2_topic_table[index];
    return -1;
}

/* =========================================================================
 * ssp2_broker_client_index  --  0x7782a
 *
 * Find the client-table slot (0..15) holding `conn`, or -EINVAL if the
 * connection is not a registered broker client.
 * ========================================================================= */
int ssp2_broker_client_index(void *broker, void *conn)
{
    int i;

    for (i = 0; i < SSP2_NCLIENT; i++)
        if (BRK_PTR(broker, BRK_CLIENTS + i * 4) == conn)
            return (int)(int8_t)i;
    return SSP2_EINVAL;
}

/* =========================================================================
 * ssp2_broker_deliver  --  0x77920
 *
 * Hand one message down to client `client_idx` by invoking its deliver
 * callback (client+0x18) as fn(client, broker, msg). A missing client or
 * callback, a broken pipe (-EPIPE), or an explicit drop request (-EDROP)
 * evicts the client. Returns the callback's result.
 * ========================================================================= */
int ssp2_broker_deliver(void *broker, unsigned client_idx, void *msg)
{
    void *client = BRK_PTR(broker, BRK_CLIENTS + client_idx * 4);
    int r;

    if (client == NULL || DELIVER_AT(client, 0x18) == NULL) {
        ssp2_broker_drop_client(broker, client_idx);
        return SSP2_EPIPE;
    }

    r = DELIVER_AT(client, 0x18)(client, broker, msg);
    if (r == SSP2_EPIPE) {
        ssp2_broker_drop_client(broker, client_idx);
        return SSP2_EPIPE;
    }
    if (r == SSP2_EDROP)
        ssp2_broker_drop_client(broker, client_idx);
    return r;
}

/* =========================================================================
 * ssp2_broker_drop_notify  --  0x77846
 *
 * Announce that a client went away: serialize its 16-byte meta record (with a
 * CRC16), wrap it as a PUBLISH on the presence topic 0x10, stamp the envelope
 * with a synthetic source (client 0xff), and enqueue it for the thread to route
 * to whoever subscribes to presence.
 * ========================================================================= */
static void ssp2_broker_drop_notify(void *broker, unsigned client_idx, uint8_t flag)
{
    uint8_t  record[23];   /* 0x17: [0..3] client idx, [4..5] CRC16, [6..21] meta, [22] flag */
    uint8_t *msg;
    int      idx;

    ssp2_rt_init(record, 0, sizeof record);
    /* record[0..3] = client index, record[4..5] = CRC16 of the 16-byte meta,
     * record[6..21] = the 16-byte meta record, record[22] = flag (per OEM). */
    *(uint32_t *)&record[0] = client_idx;
    record[sizeof record - 1] = flag;
    ssp2_rt_copy(&record[6], BRK_PTR(broker, BRK_META + client_idx * 4), 0x10);
    *(uint16_t *)&record[4] = ssp2_rt_crc16(&record[6], 0x10);

    msg = ssp2_msg_alloc(0x17, 0x10, SSP2_PUBLISH, 0);
    if (msg == NULL)
        return;

    ssp2_rt_copy(msg + 5, record, sizeof record);
    *(uint16_t *)(msg + 3) = sizeof record;

    idx = ssp2_topic_to_index(*(uint16_t *)(msg + 1));
    if (idx < 0) {
        ble_pkt_buf_free(msg);
        return;
    }
    *(int16_t *)(msg - 2) = (int16_t)idx;   /* envelope topic index */
    msg[-4] = 0xff;                          /* envelope source = synthetic */
    ssp2_msgq_put((uint8_t *)broker + BRK_MSGQ, msg - 8);
}

/* =========================================================================
 * ssp2_broker_drop_client  --  0x778e0
 *
 * Evict a client: clear its bit from every per-topic subscriber mask, release
 * every topic it owned (owner -> 0xff), clear its synced bit, then publish the
 * presence update.
 * ========================================================================= */
void ssp2_broker_drop_client(void *broker, unsigned client_idx)
{
    uint16_t clear = (uint16_t)~(1u << (client_idx & 0xff));
    unsigned i;

    for (i = 0; i < SSP2_NTOPIC; i++) {
        BRK_U16(broker, BRK_SUBMASK + i * 2) &= clear;
        if (BRK_U8(broker, BRK_OWNER + i) == client_idx)
            BRK_U8(broker, BRK_OWNER + i) = 0xff;
    }
    BRK_U16(broker, BRK_SYNCED) &= clear;

    ssp2_broker_drop_notify(broker, client_idx, 0);
}

/* =========================================================================
 * ssp2_broker_set_subscription  --  0x77a06
 *
 * Apply a SUBSCRIBE/UNSUBSCRIBE: set (add != 0) or clear the originating
 * client's bit in the subscriber mask of the message's topic index, plus every
 * topic id listed in the payload. On a SUBSCRIBE, forward it to synced peers.
 * `qe` is the envelope; the client index is envelope[4], topic index [6],
 * message type [8], payload length [0xb], payload list [0xd].
 * ========================================================================= */
void ssp2_broker_set_subscription(void *broker, uint8_t *qe, int add)
{
    uint8_t  client = qe[4];
    uint16_t bit    = (uint16_t)(1u << client);
    uint16_t topic_idx = *(uint16_t *)(qe + 6);
    uint16_t len;
    unsigned off;

    broker_lock((uint8_t *)broker + BRK_LOCK, 0xffffffff, 0xffffffff, 0);

    if (topic_idx != 0) {
        uint16_t *m = &BRK_U16(broker, BRK_SUBMASK + topic_idx * 2);
        *m = add ? (uint16_t)(*m | bit) : (uint16_t)(*m & ~bit);
    }

    len = *(uint16_t *)(qe + 0xb);
    for (off = 0; off < len; off += 2) {
        int idx = ssp2_topic_to_index(be16(qe + 0xd + off));
        if (idx >= 0) {
            uint16_t *m = &BRK_U16(broker, BRK_SUBMASK + idx * 2);
            *m = add ? (uint16_t)(*m | bit) : (uint16_t)(*m & ~bit);
        }
    }

    broker_unlock((uint8_t *)broker + BRK_LOCK);

    if ((qe[8] & 7) == SSP2_SUBSCRIBE)
        ssp2_broker_forward_to_peers(broker, qe);
}

/* =========================================================================
 * ssp2_broker_forward_to_peers  --  0x7795a
 *
 * Relay a control message (OWN / SUBSCRIBE) to every *other* client that has
 * SYNCed, so peers learn of ownership and subscription changes.
 * ========================================================================= */
void ssp2_broker_forward_to_peers(void *broker, uint8_t *qe)
{
    uint8_t  origin = qe[4];
    unsigned c;

    /* re-read the synced mask each pass: a failed deliver can drop a peer and
     * clear its bit while we iterate. */
    for (c = 0; c < SSP2_NCLIENT; c++)
        if ((int)c != origin && (BRK_U16(broker, BRK_SYNCED) & (1u << c)))
            ssp2_broker_deliver(broker, c, qe + 8);
}

/* =========================================================================
 * ssp2_broker_sync_ack  --  0x557a8
 *
 * After servicing a client's SYNC, build and deliver a SYNC (type 7) reply
 * carrying the single ack flag back to that client.
 * ========================================================================= */
void ssp2_broker_sync_ack(void *broker, unsigned client_idx, uint8_t flag)
{
    uint8_t *msg;

    if ((g_ssp2_log->level & 7) > 2) {
        const void *rec[5];
        rec[0] = g_ssp2_tr_sa;
        rec[1] = g_ssp2_tr_sb;
        rec[2] = BRK_PTR(broker, BRK_META + client_idx * 4);
        rec[3] = (const void *)(uintptr_t)client_idx;
        rec[4] = (const void *)(uintptr_t)0x200;
        aem_trace_submit(g_ssp2_log, 0x24c0, rec, 0);
    }

    msg = ssp2_msg_alloc(1, 0, SSP2_SYNC, 0);
    msg[5] = flag;
    ssp2_broker_deliver(broker, client_idx, msg);
    ble_pkt_buf_free(msg);
}

/* =========================================================================
 * ssp2_broker_recv  --  0x5567c
 *
 * Broker ingress: the point the ACL up-handler forwards an accepted message
 * into. Validates the broker is up and the message non-empty, resolves the
 * source connection to a client index and the topic to a dictionary index,
 * then stamps the envelope and enqueues the message for the routing thread.
 *
 *   `conn`  the source connection (to resolve to a client slot)
 *   `ctx`   opaque transport context (passed through to the log path)
 *   `msg`   the SSP2 message (8 bytes of envelope headroom precede it)
 * ========================================================================= */
int ssp2_broker_recv(void *broker, void *ctx, uint8_t *msg)
{
    unsigned type;
    int      client, topic_idx;
    uint16_t len16;

    if (msg == NULL)
        return SSP2_ENOMSG;                 /* 0xffffffc3 */
    if (BRK_U8(broker, BRK_STARTED) == 0)
        return SSP2_EPIPE;                  /* broker not up */

    type = msg[0] & 7;
    /* ACK (0) is never ingressed; a GET must carry no payload (length 0). */
    if (type == SSP2_ACK ||
        (type == SSP2_GET && *(int16_t *)(msg + 3) != 0))
        return SSP2_ENOTCONN;

    client    = ssp2_broker_client_index(broker, ctx);
    topic_idx = ssp2_topic_to_index(*(uint16_t *)(msg + 1));

    if (topic_idx == 0) {
        /* topic index 0 = the broker's own control endpoint: a non-SYNC message
         * whose length is zero or odd (bit 0 set) is logged and dropped; only
         * SYNC, or an even non-zero length, is allowed through. */
        len16 = *(uint16_t *)(msg + 3);
        if ((len16 == 0 || (int)(len16 << 31) < 0) && type != SSP2_SYNC) {
            if ((g_ssp2_xport_log->level & 6) == 0)
                return SSP2_ENODEV;
            ssp2_xport_log_pub(g_ssp2_xport_log, 2, &g_ssp2_tr_a,
                               type, len16, ctx, msg);
            return SSP2_ENODEV;
        }
    } else if (topic_idx < 0) {
        return SSP2_ENODEV;                 /* unknown topic */
    }

    if (client < 0)
        return SSP2_ENODEV;                 /* unknown client */

    msg[-4] = (uint8_t)client;              /* envelope source client */
    *(int16_t *)(msg - 2) = (int16_t)topic_idx;
    ssp2_msgq_put((uint8_t *)broker + BRK_MSGQ, msg - 8);
    return 0;
}

/* =========================================================================
 * ssp2_broker_thread  --  0x5599c
 *
 * The broker's routing thread. Registers with a task watchdog, then drains the
 * inbound queue and routes each message by type over the subscriber masks and
 * the ownership table:
 *
 *   PUBLISH      -> deliver to every subscribed client (skip the publisher
 *                   unless it is a monitor)
 *   SUBSCRIBE    -> set the client's subscription bit(s)   (+ notify peers)
 *   UNSUBSCRIBE  -> clear the client's subscription bit(s)
 *   GET          -> register a subscription, then fall through to SET routing
 *   SET          -> deliver to the topic's owner
 *   OWN          -> claim ownership of the topic(s), then notify peers
 *   SYNC         -> replay current ownership + subscription state to the client
 *
 * Runs until the broker's running flag (+0xde) clears.
 * ========================================================================= */
void ssp2_broker_thread(void *broker)
{
    void *wd = g_ssp2_broker_wd;
    struct ssp2_wd_ops *const *ops = (struct ssp2_wd_ops *const *)((uint8_t *)wd + 8);
    uint8_t  wd_ev[16];
    void    *wd_token;
    void    *msgq = (uint8_t *)broker + BRK_MSGQ;

    ssp2_rt_init(wd_ev, 0, sizeof wd_ev);
    *(uint32_t *)(wd_ev + 4) = 20000;   /* task-watchdog timeout (ms) */
    wd_ev[0xc] = 2;                      /* channel flag */
    wd_token = (*ops)->reg(wd, wd_ev);
    (*ops)->arm(wd, 2);

    for (;;) {
        uint8_t *qe;
        uint8_t *msg;
        unsigned type;
        uint16_t topic_idx;

        /* block for the next message, feeding the watchdog each wakeup */
        do {
            if (BRK_U8(broker, BRK_RUNNING) == 0)
                return;
            qe = ssp2_msgq_get(msgq, 0, 0x8000, 0);
            (*ops)->feed(wd, wd_token);
        } while (qe == NULL);

        msg       = qe + 8;
        type      = msg[0] & 7;
        topic_idx = *(uint16_t *)(qe + 6);

        switch (type) {
        case SSP2_PUBLISH: {
            unsigned c;
            for (c = 0; c < SSP2_NCLIENT; c++) {
                int monitor = BRK_U8(broker, BRK_MONITOR + c) != 0;
                if ((monitor || (int)qe[4] != (int)c) &&
                    (BRK_U16(broker, BRK_SUBMASK + topic_idx * 2) & (1u << c))) {
                    int r = ssp2_broker_deliver(broker, c, msg);
                    if (r != 0 && (g_ssp2_log->level & 7)) {
                        const void *rec[5];
                        rec[0] = g_ssp2_tr_b;
                        rec[1] = g_ssp2_tr_a;
                        rec[2] = BRK_PTR(broker, BRK_META + c * 4);
                        rec[3] = (const void *)(uintptr_t)r;
                        rec[4] = (const void *)(uintptr_t)0x200;
                        aem_trace_submit(g_ssp2_log, 0x2440, rec, 0);
                    }
                }
            }
            break;
        }

        case SSP2_SUBSCRIBE:
            ssp2_broker_set_subscription(broker, qe, 1);
            break;

        case SSP2_UNSUBSCRIBE:
            ssp2_broker_set_subscription(broker, qe, 0);
            break;

        case SSP2_GET:
            ssp2_broker_set_subscription(broker, qe, 1);
            /* fall through: route to the topic owner like a SET */
            /* FALLTHRU */
        case SSP2_SET:
            if (topic_idx != 0) {
                int8_t owner = (int8_t)BRK_U8(broker, BRK_OWNER + topic_idx);
                if (owner != -1)
                    ssp2_broker_deliver(broker, (uint8_t)owner, msg);
            }
            break;

        case SSP2_OWN: {
            uint16_t len;
            unsigned off;

            broker_lock((uint8_t *)broker + BRK_LOCK, 0xffffffff, 0xffffffff, 0);
            if (topic_idx != 0) {
                uint8_t owner = BRK_U8(broker, BRK_OWNER + topic_idx);
                if (owner == 0xff || owner == qe[4])
                    BRK_U8(broker, BRK_OWNER + topic_idx) = qe[4];
                else if (g_ssp2_log->level & 7)
                    vm_logf(g_ssp2_log, 1, g_ssp2_fmt_owned, *(uint16_t *)(qe + 9));
            }
            len = *(uint16_t *)(qe + 0xb);
            for (off = 0; off < len; off += 2) {
                int idx = ssp2_topic_to_index(be16(qe + 0xd + off));
                if (idx >= 0) {
                    uint8_t owner = BRK_U8(broker, BRK_OWNER + idx);
                    if (owner == 0xff || owner == qe[4])
                        BRK_U8(broker, BRK_OWNER + idx) = qe[4];
                    else if (g_ssp2_log->level & 7)
                        vm_logf(g_ssp2_log, 1, g_ssp2_fmt_owned, be16(qe + 0xd + off));
                }
            }
            broker_unlock((uint8_t *)broker + BRK_LOCK);
            ssp2_broker_forward_to_peers(broker, qe);
            break;
        }

        case SSP2_SYNC:
            if (*(uint16_t *)(qe + 0xb) == 1) {
                uint8_t  client = qe[4];
                uint8_t  flag   = qe[0xd];
                uint8_t *pkt;
                unsigned i;

                if ((g_ssp2_log->level & 7) > 2) {
                    const void *rec[6];
                    rec[0] = g_ssp2_tr_sd;
                    rec[1] = g_ssp2_tr_sa;
                    rec[2] = flag ? g_ssp2_tr_flag1 : g_ssp2_tr_flag0;
                    rec[3] = BRK_PTR(broker, BRK_META + client * 4);
                    rec[4] = (const void *)(uintptr_t)client;
                    rec[5] = g_ssp2_tr_sc;
                    aem_trace_submit(g_ssp2_log, 0x30c0, rec, 0);
                }

                BRK_U16(broker, BRK_SYNCED) |= (uint16_t)(1u << client);

                /* OWN packet: every topic owned by someone *other* than client */
                pkt = ble_pkt_buf_alloc(0x114);
                pkt[0] = (uint8_t)((pkt[0] & 0xf0) | SSP2_OWN);
                pkt[1] = pkt[2] = pkt[3] = pkt[4] = 0;
                for (i = 0; i < SSP2_NTOPIC; i++) {
                    uint8_t owner = BRK_U8(broker, BRK_OWNER + i);
                    if (owner != 0xff && owner != client)
                        msg_put_topic_be(pkt, (uint16_t)ssp2_index_to_topic(i));
                }
                if (*(uint16_t *)(pkt + 3) == 0) {
                    if (g_ssp2_log_alt->level & 6)
                        vm_log(g_ssp2_log_alt, 2, g_ssp2_fmt_empty_own);
                } else {
                    ssp2_broker_deliver(broker, client, pkt);
                }
                ble_pkt_buf_free(pkt);

                /* SUBSCRIBE packet: every topic client is not subscribed to but
                 * at least one other client is. */
                pkt = ble_pkt_buf_alloc(0x114);
                pkt[0] = (uint8_t)((pkt[0] & 0xf0) | SSP2_SUBSCRIBE);
                pkt[1] = pkt[2] = pkt[3] = pkt[4] = 0;
                for (i = 0; i < SSP2_NTOPIC; i++) {
                    uint16_t mask = BRK_U16(broker, BRK_SUBMASK + i * 2);
                    if (mask != 0 && (mask & (1u << client)) == 0)
                        msg_put_topic_be(pkt, (uint16_t)ssp2_index_to_topic(i));
                }
                if (*(uint16_t *)(pkt + 3) == 0) {
                    if (g_ssp2_log_alt->level & 6)
                        vm_log(g_ssp2_log_alt, 2, g_ssp2_fmt_empty_sub);
                } else {
                    ssp2_broker_deliver(broker, client, pkt);
                }
                ble_pkt_buf_free(pkt);

                if (flag == 0)
                    ssp2_broker_sync_ack(broker, client, 1);
            } else if (g_ssp2_log->level & 7) {
                vm_log(g_ssp2_log, 1, g_ssp2_fmt_badsync);
            }
            break;

        default:
            if (g_ssp2_log_alt->level & 7)
                vm_logf(g_ssp2_log_alt, 1, g_ssp2_fmt_unktype, 0);
            break;
        }

        ble_pkt_buf_free(msg);
    }
}
