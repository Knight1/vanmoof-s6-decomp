# ble - SSP2 broker topics (phone BLE, USB, modem)

Reference for every topic the S6 `ble` ECU routes: per-role access, the node
that answers it and the payload format. Primary source is `ble.bin`
v1.12.1.5640 (build 5640), compared with v1.2.5.4153, v1.3.1.4406 and
v1.8.8.4974. Topic names come from the modem topic dictionary (1.12.1
`modem.bin`: key table va `0x5e6bc`, code table va `0x5f7d8`, 144 entries).
Addresses are image addresses: ble base `0xC000`, modem base `0x10000`,
motor_control base `0x08002000`. 1.8.8 addresses are given where they differ.

The earlier notes said the S6 does not enforce certificate roles on the bike.
That was wrong: the broker checks every message from a USB or BLE connection
against a per-role access list (ACL).

## Transport

The phone (one GATT characteristic, UUIDs as in vanmoof-ble
`utils/s6_protocol.py`) and USB serial carry the same SSP2 messages:

    [id:1][type | qos << 3 | retain << 4][topic:2 LE][length:2 LE][payload][crc16-modbus:2 LE]

Message types: 0 ACK, 1 PUBLISH, 2 SUBSCRIBE, 3 UNSUBSCRIBE, 4 GET, 5 SET,
6 OWN, 7 SYNC.

## Broker and clients

The ble ECU runs the broker (1.8.8 core `0x559a0`, message-type switch
`0x55a1c`). Clients registered at boot (1.12.1 `0x25d58`..`0x25f08`,
`0x352a6`, `0x5b5b6`):

| Client | ACL | Notes |
|---|---|---|
| `USB` | yes | pre-login ACL 1.12.1 `0x828ec`, 1.8.8 `0x7cfb0` |
| `MODEM` | no | trusted, the nRF91 cloud gateway |
| `BLE` (2 slots) | yes | phone connections; pre-login ACL 1.12.1 `0x828e0`, 1.8.8 none |
| `APP` | no | the ble ECU's own object-dictionary node |
| `BACKEND` | no | 1.12.1 only: sends the inner message of a verified `ble/message` |

Routing (1.8.8 `0x55a1c`):

- SUBSCRIBE and UNSUBSCRIBE set or clear the client's bit in the per-topic
  subscriber mask.
- GET sets that bit as well (a GET also subscribes) and is forwarded to the
  topic owner, which answers with a PUBLISH.
- SET is forwarded to the topic owner.
- PUBLISH goes to every subscriber except the sender.
- OWN registers the sender as owner ("attempting to override ownership for
  topic 0x%04x!" if another client owns it).
- A topic that is not in the broker dictionary (topic to index, 1.8.8
  `0x54790`) is dropped. GET or SET on a topic without an owner gets no answer.

> **Reconstructed to C:** the routing thread and its helpers are in
> [`../src/ssp2_broker.c`](../src/ssp2_broker.c) (1.8.8, base `0xC000`). The
> broker holds the state this table describes as per-topic arrays indexed by a
> dense dictionary index (`ssp2_topic_to_index` `0x54790`): subscriber masks at
> `broker+0x19c` (0x8a x u16, bit c = client c subscribed), the owner table at
> `broker+0x2b0` (0x8a x u8, 0xff = unowned), the 16-slot client table at
> `broker+0xf8`, and a synced-clients mask at `broker+0x33a`. SYNC replays the
> current ownership + subscription state back to a (re)connecting client.
> Delivery runs through each client's `+0x18` callback, which for a phone/USB
> client is the `ssp2_acl` down-handler, so the ACL gate and the broker share one
> message path.

## Access control

> **Reconstructed to C:** the whole access-control layer is now in
> [`../src/ssp2_acl.c`](../src/ssp2_acl.c) (1.8.8, image base `0xC000`):
> `acl_check` `0x776d4`, `ssp2_client_up_handler` (OEM `acl_up`) `0x552f8`,
> `ssp2_client_down_handler` (OEM `acl_down`) `0x777b0`, `ssp2_publish_security`
> `0x7773e`, `ssp2_security_reached` `0x7777c`, and the pre-relogin teardown
> helpers `ssp2_client_drop_owned` `0x776ae` / `ssp2_client_drop_subs` `0x77688`.
> The role table is at `0x7f15c` (u32 count 7, then the 7 `{class, entries,
> count}` rows verified against the table above). The broker engine around it
> (`ssp2_broker_recv` `0x5567c`, the routing thread `ssp2_broker_thread`
> `0x5599c`) is now reconstructed too, in
> [`../src/ssp2_broker.c`](../src/ssp2_broker.c).

ACL-wrapped clients pass every incoming message through the client up-handler
(1.8.8 `0x552f8`, 1.12.1 `0x5b19c`):

1. `0xff00 authentication` (any type) and `0xff02 security_updated` (GET) are
   handled before the ACL. `0xff00` runs the certificate login
   (`vmtp_auth_record_handler`).
2. Any other message is refused with -13 (EACCES) when the connection has no
   ACL, when the type is SYNC, when `acl_check` fails, or when the link security
   required by the role is not reached.

Messages to the client (down-handler 1.8.8 `0x777b0`, 1.12.1 `0x7d1b6`) pass
unfiltered once the session is logged in and the link security is met. Before
that, only PUBLISH messages whose topic has the GET bit in the current ACL are
delivered.

`acl_check(acl, topic, type)` (1.8.8 `0x776d4`, 1.12.1 `0x7d0da`,
byte-identical): an ACL is `{u32 class, entry *entries, u32 count}`, an entry is
`{u16 topic, u8 flags, u8 pad}`. An entry with topic `0xffff` (`allow_all`)
allows every topic and type, OWN included. Flag bits: bit0 SUBSCRIBE and
UNSUBSCRIBE, bit1 GET, bit2 PUBLISH, bit3 SET, bit4 OWN. Only two values occur
in the tables: `0x03` (R: subscribe + get) and `0x0f` (RW: also publish +
set). No entry grants OWN.

### Role selection

After a successful login the certificate `r` byte (session +0x20, stored raw by
`cert_parse_into_session`) picks the ACL. `r & 0xfc` is looked up in the role
table (1.12.1 `0x84384`, 1.8.8 `0x7f15c`: u32 count 7, then 7 rows
`{class, entries, count}`). No match logs "role not defined %d" and leaves the
connection without an ACL, so every topic is refused. `r & 3` is a
link-security requirement, see below.

| Cert `r` (name) | Class | `r & 3` | ACL 1.12.1 (entries) | ACL 1.8.8 (entries) |
|---|---|---|---|---|
| `0x07` Owner | `0x04` | 3 | `0x86702` (110) | `0x80b3c` (104) |
| `0x0B` Guest (shared bike) | `0x08` | 3 | `0x8655e` (105) | `0x809b0` (99) |
| `0x11` Bike Doctor | `0x10` | 1 | `0x8638e` (116) | `0x807f8` (110) |
| `0x16` Bike Hunter | `0x14` | 2 | none, every topic refused | none |
| `0x37` QA Engineer | `0x34` | 3 | none, every topic refused | none |
| `0x42` R&D Engineer | `0x40` | 2 | `0x868ba` allow_all | `0x80cdc` allow_all |
| `0x20`-`0x23`, `0x30`-`0x33` | `0x20`, `0x30` | - | allow_all | allow_all |
| `0x50`-`0x53` | `0x50` | - | `0x861a6` (122) | `0x80628` (116) |

The role names are the cert-authority names known from the S5 (`ble-role-N`);
the S6 image has numbers only. Class `0x50` (provisioning and `factory/reset`
rights) has no known name. All four versions have the same 7 classes.

### Link security

After login the client sets its required mask to `1 | ((r << 1) & 6)` and asks
the transport to raise the link security. A transport without link security
(USB) answers -134 and the requirement drops to 1. The BLE transport reports the
reached level in its `security_changed` callback (1.12.1 `0x25844`): 0 for
security level 1 or lower, otherwise 6, or 2 when conn+0x51 is set and conn+0x50
is clear. Messages are refused until `required & ~1` is covered. Owner and Guest
certificates (`r & 3` = 3) therefore need an encrypted link that reports 6.
Bit `0x4` most likely means "encrypted with a stored bond" (not confirmed).

### Before login

| Client | 1.8.8 | 1.12.1 |
|---|---|---|
| BLE | nothing (only `authentication` and `security_updated` GET) | `ble/message` RW |
| USB | `ble/version`, `info/ecu_id`, `info/frame_id`, `info/bike_id` R | same, plus `ble/message` RW |

## Who answers a topic

> **Reconstructed to C:** the ble `APP` topic node is in
> [`../src/ssp2_node.c`](../src/ssp2_node.c) (1.8.8): `app_node_dispatch`
> `0x554b4` (GET/SET/PUBLISH table walk), `app_node_attach` `0x555a4` (OWN the
> get/set topics, SUBSCRIBE the publish topics at start) and `app_node_detach`
> `0x55548`. The per-row get/set/publish handlers live in `od_dispatch.c`,
> `vmtp_commands.c` and the subsystem modules (see [`od-dispatch.md`](od-dispatch.md)).

- ble APP node: GET/SET table 1.12.1 `0x9e5f0`..`0x9eaa0` (12-byte rows
  `{u16 topic, u16 0, get, set}`, 100 topics), 1.8.8 `0x95620`..`0x9598c`
  (73 rows). The dispatcher (1.12.1 `0x5b424`, 1.8.8 `0x554b4`) calls the get
  (type 4) or set (type 5) of every matching row. At start the node sends OWN
  for every row and SUBSCRIBE for every row of its PUBLISH table (1.12.1
  `0x9e3d0`..`0x9e5f0`, 8-byte rows `{u16 topic, u16 0, handler}`; 1.8.8
  `0x95458`..`0x95620`). Rows without get and set (for example `ride/speed`)
  are topics the node owns but only publishes.
- MODEM: its own GET/SET table (1.12.1 `modem.bin` va `0x780d8`, 25 rows).
- "none" in the table below: allowed by an ACL, but no handler in either table.
  A GET only subscribes, a SET is dropped.

In 1.8.8 the rows after the OD table (`0x9598c`..`0x959ec`) are not OD entries.
They are the settings loader table `{name, loader, 0}`: `audio`, `bell`, `btn`,
`color_map`, `ema_range_params`, `light_thresholds`, `lights`, `motor`. 1.12.1
has the same kind of table (`ema_range_params` at `0x9eae8`, `region_assist` at
`0x9eb18`).

## Payload formats

The CBOR codec (1.12.1 encode `0x5b880`, per-field `0x5b5ec`, decode
`0x5b71c`) converts between the in-memory struct and a CBOR array, driven by
per-topic format strings. PUBLISH formats come from `0x3ee1c(topic)`, SET
formats from `0x3f484(topic)`. Both are switch functions; the values below were
obtained by evaluating them for every topic. A format is
`<struct size>;<field>;<field>;...;`:

| Letter | Struct field | CBOR |
|---|---|---|
| `k` `l` `m` `n` | u8, u16, u32, u64 | unsigned int |
| `h` `i` `j` `o` | i8, i16, i32, i64 | int |
| `g` `f` | float32, float64 | float |
| `bN` | u16 length + N-byte buffer | byte string (max N) |
| `cN` | u16 length + N-byte buffer | text string (max N) |
| `[N;...;]` | u16 count + up to N bytes of elements | array |

GET requests have no payload. Messages that the BACKEND node sends (see
`ble/message`) do not pass the codec: their payload is the raw struct.

## Topic table (1.12.1)

R = subscribe + get, RW = also publish + set, - = refused. Allow-all classes
(`0x2x`, `0x3x`, `0x4x`) may use every topic and are not listed. "Served by" is
the node with a handler; "ble, publish only" means the ble node owns the topic
but has no get or set handler, so values arrive as PUBLISH after a GET or
SUBSCRIBE.

| ID | Topic | Since | Owner 0x07 | Guest 0x0B | Doctor 0x11 | Class 0x50 | Served by | PUBLISH format | SET format |
|---|---|---|---|---|---|---|---|---|---|
| `0x0000` | `batch_operation` | 1.2.5 | - | - | - | - | broker (batch, not in any ACL) | - | - |
| `0x0001` | `ble/reset` | 1.2.5 | RW | - | RW | RW | ble set | - | `1;k;` |
| `0x0002` | `ble/ping` | 1.2.5 | RW | RW | RW | RW | ble set | `4;m;` | `4;m;` |
| `0x0003` | `ble/version` | 1.2.5 | R | R | R | R | ble get | `44;l;l;l;m;c32;` | - |
| `0x0004` | `ble/ftp/command` | 1.2.5 | - | - | RW | - | ble set | `13;k;m;m;m;` | `71;k;c64;m;` |
| `0x0005` | `ble/ftp/data` | 1.2.5 | RW | RW | RW | RW | ble set | `519;m;k;b512;` | `519;m;k;b512;` |
| `0x0006` | `ble/log` | 1.2.5 | - | - | - | - | ble set | `522;o;c512;` | `1;k;` |
| `0x0007` | `ble/shell` | 1.2.5 | - | - | - | - | ble set | `258;b256;` | `258;b256;` |
| `0x0008` | `ble/hwid` | 1.2.5 | R | R | R | R | ble get | `258;b256;` | - |
| `0x0010` | `ble/connection` | 1.2.5 | - | - | R | R | none | `23;m;c16;k;` | - |
| `0x0030` | `info/ecu_id` | 1.2.5 | R | R | R | RW | ble get+set | `18;c16;` | `18;c16;` |
| `0x0031` | `info/frame_id` | 1.2.5 | R | R | RW | RW | ble get+set | `18;c16;` | `18;c16;` |
| `0x0032` | `info/bike_id` | 1.2.5 | R | R | RW | RW | ble get+set | `18;c16;` | `18;c16;` |
| `0x0033` | `provisioning/region` | 1.2.5 | R | R | R | R | none | `14;c12;` | `14;c12;` |
| `0x0034` | `provisioning/server_public_key` | 1.2.5 | - | - | - | RW | none | `35;k;b32;` | `35;k;b32;` |
| `0x0035` | `provisioning/owner_public_key` | 1.2.5 | RW | - | - | - | none | `35;k;b32;` | `35;k;b32;` |
| `0x0036` | `provisioning/apple_fmna` | 1.2.5 | R | R | R | RW | ble get+set | `1;k;` | `1062;c16;b16;b1024;` |
| `0x0037` | `factory/reset` | 1.8.8 | - | - | - | RW | ble set | `4;m;` | `4;m;` |
| `0x0040` | `ble/message` | 1.12.1 | RW | RW | RW | RW | ble get+set | `60;b16;m;b32;j;` | `1148;b16;b16;b16;l;b1024;b64;` |
| `0x0050` | `ble/datetime` | 1.12.1 | R | R | R | R | ble get+set | `8;o;` | `8;o;` |
| `0x0100` | `bike/state` | 1.2.5 | R | R | R | R | ble get+set | `1;k;` | `1;k;` |
| `0x0101` | `bike/monitor` | 1.2.5 | RW | RW | RW | RW | ble get+set | `57;k;c16;c16;c16;k;k;` | `1;k;` |
| `0x0102` | `bike/dtc` | 1.2.5 | R | R | R | R | ble set | `13;l;k;l;o;` | `13;l;k;l;o;` |
| `0x0103` | `bike/dtc_list` | 1.2.5 | RW | RW | RW | RW | ble get+set | `258;[256;l;];` | `4;m;` |
| `0x0104` | `bike/dtc_clear` | 1.2.5 | RW | RW | RW | RW | ble set | - | `1;k;` |
| `0x010a` | `bike/service_mode` | 1.2.5 | - | - | RW | RW | ble set | - | `1;k;` |
| `0x010b` | `bike/can` | 1.2.5 | - | - | RW | RW | none | `14;m;b8;` | `14;m;b8;` |
| `0x010c` | `bike/state_operational` | 1.2.5 | RW | RW | RW | RW | ble set | - | `1;k;` |
| `0x010d` | `bike/welcome` | 1.2.5 | RW | RW | RW | RW | ble set | - | `1;k;` |
| `0x010e` | `bike/locate` | 1.8.8 | RW | RW | RW | RW | ble set | - | `1;k;` |
| `0x0110` | `ride/assist` | 1.2.5 | RW | RW | RW | RW | ble get+set | `1;k;` | `1;k;` |
| `0x0111` | `ride/summary` | 1.2.5 | R | R | R | R | none | `11;l;m;l;l;k;` | - |
| `0x0112` | `ride/speed` | 1.2.5 | R | R | R | R | ble, publish only | `4;m;` | - |
| `0x0113` | `ride/distance/odo` | 1.2.5 | R | R | RW | RW | ble get+set | `4;m;` | `4;m;` |
| `0x0114` | `ride/distance/trip` | 1.2.5 | R | R | R | R | ble get | `4;m;` | - |
| `0x0115` | `ride/distance/ecu` | 1.2.5 | - | - | - | - | ble get | `4;m;` | - |
| `0x0116` | `ride/motor_data` | 1.2.5 | R | R | R | R | ble, publish only | `8;l;l;l;l;` | - |
| `0x0117` | `ride/pedal_data` | 1.2.5 | R | R | R | R | ble, publish only | `8;l;l;l;l;` | - |
| `0x0118` | `ride/setting/walk_assist (was ride/settings/walk_assist)` | 1.8.8 | RW | RW | RW | RW | ble get+set | `1;k;` | `1;k;` |
| `0x0119` | `ride/estimated_range` | 1.8.8 | R | R | R | R | ble, publish only | `4;m;` | - |
| `0x011a` | `ride/range_estimator_params` | 1.8.8 | RW | RW | RW | RW | ble get+set | `40;g;g;g;g;g;g;g;g;g;g;` | `40;g;g;g;g;g;g;g;g;g;g;` |
| `0x0130` | `light/state` | 1.2.5 | R | R | R | R | ble get | `4;k;l;k;` | - |
| `0x0131` | `light/setting/mode` | 1.2.5 | RW | RW | RW | RW | ble get+set | `2;k;k;` | `2;k;k;` |
| `0x0132` | `light/setting/thresholds` | 1.2.5 | RW | RW | RW | RW | ble get+set | `4;l;l;` | `4;l;l;` |
| `0x013a` | `ambient_sensor/light (was light_sensor/state)` | 1.2.5 | R | R | R | R | ble get | `4;m;` | - |
| `0x013b` | `ambient_sensor/temperature` | 1.8.8 | R | R | R | R | ble get | `4;j;` | - |
| `0x0140` | `sound/setting/select` | 1.2.5 | RW | RW | RW | RW | none | `5;k;k;k;k;k;` | `5;k;k;k;k;k;` |
| `0x0141` | `sound/setting/volume` | 1.2.5 | RW | RW | RW | RW | ble get+set | `4;m;` | `4;m;` |
| `0x0142` | `sound/setting/bell` | 1.2.5 | RW | RW | RW | RW | ble get+set | `1;k;` | `1;k;` |
| `0x0143` | `sound/setting/bell2` | 1.3.1 | RW | RW | RW | RW | ble get+set | `1;k;` | `1;k;` |
| `0x0144` | `sound/setting/mute` | 1.2.5 | RW | RW | RW | RW | ble get+set | `4;m;` | `4;m;` |
| `0x0145` | `sound/play` | 1.2.5 | - | - | RW | RW | ble set | - | `36;c32;k;k;` |
| `0x0146` | `sound/remount_fs_rw` | 1.2.5 | - | - | RW | RW | ble set | `4;j;` | `4;m;` |
| `0x0150` | `animation/handlebar` | 1.2.5 | RW | RW | RW | RW | ble set | - | `1028;k;k;b1024;` |
| `0x0151` | `animation/colors` | 1.8.8 | R | R | R | RW | ble get+set | `16;m;m;m;m;` | `16;m;m;m;m;` |
| `0x0160` | `lock/state` | 1.2.5 | RW | RW | RW | RW | ble get+set | `1;k;` | `1;k;` |
| `0x0162` | `lock/setting/code` | 1.2.5 | RW | R | RW | RW | ble get+set | `4;m;` | `4;m;` |
| `0x0163` | `lock/touch_unlock` | 1.2.5 | RW | RW | - | - | ble set | `1;k;` | `4;j;` |
| `0x0164` | `backup_unlock_state` | 1.8.8 | R | R | R | R | ble, publish only | `1;k;` | - |
| `0x016a` | `elock/state` | 1.2.5 | R | R | R | R | ble get | `1;k;` | `1;k;` |
| `0x016b` | `elock/sensor` | 1.8.8 | R | R | R | R | ble get | `4;j;` | - |
| `0x0170` | `alarm/event` | 1.2.5 | R | R | R | R | ble get | `9;k;m;m;` | - |
| `0x0171` | `alarm/setting/sensitivity` | 1.2.5 | RW | R | RW | RW | ble get+set | `2;k;k;` | `2;k;k;` |
| `0x0172` | `alarm/setting/enabled` | 1.2.5 | RW | R | RW | RW | ble get+set | `1;k;` | `1;k;` |
| `0x0175` | `alarm/action/snooze` | 1.2.5 | RW | RW | RW | RW | ble set | - | `4;m;` |
| `0x0176` | `alarm/stolen` | 1.2.5 | RW | RW | RW | RW | ble get+set | `1;k;` | `1;k;` |
| `0x0180` | `motion/event` | 1.2.5 | R | R | R | R | ble, publish only | `4;m;` | - |
| `0x0190` | `button/event` | 1.2.5 | R | R | R | R | ble, publish only | `6;k;k;m;` | - |
| `0x0191` | `special_button/setting/mode` | 1.2.5 | RW | RW | RW | RW | ble get+set | `1;k;` | `1;k;` |
| `0x0192` | `special_button/event` | 1.2.5 | R | R | R | R | ble, publish only | `6;k;k;m;` | - |
| `0x01b0` | `update/upload` | 1.2.5 | RW | RW | RW | RW | ble set | `13;k;m;m;m;` | `71;k;c64;m;` |
| `0x01b1` | `update/info` | 1.2.5 | R | R | R | R | ble get | `36;c16;c16;` | - |
| `0x01b2` | `update/install` | 1.2.5 | RW | R | RW | RW | ble get+set | `32;k;k;m;c16;m;m;` | `35;c32;k;` |
| `0x01c0` | `motor_sensor/state` | 1.2.5 | R | R | R | R | ble, publish only | `8;l;m;i;` | - |
| `0x01c1` | `motor_control/data` | 1.2.5 | R | R | R | R | ble, publish only | `12;i;l;l;l;l;l;` | - |
| `0x01c2` | `motor_control/derating` | 1.2.5 | R | R | R | R | ble, publish only | `3;k;l;` | - |
| `0x01ca` | `motor_control/config (was motor_control/region)` | 1.2.5 | R | R | R | R | ble get+set | `514;b512;` | `514;b512;` |
| `0x01d0` | `power_control/pedal_data` | 1.2.5 | R | R | R | R | ble, publish only | `8;l;l;l;l;` | - |
| `0x01df` | `power_control/switches` | 1.12.1 | R | R | RW | RW | ble get+set | `1;k;` | `1;k;` |
| `0x0200` | `power/state` | 1.2.5 | R | R | R | R | ble get | `1;k;` | `1;k;` |
| `0x0201` | `power/event` | 1.2.5 | R | R | R | R | none | `1;k;` | - |
| `0x0202` | `power/shipping_mode` | 1.2.5 | RW | RW | RW | RW | ble set | - | `1;k;` |
| `0x0203` | `power/system_reboot` | 1.12.1 | RW | RW | RW | RW | ble set | - | `1;k;` |
| `0x0220` | `power/battery/status` | 1.2.5 | R | R | R | R | ble, publish only | `7;k;k;k;k;k;k;k;` | - |
| `0x0221` | `power/battery/capacity` | 1.2.5 | R | R | R | R | ble, publish only | `6;l;l;i;` | - |
| `0x0222` | `power/battery/charging` | 1.2.5 | R | R | R | R | ble, publish only | `16;i;l;i;l;i;i;l;l;` | - |
| `0x0223` | `power/battery/voltage` | 1.2.5 | R | R | R | R | ble, publish only | `6;l;l;l;` | - |
| `0x0224` | `power/battery/warning` | 1.2.5 | R | R | R | R | ble, publish only | `7;k;k;k;k;k;k;k;` | - |
| `0x0225` | `power/battery/temperature` | 1.2.5 | R | R | R | R | ble, publish only | `8;h;h;h;h;l;l;` | - |
| `0x0226` | `power/battery/cell` | 1.2.5 | R | R | R | R | ble get | `26;l;l;l;l;l;l;l;l;l;l;l;l;l;` | - |
| `0x0227` | `power/battery/health` | 1.2.5 | R | R | R | R | ble get | `8;i;i;i;i;` | - |
| `0x0228` | `power/battery/lifetime` | 1.2.5 | R | R | R | R | ble get | `13;l;l;l;l;k;l;l;` | - |
| `0x0229` | `power/battery/charge_time` | 1.12.1 | R | R | R | R | ble, publish only | `4;m;` | - |
| `0x022a` | `power/battery/app_soc` | 1.2.5 | R | R | R | R | ble get | `4;j;` | - |
| `0x022b` | `power/battery/info_request` | 1.2.5 | - | - | - | - | ble get | - | - |
| `0x022c` | `power/battery/state` | 1.2.5 | R | R | R | R | ble, publish only | `2;k;k;` | - |
| `0x022d` | `power/battery/max_charge_soc` | 1.2.5 | RW | RW | RW | RW | ble get+set | `4;m;` | `4;m;` |
| `0x0230` | `power/control/status` | 1.2.5 | R | R | R | R | ble get | `6;k;k;l;l;` | - |
| `0x0240` | `power/charger/status` | 1.2.5 | R | R | R | R | ble, publish only | `6;k;k;k;k;k;k;` | - |
| `0x0241` | `power/charger/output` | 1.2.5 | R | R | R | R | ble, publish only | `8;l;l;l;l;` | - |
| `0x024a` | `power/charger/state` | 1.2.5 | R | R | R | R | ble, publish only | `2;k;k;` | - |
| `0x024b` | `power/charger/info_request` | 1.2.5 | - | - | - | - | ble get | - | - |
| `0x0260` | `power/backup_battery/state` | 1.2.5 | R | R | R | R | ble get | `14;l;i;k;k;l;i;i;k;k;` | - |
| `0x0261` | `power/pre_shipping` | 1.2.5 | R | R | R | R | ble, publish only | `1;k;` | - |
| `0x0262` | `power/switches` | 1.12.1 | R | R | RW | RW | ble get+set | `1;k;` | `1;k;` |
| `0x0279` | `fmna/version` | 1.2.5 | R | R | R | R | ble get | `258;c256;` | - |
| `0x0280` | `fmna/state` | 1.2.5 | R | R | R | R | ble get | `4;k;k;k;k;` | - |
| `0x0281` | `fmna/setting/enabled` | 1.2.5 | RW | R | RW | RW | ble get+set | `1;k;` | `1;k;` |
| `0x0282` | `fmna/action/pair` | 1.2.5 | RW | - | - | RW | none | - | `1;k;` |
| `0x0283` | `fmna/action/factory_reset` | 1.2.5 | RW | - | RW | RW | none | - | `1;k;` |
| `0x0284` | `fmna/feature/enabled` | 1.8.8 | - | - | - | - | ble get+set | `1;k;` | `1;k;` |
| `0x1001` | `modem/reset` | 1.2.5 | RW | - | RW | RW | modem set | - | `1;k;` |
| `0x1002` | `modem/ping` | 1.2.5 | RW | RW | RW | RW | modem set | `4;m;` | `4;m;` |
| `0x1003` | `modem/version` | 1.2.5 | R | R | R | R | none | `44;l;l;l;m;c32;` | - |
| `0x1004` | `modem/ftp/command` | 1.2.5 | - | - | - | - | none | `13;k;m;m;m;` | `71;k;c64;m;` |
| `0x1005` | `modem/ftp/data` | 1.2.5 | - | - | - | - | none | `519;m;k;b512;` | `519;m;k;b512;` |
| `0x1006` | `modem/log` | 1.2.5 | RW | RW | RW | RW | modem set | `522;o;c512;` | `1;k;` |
| `0x1007` | `modem/shell` | 1.2.5 | - | - | - | RW | modem set | `258;b256;` | `258;b256;` |
| `0x1008` | `modem/hwid` | 1.2.5 | R | R | R | R | modem get | `258;b256;` | - |
| `0x100f` | `modem/echo` | 1.8.8 | - | - | - | - | modem set | `258;b256;` | `258;b256;` |
| `0x1100` | `modem/datetime` | 1.2.5 | R | R | R | R | modem get | `8;o;` | - |
| `0x1101` | `modem/info` | 1.2.5 | R | R | R | R | modem get | `80;c16;c16;c24;c16;` | - |
| `0x1102` | `modem/at_cmd` | 1.2.5 | - | - | RW | RW | modem set | `258;c256;` | `258;c256;` |
| `0x1103` | `modem/sms` | 1.2.5 | - | - | RW | RW | modem get | `186;c21;c161;` | `186;c21;c161;` |
| `0x1104` | `modem/state` | 1.2.5 | R | R | R | R | modem get | `87;k;k;j;j;m;m;i;c65;` | - |
| `0x1105` | `modem/cloud/connected` | 1.2.5 | R | R | R | R | modem get | `1;k;` | - |
| `0x1106` | `modem/connect` | 1.2.5 | - | - | RW | RW | modem get+set | `1;k;` | `1;k;` |
| `0x1107` | `modem/log_collector/enable` | 1.8.8 | R | R | RW | RW | modem get+set | `1;k;` | `1;k;` |
| `0x1110` | `provisioning/generate_key` | 1.2.5 | - | - | - | RW | modem get | `1027;k;c1024;` | - |
| `0x1111` | `provisioning/certificate` | 1.2.5 | - | - | - | RW | modem set | `35;k;b32;` | `1027;k;c1024;` |
| `0x1112` | `provisioning/mqtt_endpoint` | 1.2.5 | - | - | - | RW | modem get+set | `258;c256;` | `258;c256;` |
| `0x1120` | `modem/telemetry/flush` | 1.8.8 | - | - | - | - | modem set | `4;m;` | `4;m;` |
| `0x1140` | `modem/fmfu/mode` | 1.2.5 | - | - | - | - | modem set | `4;j;` | `1;k;` |
| `0x1141` | `modem/fmfu/write` | 1.2.5 | - | - | - | - | modem set | `4;j;` | `1031;k;m;b1024;` |
| `0x1142` | `modem/fmfu/verify` | 1.2.5 | - | - | - | - | modem set | `4;j;` | `1031;k;m;b1024;` |
| `0x1143` | `modem/fmfu/update` | 1.2.5 | - | - | - | - | modem set | `4;j;` | `1;k;` |
| `0x1200` | `modem/tracking/control` | 1.2.5 | R | R | R | RW | modem get+set | `1;k;` | `1;k;` |
| `0x1201` | `modem/tracking/location` | 1.2.5 | R | R | R | R | none | `25;k;f;f;f;` | - |
| `0x1202` | `modem/tracking/config` | 1.8.8 | R | R | R | RW | modem get+set | `15;k;k;k;m;j;m;` | `15;k;k;k;m;j;m;` |
| `0x2000` | `test` | 1.2.5 | RW | RW | RW | RW | none | `4;j;` | `4;j;` |
| `0xff00` | `authentication` | 1.2.5 | - | - | - | - | BLE/USB client (before ACL) | `258;b256;` | `258;b256;` |
| `0xff02` | `security_updated` | 1.2.5 | - | - | - | - | BLE/USB client (GET, before ACL) | `2;k;k;` | - |
| `0xff03` | `authentication_role` | 1.2.5 | - | - | - | - | internal (ble -> modem) | `4;m;` | - |
| `0xffff` | `allow_all` | 1.2.5 | - | - | - | - | ACL wildcard | - | - |

## Changes by version

Dictionary:

- 1.2.5.4153 -> 1.3.1.4406 (123 -> 124 entries): added `0x0143 sound/setting/bell2`; removed none; renamed none
- 1.3.1.4406 -> 1.8.8.4974 (124 -> 138 entries): added `0x0037 factory/reset`, `0x010e bike/locate`, `0x0118 ride/settings/walk_assist`, `0x0119 ride/estimated_range`, `0x011a ride/range_estimator_params`, `0x013b ambient_sensor/temperature`, `0x0151 animation/colors`, `0x0164 backup_unlock_state`, `0x016b elock/sensor`, `0x0284 fmna/feature/enabled`, `0x100f modem/echo`, `0x1107 modem/log_collector/enable`, `0x1120 modem/telemetry/flush`, `0x1202 modem/tracking/config`; removed none; renamed `0x013a` light_sensor/state -> ambient_sensor/light
- 1.8.8.4974 -> 1.12.1.5640 (138 -> 144 entries): added `0x0040 ble/message`, `0x0050 ble/datetime`, `0x01df power_control/switches`, `0x0203 power/system_reboot`, `0x0229 power/battery/charge_time`, `0x0262 power/switches`; removed none; renamed `0x0118` ride/settings/walk_assist -> ride/setting/walk_assist; `0x01ca` motor_control/region -> motor_control/config

ACLs:

**1.2.5.4153 -> 1.3.1.4406**

- Owner: `ride/distance/ecu` R -> -; `sound/setting/bell2` - -> RW
- Guest: `ride/distance/ecu` R -> -; `sound/setting/bell2` - -> RW
- Doctor: `ride/distance/ecu` R -> -; `sound/setting/bell2` - -> RW
- Class 0x50: `ride/distance/ecu` R -> -; `sound/setting/bell2` - -> RW

**1.3.1.4406 -> 1.8.8.4974**

- Owner: `bike/locate` - -> RW; `ride/settings/walk_assist` - -> RW; `ride/estimated_range` - -> R; `ride/range_estimator_params` - -> RW; `ambient_sensor/temperature` - -> R; `animation/colors` - -> RW; `backup_unlock_state` - -> R; `elock/sensor` - -> R; `modem/reset` - -> RW; `modem/ping` - -> RW; `modem/log_collector/enable` - -> R; `modem/tracking/config` - -> RW
- Guest: `ble/reset` RW -> -; `bike/locate` - -> RW; `ride/settings/walk_assist` - -> RW; `ride/estimated_range` - -> R; `ride/range_estimator_params` - -> RW; `ambient_sensor/temperature` - -> R; `animation/colors` - -> RW; `backup_unlock_state` - -> R; `elock/sensor` - -> R; `modem/ping` - -> RW; `modem/log_collector/enable` - -> R; `modem/tracking/config` - -> RW
- Doctor: `bike/locate` - -> RW; `ride/settings/walk_assist` - -> RW; `ride/estimated_range` - -> R; `ride/range_estimator_params` - -> RW; `ambient_sensor/temperature` - -> R; `animation/colors` - -> RW; `backup_unlock_state` - -> R; `elock/sensor` - -> R; `modem/reset` - -> RW; `modem/ping` - -> RW; `modem/log_collector/enable` - -> RW; `modem/tracking/config` - -> RW
- Class 0x50: `factory/reset` - -> RW; `bike/locate` - -> RW; `ride/settings/walk_assist` - -> RW; `ride/estimated_range` - -> R; `ride/range_estimator_params` - -> RW; `ambient_sensor/temperature` - -> R; `animation/colors` - -> RW; `backup_unlock_state` - -> R; `elock/sensor` - -> R; `modem/reset` - -> RW; `modem/ping` - -> RW; `modem/log_collector/enable` - -> RW; `modem/tracking/config` - -> RW

**1.8.8.4974 -> 1.12.1.5640**

- Owner: `ble/message` - -> RW; `ble/datetime` - -> R; `animation/colors` RW -> R; `power_control/switches` - -> R; `power/system_reboot` - -> RW; `power/battery/charge_time` - -> R; `power/switches` - -> R; `modem/tracking/control` RW -> R; `modem/tracking/config` RW -> R
- Guest: `ble/message` - -> RW; `ble/datetime` - -> R; `animation/colors` RW -> R; `power_control/switches` - -> R; `power/system_reboot` - -> RW; `power/battery/charge_time` - -> R; `power/switches` - -> R; `modem/tracking/control` RW -> R; `modem/tracking/config` RW -> R
- Doctor: `ble/message` - -> RW; `ble/datetime` - -> R; `animation/colors` RW -> R; `power_control/switches` - -> RW; `power/system_reboot` - -> RW; `power/battery/charge_time` - -> R; `power/switches` - -> RW; `modem/tracking/control` RW -> R; `modem/tracking/config` RW -> R
- Class 0x50: `ble/message` - -> RW; `ble/datetime` - -> R; `power_control/switches` - -> RW; `power/system_reboot` - -> RW; `power/battery/charge_time` - -> R; `power/switches` - -> RW


ble OD handlers, 1.8.8 -> 1.12.1: new get+set for `ble/message`, `ble/datetime`,
`sound/setting/volume`, `power_control/switches`, `power/switches`; new set for
`sound/remount_fs_rw`, `power/system_reboot`; `motor_control/config` (was
`motor_control/region`, whose 1.8.8 getter published one constant byte 0) now
has a real get and a set; `fmna/action/factory_reset` lost its ble set handler;
many publish-only topics (`power/battery/*`, `power/charger/*`, `motor_*`,
`button/event`, ...) are now owned by the ble node.

## `ble/message` (0x0040, new in 1.12.1)

A challenge-response channel for messages signed by VanMoof. It is RW for every
role and, on BLE and USB, usable before login.

State: context `0x20010848`. The BACKEND client is registered at `ctx+0x68`
(init `0x35260`). The 60-byte challenge block is at `0x20010906` (`ctx+0xbe`).

GET (`0x34ee4`):

1. Only while the BACKEND client is connected (flag `ctx+0xad`, set by
   `0x34eb4`, cleared by `0x34ec4`). Otherwise it logs "Not enabled" and does
   not answer.
2. 16 random bytes are written to `ctx+0xc0` by `entropy_get_entropy` (wrapper
   `0x42f50`) on the device `crypto@5002a000` (CryptoCell CC310 TRNG). On
   failure it logs "Unable to generate challenge" and does not answer.
3. `challenge_len = 16`; `expires_at = clock_gettime(CLOCK_REALTIME).tv_sec + 30`
   (`0x40a48`; left unchanged if the call fails).
4. A 30 s delayed work is (re)started (`0x20003978`, timeout `0xf0000` ticks at
   32768 Hz). Its handler `0x34ed4` zeroes the whole 60-byte block, so a later
   SET fails with "challenge expired".
5. The block is published on `0x0040`, format `60;b16;m;b32;j;` =
   `[challenge, expires_at, last_id, last_status]`.

SET (`0x35238` -> `0x34f8c`), format `1148;b16;b16;b16;l;b1024;b64;` =
`[id, challenge, ecu_id, topic, data, signature]`. Checks in order:

1. id 16 bytes, challenge 16, ecu_id at most 16, data at most 1024, signature at
   most 64, else "invalid message size" (-22).
2. Stored challenge length is 16, else "challenge expired" (-116).
3. Signature is 64 bytes, else "invalid signature size" (-22).
4. Ed25519 verify (`0x6d4a8`) of
   `id || challenge || ecu_id || 0x00 || topic (u16 LE) || data` against the
   32-byte public key at `0x9477d`, else "signature mismatch" (-22). If the
   0x47c-byte buffer cannot be allocated: "out of memory" (-12).
5. `challenge` equals the stored challenge, else "challenge mismatch" (-22).
6. `ecu_id` equals the bike's own ECU id (16 bytes compared, read by `0x2f8ec`),
   else "cannot get ecu_id" or "ecu_id mismatch" (-22).
7. A SET for `topic` with `data` as raw payload is sent into the broker by the
   BACKEND client, which has no ACL: "message accepted for topic %u" (status 0)
   or "failed to dispatch message for topic %u (err=%d)".

After every SET, accepted or not, the GET routine runs again: a new challenge is
published together with `last_id` (the request id) and `last_status`. Each
challenge can therefore be used once.

Notes:

- The key `94eddb03d8898edc0be2a588a45dc5983a7b400ddd3e8140adf09dd1860c7007` is
  also the certificate login key: `0x5b358` checks the 64-byte Ed25519 signature
  in front of every BLE certificate against it. 1.8.8 has the same 32 bytes at
  `0x8ceb3`.
- After boot (`0x35260` zeroes the block and sets `challenge_len = 16`) and
  before the first GET, the expected challenge is 16 zero bytes and no expiry
  timer runs.

## `motor_control/config` (0x01ca, `motor_control/region` before 1.12.1)

The configuration is split between the ble ECU and the motor controller.

ble side (1.12.1):

- GET (`0x27350`) publishes 72 bytes in a `b512`: the 52-byte `region_assist`
  block (RAM `0x20013c87`), then the 20-byte motor block read from motor object
  7 (RAM `0x20013c73`, read callback `0x2768c`). The name at offset 52 is the
  motor block's 12-byte name.
- SET (`0x273e4`, `app_motor_config_set`, "Setting motor control region and
  assist config") needs a `b512` of exactly 350 bytes:
  `[u8 unused][u8 flags][52 region_assist][296 motor blob]`, else "Size
  missmatch received: %d, required: %d".
  - flags bit0: `region_assist` is validated (`0x71562`). Invalid raises DTC
    `0x9025`. Valid clears it, copies the block to RAM and saves it to the file
    `/fs/settings/region_assist` (`0x59728`: `"%s/%s"` with `/fs/settings`,
    open write+create+truncate, write, close). The settings loader entry
    `region_assist` (`0x9eb18` -> `0x27571`) loads and validates it at boot.
  - flags bit1: only when the bike is operational and the motor is not in
    riding mode, else "Bike is not in operational state or motor in riding
    mode, aborting region update". The 296 bytes are written to motor object 8
    over vmtp (descriptor `0x9efd4`, object `0x90088d`). A failed write raises
    DTC `0x9026`.
  - flags == 1 on an operational bike: the selected 8-byte assist profile is
    written to motor object 3 (`0x26bd4`, descriptor `0x9ef2c`, object
    `0x90038d`).
- `region_assist` (52 bytes): a 12-byte header, then 5 profiles of 8 bytes
  `{u8 a 1..10, u8 b 0 or a..c, u8 c <= 60, u8 d >= 20, u16 speed <= 5300
  (0.01 km/h), u16 e <= 2000}`. Field meanings are open.

Motor side (motor-control 1.12.1, object table `0x0800d7ac`, 24-byte rows):

- The flash page `0x08001000` (flash area 3, offset `0x800`, 2 KB) holds
  `[u32 magic 0x864c91ed][12-byte name][8-byte limits]`.
- Object 7 (`0x0100078d`, read, 20 bytes, `0x800538c`) returns the 20 bytes at
  `0x08001004` if the magic is valid, else the built-in block at `0x0800ceec`:
  name `Default`, limits `05 28 2d 28 be 0a e8 03`.
- Object 3 (`0x0100038d`, write, 8 bytes, `0x8004b34`): the assist profile from
  the ble ECU is clamped field by field to the stored limits (`0x08001010`), or
  to the built-in ones, with hard ceilings 10, 60, 60, at least 20, 5300 and
  2000. With the built-in limits the speed field is capped at 2750 (27.50
  km/h). 1.8.8 instead rejected a speed above 2750 and had no objects 7 and 8.
- Object 8 (`0x0100088d`, write, 296 bytes, `0x8006364`): the blob is collected
  in RAM `0x2000138a` and checked: magic `0x864c91ed` (else -77); the motor's
  13-byte serial from its factory record (flash area 4, magic `FMMV`,
  `0x8005ef0`; missing: -61) must equal bytes 24..36 (else -13); bytes 40..295
  must be an RSA-2048 signature (e = 65537, modulus at `0x0800cc60`) over
  SHA-256 of bytes 0..39 (else -138). Then the page is erased and the first 24
  bytes (magic, name, limits) are programmed (flash errors: -14).
- Motor blob (296 bytes): `[0..3]` magic, `[4..15]` name, `[16..23]` limits,
  `[24..36]` motor serial, `[37..39]` unknown, `[40..295]` RSA signature.

So the region/assist profile set is stored on the ble ECU, and the motor's name
and hard limits are stored in the motor controller. The motor part can only be
changed with a VanMoof-signed blob made for that one motor.

## Open

- Meaning of the `region_assist` header and profile fields a..e, motor blob
  bytes 37..39, and the RSA padding check at the end of `0x80061a4`.
- Link-security bit `0x4` (bond or MITM).
- Which flags and blobs the backend sends for the app's region reset.
