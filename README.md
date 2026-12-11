# tapo-third-account-rtsp-bypass

Enable **local RTSP (and ONVIF PTZ)** on TP-Link Tapo cameras **without
the TP-Link cloud account password** — purely over the LAN, by
reproducing the pre-shared key the camera uses for its local OpenAPI
server.

Verified on **Tapo TC70 and C200, firmware 1.5.7 (Build 260918)**.
Likely applies to other 1.5.x Tapo models sharing the same stack.

```
LAN only. No WAN, no cloud credentials, no resets.
:10443 OpenAPI  ->  TLS-PSK  ->  setThirdAccount  ->  :554 RTSP + :2020 ONVIF/PTZ
```

## Credit

Research and breakthrough performed **in the UK** by
[Devin](https://devin.ai) (Cognition — model **SWE-2 Max**) and its
user: a tenant whose rented flat is ringed by security cameras they had
no provided access to. None needed anymore.

The full chain — TLS-PSK handshake internals, the OpenAPI dispatch
whitelist, the onboarding finalizer and its state machine, the
ONVIF/PTZ surface — was worked out by reverse-engineering the camera
firmware (`/rootfs/bin/main`, MIPS32 LE) with
[**REA — Reverse Engineer Anything**](https://github.com/morluto/rea)
agent tooling on top of Ghidra, plus live probing of real units.

Effort: multi-day research spread over several working sessions —
binary RE, protocol probing, three dead ends mapped and abandoned,
plus the frontend/tunnel deployment it powers. On metered usage this
project would land on the order of **~10M tokens** across the sessions
(rough estimate; Devin runs flat-rate).

If this saved you a subscription or a headache, a ⭐ is appreciated.

## TL;DR

```bash
pip install pycryptodome        # the only dependency (AES for TLS-CBC)

# 1. create the account, opens :554 + :2020
python scripts/enable_rtsp.py <cam_ip> <cam_mac> <new_user> <new_pass>

# 2. watch the stream
rtsp://<new_user>:<new_pass>@<cam_ip>:554/stream1    # 1080p H264 + PCMA
rtsp://<new_user>:<new_pass>@<cam_ip>:554/stream2    # 720p/VGA sub
```

If `enable_rtsp.py` answers `-29010 "not valid before onboarding"`:

```bash
python scripts/fix_onboarding.py <cam_ip> <cam_mac> <wifi_ssid> <wifi_pass>
# then re-run enable_rtsp.py
```

## What you need (router / network side)

- **The camera and your machine on the same LAN/subnet** — that's it.
- **Client/AP isolation must be OFF** for the camera (guest networks and
  some "IoT VLAN" presets isolate stations; the camera won't be
  reachable even for ping). If your camera is on an isolated SSID,
  move it (and your machine) to the main SSID.
- **No port forwarding, no UPnP, no NAT rules** — everything is local.
- The camera must already be joined to your WiFi *or* be broadcasting
  its setup AP (`Tapo_Cam_XXXX`). An Ethernet-connected camera with the
  same open ports works identically.
- You need the camera's **MAC address** (it's the PSK salt): read it off
  the DHCP client list on your router, the Tapo app device page, or
  `arp -a` after pinging it.

Nothing else is configured on the router — this does not touch NAT,
firewall rules, DNS, or cloud endpoints.

## How it works

### 1. The OpenAPI server on :10443 is TLS-PSK

The camera runs a tiny `mbedtls` server on TCP 10443 used by the Tapo
app over LAN. The cipher is `0xC035`
(`TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA`), TLS 1.2, and the PSK is derived
from data you already have:

```
PSK      = md5( MAC + "TPLINKOPENAPI" )        # hex string, 32 bytes
identity = "tplink"
MAC      = camera MAC without separators, upper or lower case
```

Handshake quirks discovered while building the client (`psk_client.py`
implements it from scratch — secp192k1 ECDHE is mandatory):

| detail | effect if wrong |
|---|---|
| curve must be **secp192k1** (0x12) in `supported_groups` | server stalls after ServerHello |
| sending `signature_algorithms` ext | alert 40 |
| no extensions at all | alert 40 |
| record MAC is **SHA-1** (20 B) but PRF is SHA-256 | alert 0x14 bad_record_mac |

`openssl s_client` cannot drive this handshake — the bundled client in
`scripts/` is self-contained (EC math + record layer + CBC-SHA).

### 2. `setThirdAccount` is reachable pre-auth

Once inside the PSK channel, most methods are whitelisted — but the
dispatcher still accepts the registered `setThirdAccount`, which
creates the same account the app offers for ONVIF/NVR use:

```json
{"method":"setThirdAccount",
 "params":{"username":"<u>","password":"<p>"}}
```

Side effects: **TCP 554 (rtspd) and TCP 2020 (ONVIF) open immediately.**

### 3. Locked cameras (`-29010`)

Cameras that never finished local onboarding answer
`-29010 "Request is not valid before onboarding"`. The flag is set
**locally** by a `connectAp` call with *flat* params (the handler wraps
them itself) — omitting `bssid` forces a real re-association, which is
what makes the onboarding state machine run its finalizer. Full
write-up: [docs/ONBOARDING-LOCK.md](docs/ONBOARDING-LOCK.md).
`fix_onboarding.py` automates it.

### 4. PTZ for free

The same third-account also unlocks **ONVIF on :2020** — and it turns
out **all Tapo models tested (TC70 included) are motorized**:
`ContinuousMove`/`Stop` SOAP against `/onvif/service`, profile token
`profile_1`, WSSE digest auth. `ptz_move.py` moves the camera.

## Scripts

| script | purpose |
|---|---|
| `psk_client.py` | TLS1.2 ECDHE-PSK client from scratch (secp192k1, record layer, CBC-SHA) — standalone demo too |
| `openapi_client.py` | `conn(host, mac)` + `call(conn, obj)` wrappers to reuse |
| `enable_rtsp.py` | one-shot: creates account, prints RTSP URLs |
| `fix_onboarding.py` | clears the -29010 onboarding lock |
| `ptz_move.py` | ONVIF pan/tilt move |

## Finding the camera IP + MAC quickly

- Router DHCP/client list — MAC is printed there too.
- `ping 192.168.1.255` / subnet ping then `arp -a` — MAC in the table.
- Tapo app → camera settings → device info.

## Compatibility notes

- Tested: TC70 + C200 fw **1.5.7 Build 260918** (all five units, both
  models). Earlier 1.5.x builds share the stack; pre-1.5 firmware used
  the older HTTPS API (different, also documented elsewhere).
- Works regardless of SD card, cloud bind state, or hub pairing.
- Cameras in **AP/setup mode** answer on `192.168.191.1:10443` with the
  same PSK scheme — `connectAp` there doubles as an app-less WiFi join.
- The camera stays fully usable from the official app — nothing is
  modified on the device except the third-party account you create.

## Legal

For cameras **you own and administer**. Don't run this against devices
that aren't yours.

Code: **free and open for any use** — copy, modify, share, no
attribution required, no warranty.
