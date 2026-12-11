#!/usr/bin/env python3
"""
fix_onboarding.py — unlocks a camera stuck at
-29010 "Request is not valid before onboarding".

Root cause (reversed from fw 1.5.7 /rootfs/bin/main): the camera is
cloud-bound but /system/onboarding_status[0]==0. The onboarding task
only runs its finalizer (set_onboarding_finished) after a REAL wifi
association transition — connectAp on an already-associated camera is
a no-op. Omitting `bssid` forces a fresh re-association to the same AP
-> state machine advances -> flag=1, entirely local, no cloud needed.

The camera drops off the LAN for ~5-15 s while re-associating and comes
back on the same AP. Nothing is reset and no config is lost.

    python fix_onboarding.py <cam_ip> <cam_mac> <home_ssid> <wpa_password>

Then run enable_rtsp.py again.
"""
import sys, time, socket
sys.path.insert(0, __file__.rsplit('\\', 1)[0].rsplit('/', 1)[0])
from openapi_client import conn, call

IP, MAC, SSID, WPA = sys.argv[1:5]

def cc(m, p, tries=5, t=8):
    last = ''
    for _ in range(tries):
        try:
            c = conn(IP, MAC)
            return call(c, {'method': m, 'params': p}, timeout=t)
        except Exception as e:
            last = repr(e)[:90]; time.sleep(4)
    return ('EXC ' + last).encode()

# FLAT params — the handler wraps them into onboarding.connect itself.
# auth=4 == WPA2-PSK (check your AP: 0=open 1=wep 3=wpa 4=wpa2).
# NO bssid -> forces a real re-association.
r = cc('connectAp', {'ssid': SSID, 'auth': 4, 'password': WPA})
print('connectAp ->', r[:160])

for i in range(4):
    time.sleep(12)
    r = cc('setThirdAccount', {'username': 'rtsp_probe', 'password': 'probe1234'})
    print('probe setThirdAccount ->', r[:160])
    s = socket.socket(); s.settimeout(2)
    up = s.connect_ex((IP, 554)) == 0; s.close()
    print('554:', up)
    if up or b'"errCode":0' in r:
        print('UNLOCKED. Now run enable_rtsp.py to set your real account.')
        break
