#!/usr/bin/env python3
"""
enable_rtsp.py — creates a third-party account on a Tapo C200/TC70/etc
and opens RTSP :554 + ONVIF :2020. No cloud password needed.

    python enable_rtsp.py <cam_ip> <cam_mac_no_separators> <new_user> <new_pass>

Example:
    python enable_rtsp.py 192.168.1.64 A1B2C3D4E5F6 viewer Str0ng!Pass

If the camera answers -29010 "not valid before onboarding", run
fix_onboarding.py first (see docs/ONBOARDING-LOCK.md).
"""
import sys, hashlib, socket, time
sys.path.insert(0, __file__.rsplit('\\', 1)[0].rsplit('/', 1)[0])
from openapi_client import conn, call

IP, MAC = sys.argv[1], sys.argv[2]
USER = sys.argv[3] if len(sys.argv) > 3 else 'viewer'
PWD = sys.argv[4] if len(sys.argv) > 4 else 'changeme123'

c = conn(IP, MAC)
r = call(c, {'method': 'setThirdAccount', 'params': {'username': USER, 'password': PWD}})
print('setThirdAccount ->', r.decode('utf-8', 'replace'))

if b'"errCode":-29010' in r:
    print('Camera is NOT onboarded (flag=0). Run fix_onboarding.py first.')
    sys.exit(2)

time.sleep(1)
s = socket.socket(); s.settimeout(4)
rtsp_open = s.connect_ex((IP, 554)) == 0
s.close()
print('RTSP :554 ->', 'OPEN' if rtsp_open else 'closed')
if rtsp_open:
    print()
    print('  rtsp://%s:%s@%s:554/stream1   (main 1080p)' % (USER, PWD, IP))
    print('  rtsp://%s:%s@%s:554/stream2   (sub VGA/720p)' % (USER, PWD, IP))
