#!/usr/bin/env python3
"""
ptz_move.py — ONVIF pan/tilt for Tapo cameras (once :2020 is open
via the third-account). Works on TC70 AND C200.

    python ptz_move.py <cam_ip> <user> <pass> <x> <y> [duration_ms]

    x: -1..1  (negative=left, positive=right)
    y: -1..1  (negative=down, positive=up)

Sends ContinuousMove, waits, sends Stop.
"""
import socket, base64, hashlib, time, os, re, sys
from datetime import datetime, timezone

IP, PORT = sys.argv[1], 2020
U, P = sys.argv[2], sys.argv[3]
DX, DY = float(sys.argv[4]), float(sys.argv[5])
DUR = int(sys.argv[6]) if len(sys.argv) > 6 else 600

def http_post(path, body):
    s = socket.socket(); s.settimeout(6); s.connect((IP, PORT))
    req = (f'POST {path} HTTP/1.1\r\nHost: {IP}:{PORT}\r\n'
           f'Content-Type: application/soap+xml; charset=utf-8\r\n'
           f'Content-Length: {len(body)}\r\nConnection: close\r\n\r\n').encode() + body.encode()
    s.sendall(req)
    data = b''
    while True:
        try:
            b = s.recv(8192)
            if not b: break
            data += b
        except socket.timeout:
            break
    s.close()
    return data.decode('utf-8', 'replace')

def wsse():
    nonce = os.urandom(16)
    created = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    digest = base64.b64encode(hashlib.sha1(nonce + created.encode() + P.encode()).digest()).decode()
    return ('<Security xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">'
            '<UsernameToken><Username>' + U + '</Username>'
            '<Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">'
            + digest + '</Password><Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary">'
            + base64.b64encode(nonce).decode() + '</Nonce><Created xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">'
            + created + '</Created></UsernameToken></Security>')

def soap(inner):
    return ('<?xml version="1.0" encoding="utf-8"?>'
            '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
            '<s:Header>' + wsse() + '</s:Header><s:Body>' + inner + '</s:Body></s:Envelope>')

mv = ('<ContinuousMove xmlns="http://www.onvif.org/ver20/ptz/wsdl">'
      '<ProfileToken>profile_1</ProfileToken><Velocity>'
      '<PanTilt xmlns="http://www.onvif.org/ver10/schema" x="%s" y="%s"/>'
      '</Velocity><Timeout>PT2S</Timeout></ContinuousMove>' % (DX, DY))
st = ('<Stop xmlns="http://www.onvif.org/ver20/ptz/wsdl">'
      '<ProfileToken>profile_1</ProfileToken>'
      '<PanTilt>true</PanTilt><Zoom>false</Zoom></Stop>')

print('move ->', http_post('/onvif/service', soap(mv))[:120].replace('\n', ' '))
time.sleep(DUR / 1000.0)
print('stop ->', http_post('/onvif/service', soap(st))[:120].replace('\n', ' '))
