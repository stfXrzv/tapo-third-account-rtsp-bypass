"""
openapi_client.py — thin wrapper over the TLS-PSK handshake in psk_client.py.

conn(host, mac)  -> live TLS-PSK channel (psk derived from the MAC)
call(conn, obj)  -> POSTs one OpenAPI JSON request, returns raw body bytes

Requires: psk_client.py in the same directory.
"""
import sys, os, hashlib, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from psk_client import *          # socket, struct, os, TlsConn, ec_*, prf, ...

IDENT = b'tplink'


def conn(host, mac, port=10443):
    """TLS-PSK handshake against the camera OpenAPI server."""
    psk = hashlib.md5(mac.encode() + b'TPLINKOPENAPI').hexdigest().encode()
    s = socket.socket(); s.settimeout(15); s.connect((host, port))
    c = TlsConn(s); hs_msgs = b''
    ch, crnd = client_hello(); hs_msgs += ch; c.send_rec(0x16, ch)
    srnd = spub = None
    while True:
        t, rec = c.recv_rec()
        j = 0
        while j + 4 <= len(rec):
            hl = int.from_bytes(rec[j+1:j+4], 'big'); body = rec[j+4:j+4+hl]
            hs_msgs += rec[j:j+4+hl]
            if rec[j] == 2: srnd = body[2:34]
            elif rec[j] == 12:
                hl2 = struct.unpack('>H', body[:2])[0]; off = 2 + hl2
                pklen = body[off+3]; pk = body[off+4:off+4+pklen]
                spub = (int.from_bytes(pk[1:1+FLEN], 'big'), int.from_bytes(pk[1+FLEN:1+2*FLEN], 'big'))
            j += 4 + hl
        if spub is not None and rec[-4:] == b'\x0e\x00\x00\x00': break
    d = int.from_bytes(os.urandom(FLEN), 'big') % (N - 1) + 1
    cpub = ec_pub(d); Z = ec_mul(d, spub)[0].to_bytes(FLEN, 'big')
    cke_body = struct.pack('>H', len(IDENT)) + IDENT + bytes([len(ec_xy(cpub))]) + ec_xy(cpub)
    cke = b'\x10' + len(cke_body).to_bytes(3, 'big') + cke_body; hs_msgs += cke
    pms = struct.pack('>H', len(Z)) + Z + struct.pack('>H', len(psk)) + psk
    master = prf(pms, b'master secret', crnd + srnd, 48)
    kb = prf(master, b'key expansion', srnd + crnd, MAC_LEN * 2 + KEY_LEN * 2)
    c.cmac, c.smac = kb[:MAC_LEN], kb[MAC_LEN:2*MAC_LEN]
    c.ckey, c.skey = kb[2*MAC_LEN:2*MAC_LEN+KEY_LEN], kb[2*MAC_LEN+KEY_LEN:]
    c.send_rec(0x16, cke); c.send_rec(0x14, b'\x01')
    verify = prf(master, b'client finished', HASH(hs_msgs).digest(), 12)
    fin = b'\x14' + len(verify).to_bytes(3, 'big') + verify
    c.enc_rec(0x16, fin)
    t, b = c.recv_rec()
    t, fb = c.dec_rec(0x16)
    assert fb[0] == 0x14
    return c


def call(c, obj, timeout=10):
    """One OpenAPI request inside the PSK channel. Returns response body."""
    body = json.dumps(obj).encode()
    req = (b'POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n'
           b'Content-Length: %d\r\n\r\n' % len(body)) + body
    c.enc_rec(0x17, req)
    out = b''
    c.s.settimeout(timeout)
    try:
        while True:
            t, rec = c.dec_rec(0x17)
            out += rec
    except Exception:
        pass
    i = out.find(b'\r\n\r\n')
    return out[i+4:] if i >= 0 else out


if __name__ == '__main__':
    host = sys.argv[1] if len(sys.argv) > 1 else '192.168.1.64'
    mac = sys.argv[2] if len(sys.argv) > 2 else '001122334455'
    c = conn(host, mac)
    print(call(c, {"method": "getDeviceInfo", "params": {}}).decode('utf-8', 'replace'))
