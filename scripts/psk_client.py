import socket, struct, os, hashlib, hmac
from Crypto.Cipher import AES

# ---- secp192k1 ----
P  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFEE37
A_ = 0
B_ = 3
GX = 0xDB4FF10EC057E9AE26B07D0280B7F4341DA5D1B1EAE06C7D
GY = 0x9B2F2F6D9C5628A7844163D015BE86344082AA88D95E2F9D
N  = 0xFFFFFFFFFFFFFFFFFFFFFFFE26F2FC170F69466A74DEFD8D
FLEN = 24

def ec_add(p1, p2):
    if p1 is None: return p2
    if p2 is None: return p1
    x1,y1 = p1; x2,y2 = p2
    if x1 == x2 and (y1+y2) % P == 0: return None
    if p1 == p2:
        m = (3*x1*x1 + A_) * pow(2*y1, -1, P) % P
    else:
        m = (y2-y1) * pow(x2-x1, -1, P) % P
    x3 = (m*m - x1 - x2) % P
    return x3, (m*(x1-x3) - y1) % P

def ec_mul(k, pt):
    r = None
    while k:
        if k & 1: r = ec_add(r, pt)
        pt = ec_add(pt, pt)
        k >>= 1
    return r

def ec_pub(d):  return ec_mul(d, (GX, GY))
def ec_xy(pt):  return b'\x04' + pt[0].to_bytes(FLEN,'big') + pt[1].to_bytes(FLEN,'big')

# ---- TLS 1.2: suite 0xC035 = ECDHE-PSK-AES128-CBC-SHA ----
# PRF/finished hash = SHA256 (TLS1.2 default); record MAC = HMAC-SHA1 (20B)
HASH = hashlib.sha256          # PRF + handshake hash
MAC_HASH = hashlib.sha1        # record MAC
MAC_LEN = 20
KEY_LEN = 16

def p_hash(secret, seed, n):
    out = b''; a = seed
    while len(out) < n:
        a = hmac.new(secret, a, HASH).digest()
        out += hmac.new(secret, a + seed, HASH).digest()
    return out[:n]


def prf(secret, label, seed, n):
    return p_hash(secret, label + seed, n)

# ---- record layer ----
class TlsConn:
    def __init__(self, sock):
        self.s = sock; self.seq_r = 0; self.seq_w = 0
    def send_rec(self, typ, data):
        self.s.sendall(bytes([typ]) + b'\x03\x03' + struct.pack('>H', len(data)) + data)
    def recv_rec(self):
        hdr = b''
        while len(hdr) < 5:
            d = self.s.recv(5 - len(hdr))
            if not d: raise EOFError('eof')
            hdr += d
        ln = struct.unpack('>H', hdr[3:5])[0]
        data = b''
        while len(data) < ln:
            d = self.s.recv(ln - len(data))
            if not d: raise EOFError('eof')
            data += d
        return hdr[0], data
    def enc_rec(self, typ, data):
        mac = hmac.new(self.cmac, struct.pack('>Q', self.seq_w) + bytes([typ]) + b'\x03\x03' +
                       struct.pack('>H', len(data)) + data, MAC_HASH).digest()
        self.seq_w += 1
        plain = data + mac
        padlen = 15 - (len(plain) % 16)
        plain += bytes([padlen]) * (padlen + 1)
        iv = os.urandom(16)
        ct = AES.new(self.ckey, AES.MODE_CBC, iv).encrypt(plain)
        self.send_rec(typ, iv + ct)
    def dec_rec(self, typ):
        t, data = self.recv_rec()
        if t == 0x15: raise Exception('alert ' + data.hex())
        iv, ct = data[:16], data[16:]
        plain = AES.new(self.skey, AES.MODE_CBC, iv).decrypt(ct)
        padlen = plain[-1] + 1
        plain = plain[:-padlen]
        body, mac = plain[:-MAC_LEN], plain[-MAC_LEN:]
        exp = hmac.new(self.smac, struct.pack('>Q', self.seq_r) + bytes([t]) + b'\x03\x03' +
                       struct.pack('>H', len(body)) + body, MAC_HASH).digest()
        self.seq_r += 1
        if not hmac.compare_digest(mac, exp): raise Exception('bad MAC')
        return t, body

def client_hello():
    rnd = os.urandom(32)
    body = b'\x03\x03' + rnd + b'\x00' + struct.pack('>H',2) + b'\xc0\x35' + b'\x01\x00'
    grps = [0x0e,0x0f,0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1d,0x1e]
    gl = b''.join(struct.pack('>H', g) for g in grps)
    exts = (b'\x00\x2b' + struct.pack('>H',3) + b'\x02\x03\x03'
            + b'\x00\x0a' + struct.pack('>H',len(gl)+2) + struct.pack('>H',len(gl)) + gl
            + b'\x00\x0b' + struct.pack('>H',2) + b'\x01\x00')
    body += struct.pack('>H', len(exts)) + exts
    return b'\x01' + len(body).to_bytes(3,'big') + body, rnd

def handshake(host, port, identity, psk):
    s = socket.socket(); s.settimeout(20); s.connect((host, port))
    c = TlsConn(s)
    hs_msgs = b''
    ch, crnd = client_hello()
    hs_msgs += ch
    c.send_rec(0x16, ch)
    srnd = None; spub = None
    while True:
        t, rec = c.recv_rec()
        if t == 0x15: raise Exception('alert ' + rec.hex())
        j = 0
        while j + 4 <= len(rec):
            hl = int.from_bytes(rec[j+1:j+4], 'big')
            body = rec[j+4:j+4+hl]
            hs_msgs += rec[j:j+4+hl]
            if rec[j] == 2:
                srnd = body[2:34]
            elif rec[j] == 12:
                hlen = struct.unpack('>H', body[:2])[0]
                off = 2 + hlen
                assert body[off] == 3
                curve = struct.unpack('>H', body[off+1:off+3])[0]
                pklen = body[off+3]
                pk = body[off+4:off+4+pklen]
                assert pk[0] == 4
                spub = (int.from_bytes(pk[1:1+FLEN],'big'), int.from_bytes(pk[1+FLEN:1+2*FLEN],'big'))
                print('  curve=0x%04x spub ok' % curve)
            elif rec[j] == 14:
                j += 4 + hl; break
            j += 4 + hl
        if rec and any(rec[k]==14 for k in range(len(rec))):
            # s-a terminat flight-ul serverului
            if len(rec) >= 4 and rec[-4:] == b'\x0e\x00\x00\x00': break
            if spub is not None and rec[j-4-0:j] == b'': pass
            if spub is not None: break
    # ClientKeyExchange
    d = int.from_bytes(os.urandom(FLEN), 'big') % (N - 1) + 1
    cpub = ec_pub(d)
    Z = ec_mul(d, spub)[0].to_bytes(FLEN, 'big')
    cke_body = struct.pack('>H', len(identity)) + identity + bytes([len(ec_xy(cpub))]) + ec_xy(cpub)
    cke = b'\x10' + len(cke_body).to_bytes(3,'big') + cke_body
    hs_msgs += cke
    # master + keys
    pms = struct.pack('>H', len(Z)) + Z + struct.pack('>H', len(psk)) + psk
    master = prf(pms, b'master secret', crnd + srnd, 48)
    kb = prf(master, b'key expansion', srnd + crnd, MAC_LEN*2 + KEY_LEN*2)
    c.cmac, c.smac = kb[:MAC_LEN], kb[MAC_LEN:2*MAC_LEN]
    c.ckey, c.skey = kb[2*MAC_LEN:2*MAC_LEN+KEY_LEN], kb[2*MAC_LEN+KEY_LEN:2*MAC_LEN+2*KEY_LEN]
    c.send_rec(0x16, cke)
    c.send_rec(0x14, b'\x01')
    verify = prf(master, b'client finished', HASH(hs_msgs).digest(), 12)
    fin = b'\x14' + len(verify).to_bytes(3,'big') + verify
    c.enc_rec(0x16, fin)
    # server CCS + Finished
    t, _ = c.recv_rec()          # CCS
    t, fbody = c.dec_rec(0x16)   # Finished
    print('  handshake DONE (server fin len %d)' % len(fbody))
    return c

if __name__ == "__main__":
    import sys
    host = sys.argv[1] if len(sys.argv) > 1 else "192.168.1.64"
    mac  = sys.argv[2] if len(sys.argv) > 2 else "001122334455"
    psk  = hashlib.md5(mac.encode() + b"TPLINKOPENAPI").hexdigest().encode()
    c = handshake(host, 10443, b"tplink", psk)
    req = (b"POST / HTTP/1.1\r\nHost: " + host.encode() +
           b"\r\nContent-Type: application/json\r\nContent-Length: 24\r\n\r\n"
           b"{\"method\":\"getDeviceInfo\"}")
    c.enc_rec(0x17, req)
    t, resp = c.dec_rec(0x17)
    print("HTTP RESP:", resp[:600])
