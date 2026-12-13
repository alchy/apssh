# Dotaz STUN (RFC 8489 Binding) z pevneho mistniho portu na vice serveru: jaky vnejsi port prideli NAT.
import socket, struct, os, sys
local_port = int(sys.argv[1]); hide = sys.argv[2] if len(sys.argv) > 2 else ""
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", local_port)); s.settimeout(3)
for host, port in [("stun.l.google.com", 19302), ("stun.cloudflare.com", 3478), ("stun1.l.google.com", 19302)]:
    tid = os.urandom(12)
    try:
        s.sendto(struct.pack("!HHI", 1, 0, 0x2112A442) + tid, (socket.gethostbyname(host), port))
        data, _ = s.recvfrom(1024)
    except Exception as e:
        print(host, "bez odpovedi:", type(e).__name__); continue
    i = 20; out = None
    while i + 4 <= len(data):
        t, l = struct.unpack("!HH", data[i:i+4]); v = data[i+4:i+4+l]
        if t == 0x0020:
            out = (socket.inet_ntoa(bytes(a ^ b for a, b in zip(v[4:8], struct.pack("!I", 0x2112A442)))), struct.unpack("!H", v[2:4])[0] ^ 0x2112)
        i += 4 + l + (-l % 4)
    if out: print(host, "vnejsi adresa", "stejna jako z ssh" if out[0] == hide else ("JINA nez z ssh" if hide else "ok"), "vnejsi port", out[1], "(mistni %d)" % local_port)
