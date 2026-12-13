# Zkouska prime cesty UDP bez seznamky: obe strany vysilaji proti sobe z pevneho portu.
import socket, sys, time
peer, port, seconds, name = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
peer_port = int(sys.argv[5]) if len(sys.argv) > 5 else port
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", port)); s.settimeout(0.5)
end = time.time() + seconds; seen = {}; n = 0
while time.time() < end:
    s.sendto(("apssh-probe %s %d" % (name, n)).encode(), (peer, peer_port)); n += 1
    try:
        while True:
            data, addr = s.recvfrom(200)
            if data.startswith(b"apssh-probe"):
                seen[addr] = seen.get(addr, 0) + 1
    except socket.timeout:
        pass
    time.sleep(0.5)
print("sent", n, "received", sum(seen.values()), "from", ["%s:%d x%d" % (a[0], a[1], c) for a, c in seen.items()])
