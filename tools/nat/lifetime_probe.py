# Jak dlouho NAT drzi UDP mapovani: strana za NATem se ozve, chvili mlci a ceka, zda jeste projde
# odpoved od strany na verejne adrese. Kazda doba ticha ma vlastni mistni port, bezi soubezne.
#
# Strana na verejne adrese:  python3 lifetime_probe.py serve <udp port>   (ukoly cte ze stdin)
# Strana za NATem:           python lifetime_probe.py <jmeno serveru> <udp port> "<prikaz, ktery pusti serve>" [doby ...]
#
# NAT_WARMUP=N: pred tichem jeste N sekund posila paket kazdou sekundu (nektere routery daji
# delsi zivot az spojeni, ktere chvili trvalo).
#
# Vnejsi adresu a port dava STUN (verejne servery), takze se jim adresa stroje ukaze.
import os, shlex, socket, struct, subprocess, sys, threading, time

MAGIC = 0x2112A442


def stun(sock):
    tid = os.urandom(12)
    for host, port in [("stun.l.google.com", 19302), ("stun.cloudflare.com", 3478)]:
        try:
            sock.sendto(struct.pack("!HHI", 1, 0, MAGIC) + tid, (socket.gethostbyname(host), port))
            data, _ = sock.recvfrom(1024)
        except OSError:
            continue
        i = 20
        while i + 4 <= len(data):
            kind, length = struct.unpack("!HH", data[i:i + 4])
            value = data[i + 4:i + 4 + length]
            if kind == 0x0020:
                address = bytes(a ^ b for a, b in zip(value[4:8], struct.pack("!I", MAGIC)))
                return socket.inet_ntoa(address), struct.unpack("!H", value[2:4])[0] ^ (MAGIC >> 16)
            i += 4 + length + (-length % 4)
    return None


def serve(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", port))

    def later(target, idle):
        time.sleep(idle)
        sock.sendto(b"late %d" % idle, target)

    workers = []
    for line in sys.stdin:
        if not line.strip():
            break
        host, mapped, idle = line.split()
        target = (host, int(mapped))
        # Prvni odpoved hned (otevre i stavovy firewall teto strany), druha po dobe ticha.
        sock.sendto(b"open %d" % int(idle), target)
        worker = threading.Thread(target=later, args=(target, int(idle)))
        worker.start()
        workers.append(worker)
    for worker in workers:
        worker.join()


def measure(host, port, command, delays):
    server = (socket.gethostbyname(host), port)
    remote = subprocess.Popen(shlex.split(command), stdin=subprocess.PIPE, text=True)
    time.sleep(3)
    pending = []
    for idle in delays:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("0.0.0.0", 0))
        sock.settimeout(3)
        mapped = stun(sock)
        if mapped is None:
            print("ticho %4d s: STUN neodpovida" % idle)
            continue
        sock.sendto(b"hello", server)                      # otevre NAT smerem k serveru
        remote.stdin.write("%s %d %d\n" % (mapped[0], mapped[1], idle))
        remote.stdin.flush()
        try:
            data, _ = sock.recvfrom(200)
        except OSError:
            print("ticho %4d s: neprosla ani prvni odpoved" % idle)
            continue
        sock.sendto(b"ack", server)                        # obousmerny provoz
        for _ in range(int(os.environ.get("NAT_WARMUP", "0"))):
            time.sleep(1)                                  # "zahrate" spojeni: paket kazdou sekundu
            sock.sendto(b"ack", server)
        pending.append((idle, sock, time.monotonic(), sock.getsockname()[1] == mapped[1]))
    remote.stdin.write("\n")
    remote.stdin.close()
    for idle, sock, started, port_kept in sorted(pending, key=lambda item: item[0]):
        sock.settimeout(max(1.0, started + idle + 10 - time.monotonic()))
        try:
            data, _ = sock.recvfrom(200)
            while not data.startswith(b"late"):
                data, _ = sock.recvfrom(200)
            result = "prosla"
        except OSError:
            result = "NEPROSLA"
        print("ticho %4d s: odpoved %s (router port %s)" % (idle, result, "zachoval" if port_kept else "prepsal"), flush=True)
    remote.wait(timeout=30)


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve(int(sys.argv[2]))
    else:
        measure(sys.argv[1], int(sys.argv[2]), sys.argv[3], [int(a) for a in sys.argv[4:]] or [20, 45, 90, 150, 240, 330])
