#!/bin/bash
# NetBridge Manager - install/manage a reverse tunnel between two servers
# (e.g. Iran server <-> foreign server). Pure Python core, no external binaries.

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'
DIM='\033[2m'; BOLD='\033[1m'; NC='\033[0m'
if [ ! -t 1 ] || [ "${TERM:-dumb}" = dumb ] || [ -n "${NO_COLOR+x}" ]; then
    RED='' GREEN='' YELLOW='' CYAN='' DIM='' BOLD='' NC=''
fi

APP="netbridge"
CORE_DIR="/usr/local/lib/${APP}"
CORE="${CORE_DIR}/core.py"
SYSCTL_FILE="/etc/sysctl.d/99-netbridge.conf"
SYSCTL_ORIG="${CONFIG_DIR}/sysctl.orig"
CONFIG_DIR="/etc/${APP}"
TLS_DIR="${CONFIG_DIR}/tls"
CORE_VERSION="1.4.0"

LABEL=""; SERVICE_NAME=""; SERVICE_FILE=""; CONFIG=""
PSK=""; PROFILE_ID="default"; TRANSPORT="tcp"
PORT=""; SERVER_IP=""; SERVER_PORT=""; POOL="8"
CERT_FILE=""; KEY_FILE=""; TLS_FP=""
PORTS=()
VIP_ENABLED="false"; VIP_LOCAL=""; VIP_PEER=""; VIP_NAME=""

info()  { printf '  %s\n' "$*"; }
ok()    { printf '%b  OK%b  %s\n' "$GREEN" "$NC" "$*"; }
warn()  { printf '%b  !%b  %s\n' "$YELLOW" "$NC" "$*"; }
step()  { printf '\n%b  %s%b\n' "$BOLD" "$*" "$NC"; }
error() { printf '%b  Error:%b %s\n' "$RED" "$NC" "$*" >&2; exit 1; }
hr()    { printf '\n%b  %s%b\n\n' "$BOLD" "$*" "$NC"; }

# ------------------------------------------------------------------ dependencies
install_packages() {
    local -a apt=() rpm=() apk=() pac=()
    local mode=apt arg
    for arg in "$@"; do
        if [ "$arg" = "--" ]; then
            case "$mode" in apt) mode=rpm ;; rpm) mode=apk ;; apk) mode=pac ;; esac
            continue
        fi
        case "$mode" in apt) apt+=("$arg") ;; rpm) rpm+=("$arg") ;; apk) apk+=("$arg") ;; pac) pac+=("$arg") ;; esac
    done
    if   command -v apt-get >/dev/null 2>&1; then apt-get update -qq >/dev/null 2>&1; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${apt[@]}" >/dev/null 2>&1
    elif command -v dnf     >/dev/null 2>&1; then dnf install -y -q "${rpm[@]}" >/dev/null 2>&1
    elif command -v yum     >/dev/null 2>&1; then yum install -y -q "${rpm[@]}" >/dev/null 2>&1
    elif command -v zypper  >/dev/null 2>&1; then zypper --non-interactive install "${rpm[@]}" >/dev/null 2>&1
    elif command -v apk     >/dev/null 2>&1; then apk add --no-cache "${apk[@]}" >/dev/null 2>&1
    elif command -v pacman  >/dev/null 2>&1; then pacman -Sy --noconfirm --needed "${pac[@]}" >/dev/null 2>&1
    else return 1; fi
}

ensure_runtime_dependencies() {
    local missing=0 cmd
    for cmd in python3 openssl ss; do command -v "$cmd" >/dev/null 2>&1 || missing=1; done
    if [ "$missing" -eq 1 ]; then
        info "Installing required packages (python3, openssl, iproute2)..."
        install_packages python3 openssl iproute2 -- python3 openssl iproute -- python3 openssl iproute2 -- python3 openssl iproute2 || true
    fi
    command -v python3 >/dev/null 2>&1 || error "python3 is required and could not be installed."
    python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,8) else 1)' || error "Python 3.8 or newer is required."
    command -v systemctl >/dev/null 2>&1 || error "systemd (systemctl) is required."
    command -v openssl >/dev/null 2>&1 || warn "openssl missing: the TLS transport and PSK generation will not work."
    install_core_if_missing
}

# ------------------------------------------------------------------ embedded core
install_core() {
    mkdir -p "$CORE_DIR"
    cat > "${CORE}.new" << 'PYEOF'
#!/usr/bin/env python3
"""NetBridge core - reverse tunnel between two servers (pure Python, stdlib only).

server mode : listens for tunnel connections AND exposes the mapped public ports.
client mode : dials the server, keeps a pool of authenticated idle connections,
              and connects each request to 127.0.0.1:<target> on its own machine.
Transports  : tcp | tls   (map types: tcp | udp)
Auth        : mutual HMAC-SHA256 challenge/response using the shared PSK.
"""
import argparse, asyncio, collections, hashlib, hmac, json, logging, os
import ipaddress, socket, ssl, struct, sys, time

VERSION = "1.4.0"
log = logging.getLogger("netbridge")

BUF = 65536
IDLE_PING = 10        # server pings idle pool connections every N sec
CLIENT_DEAD = 35      # client reconnects if nothing is heard for N sec
UDP_IDLE = 60         # UDP session idle timeout
MAX_IDLE = 256
MAX_BUSY = 2048       # client: max simultaneous user sessions
CMD_PING, CMD_TCP, CMD_UDP, CMD_TUN = 0, 1, 2, 3
NETERR = (OSError, ssl.SSLError, asyncio.IncompleteReadError, asyncio.TimeoutError)


_TASKS = set()


def spawn(coro):
    """Start a background task and keep a strong reference to it: asyncio only holds weak
    references, so an unreferenced task can be garbage-collected in the middle of a session."""
    t = asyncio.ensure_future(coro)
    _TASKS.add(t)
    t.add_done_callback(_TASKS.discard)
    return t


def tune(w, tunnel=False):
    try:
        w.transport.set_write_buffer_limits(high=1 << 20, low=1 << 18)
    except Exception:
        pass
    sk = w.get_extra_info("socket")
    if sk is None:
        return
    try:
        sk.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sk.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if hasattr(socket, "TCP_KEEPIDLE"):
            sk.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 30)
            sk.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10)
            sk.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 4)
        if tunnel:
            # drop a tunnel connection whose data stays unacknowledged for 25 s (dead path),
            # instead of waiting minutes for TCP retransmission timeouts
            sk.setsockopt(socket.IPPROTO_TCP, getattr(socket, "TCP_USER_TIMEOUT", 18), 25000)
    except OSError:
        pass


def close(w):
    try:
        w.close()
    except Exception:
        pass


def split_addr(a):
    host, port = a.rsplit(":", 1)
    return host.strip("[]"), int(port)


FRAME = 65000


async def to_tunnel(r, tw):
    """raw stream -> framed tunnel. A zero-length frame means EOF."""
    try:
        while True:
            d = await r.read(FRAME)
            if not d:
                tw.write(b"\x00\x00")
                await tw.drain()
                return True
            tw.write(struct.pack(">H", len(d)) + d)
            await tw.drain()
    except NETERR:
        return None


async def from_tunnel(tr, w):
    """framed tunnel -> raw stream."""
    try:
        while True:
            n = struct.unpack(">H", await tr.readexactly(2))[0]
            if n == 0:
                try:
                    if w.can_write_eof():
                        w.write_eof()
                except Exception:
                    pass
                return True
            w.write(await tr.readexactly(n))
            await w.drain()
    except NETERR:
        return None


async def relay(r, w, tr, tw):
    """Bridge a raw connection (r, w) with a tunnel connection (tr, tw)."""
    t1 = asyncio.ensure_future(to_tunnel(r, tw))
    t2 = asyncio.ensure_future(from_tunnel(tr, w))
    try:
        done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
        if pending and all(t.result() is True for t in done):
            await asyncio.wait(pending)
    finally:
        for t in (t1, t2):
            t.cancel()
        close(w)
        close(tw)


def mac(psk, tag, nonce_s, nonce_c, pid):
    return hmac.new(psk, tag + nonce_s + nonce_c + pid, hashlib.sha256).digest()


class Conn:
    def __init__(self, r, w):
        self.r, self.w = r, w
        self.fut = asyncio.get_running_loop().create_future()

    def release(self):
        close(self.w)
        if not self.fut.done():
            self.fut.set_result(None)



# ----------------------------------------------------------------------------- virtual IP
class TunDev:
    """Layer-3 virtual interface carrying raw IPv4 packets through the tunnel.
    Each end gets one address of a private /30; no external tools (ip) are needed."""

    def __init__(self, cfg):
        import fcntl
        self.name = str(cfg.get("name", "nb0"))[:15]
        self.mtu = int(cfg.get("mtu", 1280))
        local = ipaddress.ip_interface(str(cfg["local"]).split("/")[0] + "/30")
        peer = ipaddress.ip_interface(str(cfg["peer"]).split("/")[0] + "/30")
        if local.network != peer.network or local.ip == peer.ip or not local.ip.is_private:
            raise ValueError("virtual_ip: local/peer must be two different private IPs of one /30")
        nm = socket.inet_aton(str(local.network.netmask))
        nb = self.name.encode()
        pad = lambda b: b.ljust(40, b"\0")
        self.fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
        fcntl.ioctl(self.fd, 0x400454CA, struct.pack("16sH", nb, 0x0001 | 0x1000))  # TUNSETIFF: TUN, no PI
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            fcntl.ioctl(s, 0x8916, pad(struct.pack("16sHH4s", nb, socket.AF_INET, 0, socket.inet_aton(str(local.ip)))))
            fcntl.ioctl(s, 0x891C, pad(struct.pack("16sHH4s", nb, socket.AF_INET, 0, nm)))
            fcntl.ioctl(s, 0x8922, pad(struct.pack("16sI", nb, self.mtu)))
            fl = struct.unpack("16sH", fcntl.ioctl(s, 0x8913, pad(struct.pack("16sH", nb, 0)))[:18])[1]
            fcntl.ioctl(s, 0x8914, pad(struct.pack("16sH", nb, fl | 0x1 | 0x40)))
        finally:
            s.close()
        self.local, self.peer = str(local.ip), str(peer.ip)
        self.sink = None
        asyncio.get_running_loop().add_reader(self.fd, self.on_read)
        log.info("virtual IP: %s = %s (peer %s, mtu %d)", self.name, self.local, self.peer, self.mtu)

    def on_read(self):
        for _ in range(128):
            try:
                pkt = os.read(self.fd, 65535)
            except OSError:
                return
            w = self.sink
            if w is None or w.is_closing() or w.transport.get_write_buffer_size() > (1 << 20):
                continue  # no tunnel / congested: drop, like any IP link
            w.write(struct.pack(">H", len(pkt)) + pkt)

    async def bridge(self, r, w):
        self.sink = w

        async def keepalive():
            while True:
                await asyncio.sleep(15)
                w.write(b"\x00\x00")
        ka = spawn(keepalive())
        log.info("virtual IP link up: %s <-> %s", self.local, self.peer)
        try:
            while True:
                n = struct.unpack(">H", await asyncio.wait_for(r.readexactly(2), 60))[0]
                if n == 0:
                    continue
                pkt = await asyncio.wait_for(r.readexactly(n), 30)
                try:
                    os.write(self.fd, pkt)
                except OSError:
                    pass
        except NETERR:
            pass
        finally:
            self.sink = None
            ka.cancel()
            close(w)
            log.warning("virtual IP link down")

# ----------------------------------------------------------------------------- server
class UdpSession:
    __slots__ = ("w", "pending", "last", "task")

    def __init__(self):
        self.w, self.pending, self.last, self.task = None, [], time.time(), None


class UdpFront(asyncio.DatagramProtocol):
    def __init__(self, server, target):
        self.server, self.target, self.sessions, self.t = server, target, {}, None

    def connection_made(self, t):
        self.t = t

    def datagram_received(self, data, addr):
        s = self.sessions.get(addr)
        if s is None:
            if len(self.sessions) >= 512:
                return
            s = self.sessions[addr] = UdpSession()
            s.task = spawn(self.run(s, addr))
        s.last = time.time()
        if s.w is None:
            if len(s.pending) < 64:
                s.pending.append(data)
        else:
            s.w.write(struct.pack(">H", len(data)) + data)

    async def run(self, s, addr):
        c = None
        try:
            c = await self.server.open_session(CMD_UDP, self.target)
            if c is None:
                return
            s.w = c.w
            for d in s.pending:
                c.w.write(struct.pack(">H", len(d)) + d)
            s.pending = []
            while True:
                n = struct.unpack(">H", await c.r.readexactly(2))[0]
                d = await c.r.readexactly(n)
                s.last = time.time()
                self.t.sendto(d, addr)
        except (NETERR + (asyncio.CancelledError,)):
            pass
        finally:
            self.sessions.pop(addr, None)
            if c:
                self.server.done(c)

    async def reaper(self):
        while True:
            await asyncio.sleep(10)
            now = time.time()
            for s in list(self.sessions.values()):
                if now - s.last > UDP_IDLE and s.task:
                    s.task.cancel()


class Server:
    def __init__(self, cfg):
        self.cfg = cfg
        self.psk = cfg["psk"].encode()
        self.pid = str(cfg.get("profile_id", "default")).encode()
        self.idle = collections.deque()
        self.cond = None            # created in run(): old Python binds it to the current loop
        self.total = 0
        self.busy = 0
        self.last_arrival = 0.0
        self.tun = None

    async def on_tunnel(self, r, w):
        tune(w, True)
        peer = w.get_extra_info("peername")
        c = Conn(r, w)
        try:
            ns = os.urandom(16)
            w.write(ns)
            await asyncio.wait_for(w.drain(), 10)

            async def hs():
                n = (await r.readexactly(1))[0]
                pl = await r.readexactly(n)
                nc = await r.readexactly(16)
                m = await r.readexactly(32)
                return pl, nc, m
            pl, nc, m = await asyncio.wait_for(hs(), 10)
            if pl != self.pid or not hmac.compare_digest(m, mac(self.psk, b"C", ns, nc, pl)):
                log.warning("rejected tunnel connection from %s (bad PSK/profile)", peer)
                c.release()
                return
            w.write(mac(self.psk, b"S", ns, nc, pl))
            await asyncio.wait_for(w.drain(), 10)
        except NETERR:
            c.release()
            return
        if len(self.idle) >= MAX_IDLE:
            c.release()
            return
        async with self.cond:
            self.idle.append(c)
            self.cond.notify()
        self.total += 1
        self.last_arrival = time.time()
        log.info("client connection accepted from %s (idle=%d, accepted so far=%d)",
                 peer[0] if peer else "?", len(self.idle), self.total)
        await c.fut

    async def take_idle(self, timeout):
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        async with self.cond:
            while True:
                while self.idle:
                    c = self.idle.popleft()
                    if c.w.is_closing() or c.r.at_eof():
                        c.release()
                        continue
                    return c
                rem = deadline - loop.time()
                if rem <= 0:
                    return None
                try:
                    await asyncio.wait_for(self.cond.wait(), rem)
                except asyncio.TimeoutError:
                    return None

    async def open_session(self, kind, port, quiet=False, wait=True):
        for _ in range(4):
            c = await self.take_idle(8)
            if c is None:
                if not quiet:
                    ago = ("%ds ago" % (time.time() - self.last_arrival)) if self.last_arrival else "never"
                    log.warning("no free tunnel connection (idle=0, busy sessions=%d, accepted so far=%d, "
                                "last one %s). Busy = all connections are carrying users; "
                                "otherwise the client is not running or its connections are dropped.",
                                self.busy, self.total, ago)
                return None
            try:
                c.w.write(bytes([kind]) + struct.pack(">H", port))
                if not wait:        # TCP: start relaying at once; client failure just closes the connection
                    self.busy += 1
                    return c
                await asyncio.wait_for(c.w.drain(), 10)
                st = await asyncio.wait_for(c.r.readexactly(1), 10)
                if st == b"\x01":
                    self.busy += 1
                    return c
                c.release()
                if not quiet:
                    log.warning("client could not reach 127.0.0.1:%d (is the service listening there?)", port)
                return None
            except NETERR:
                c.release()
        return None

    def done(self, c):
        """Give a session connection back (it is closed; the client opens a fresh one)."""
        self.busy = max(0, self.busy - 1)
        c.release()

    def tcp_handler(self, port):
        async def h(ur, uw):
            tune(uw)
            c = await self.open_session(CMD_TCP, port, wait=False)
            if c is None:
                close(uw)
                return
            try:
                await relay(ur, uw, c.r, c.w)
            finally:
                self.done(c)
        return h

    async def tun_loop(self):
        while True:
            c = await self.open_session(CMD_TUN, 0, quiet=True)
            if c is None:
                await asyncio.sleep(3)
                continue
            try:
                await self.tun.bridge(c.r, c.w)
            finally:
                self.done(c)
            await asyncio.sleep(1)

    async def ping_loop(self):
        while True:
            await asyncio.sleep(IDLE_PING)
            alive = collections.deque()
            for c in self.idle:
                if c.w.is_closing() or c.r.at_eof():
                    c.release()
                    continue
                try:
                    c.w.write(bytes([CMD_PING]))
                    alive.append(c)
                except Exception:
                    c.release()
            self.idle = alive
            self.tick = getattr(self, "tick", 0) + 1
            if self.tick % 6 == 0:
                log.info("status: idle=%d, busy sessions=%d, accepted so far=%d", len(self.idle), self.busy, self.total)

    async def run(self):
        loop = asyncio.get_running_loop()
        self.cond = asyncio.Condition()
        ctx = None
        t = self.cfg.get("tls") or {}
        if t.get("enabled"):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(t["cert"], t["key"])
        host, port = split_addr(self.cfg["listen"])
        await asyncio.start_server(self.on_tunnel, host, port, ssl=ctx, backlog=1024, limit=1 << 18)
        log.info("tunnel listening on %s (%s)", self.cfg["listen"], "tls" if ctx else "tcp")
        spawn(self.ping_loop())
        v = self.cfg.get("virtual_ip") or {}
        self.tun = TunDev(v) if v.get("enabled") else None
        if self.tun:
            spawn(self.tun_loop())
        for m in self.cfg.get("maps", []):
            bh, bp = split_addr(m["bind"])
            target = int(m["target"])
            kinds = ("tcp", "udp") if m["type"] == "both" else (m["type"],)
            for k in kinds:
                if k == "tcp":
                    await asyncio.start_server(self.tcp_handler(target), bh, bp, backlog=1024)
                else:
                    p = UdpFront(self, target)
                    await loop.create_datagram_endpoint(lambda p=p: p, local_addr=(bh, bp))
                    spawn(p.reaper())
                log.info("map %s %s:%d  ->  client 127.0.0.1:%d", k, bh, bp, target)
        await asyncio.Event().wait()


# ----------------------------------------------------------------------------- client
class Client:
    def __init__(self, cfg):
        self.cfg = cfg
        self.psk = cfg["psk"].encode()
        self.pid = str(cfg.get("profile_id", "default")).encode()
        self.host, self.port = split_addr(cfg["server"])
        t = cfg.get("tls") or {}
        self.ctx, self.fp = None, (t.get("fingerprint") or "").replace(":", "").lower()
        if t.get("enabled"):
            self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE
        self.up = 0
        self.tun = None
        self.size = 0
        self.busy = 0
        self.was_up = False
        self.last_err = {}

    async def session(self):
        r, w = await asyncio.wait_for(
            asyncio.open_connection(self.host, self.port, ssl=self.ctx, limit=1 << 18), 10)
        tune(w, True)
        counted = False
        handed = False
        try:
            if self.ctx and self.fp:
                der = w.get_extra_info("ssl_object").getpeercert(binary_form=True)
                if hashlib.sha256(der).hexdigest() != self.fp:
                    raise PermissionError("server certificate fingerprint mismatch")
            ns = await asyncio.wait_for(r.readexactly(16), 10)
            nc = os.urandom(16)
            w.write(bytes([len(self.pid)]) + self.pid + nc + mac(self.psk, b"C", ns, nc, self.pid))
            await asyncio.wait_for(w.drain(), 10)
            sm = await asyncio.wait_for(r.readexactly(32), 10)
            if not hmac.compare_digest(sm, mac(self.psk, b"S", ns, nc, self.pid)):
                raise PermissionError("server failed authentication (wrong PSK/profile?)")
            self.up += 1
            counted = True
            if not self.was_up:
                self.was_up = True
                log.info("Connected ! (server %s:%d)", self.host, self.port)
            while True:
                cmd = (await asyncio.wait_for(r.readexactly(1), CLIENT_DEAD))[0]
                if cmd == CMD_PING:
                    continue
                port = struct.unpack(">H", await asyncio.wait_for(r.readexactly(2), 10))[0]
                # hand the connection to a session task and return: the worker immediately
                # opens a NEW idle connection, so busy sessions never shrink the pool.
                self.up -= 1
                counted = False
                handed = True
                spawn(self.serve(cmd, r, w, port))
                return
        finally:
            if counted:
                self.up -= 1
                if self.up == 0 and self.busy == 0:
                    self.was_up = False
                    log.warning("Disconnected from server")
            if not handed:
                close(w)

    async def serve(self, cmd, r, w, port):
        self.busy += 1
        try:
            if self.busy > MAX_BUSY:
                if cmd != CMD_TCP:
                    w.write(b"\x00")
            elif cmd == CMD_TCP:
                await self.do_tcp(r, w, port)
            elif cmd == CMD_UDP:
                await self.do_udp(r, w, port)
            elif cmd == CMD_TUN:
                await self.do_tun(r, w)
        except Exception as e:
            log.debug("session ended: %r", e)
        finally:
            self.busy -= 1
            close(w)

    async def do_tcp(self, r, w, port):
        try:
            tr, tw = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port, limit=1 << 18), 8)
        except NETERR as e:
            if time.time() - self.last_err.get("target%d" % port, 0) > 30:
                self.last_err["target%d" % port] = time.time()
                log.warning("cannot reach local service 127.0.0.1:%d (%s) - is it running and listening there?",
                            port, type(e).__name__)
            return          # closing the tunnel connection tells the server
        tune(tw)
        await relay(tr, tw, r, w)

    async def do_tun(self, r, w):
        if self.tun is None:
            w.write(b"\x00")
            return
        w.write(b"\x01")
        await w.drain()
        await self.tun.bridge(r, w)

    async def do_udp(self, r, w, port):
        loop = asyncio.get_running_loop()

        class P(asyncio.DatagramProtocol):
            def datagram_received(s, data, addr):
                w.write(struct.pack(">H", len(data)) + data)
        try:
            t, _ = await loop.create_datagram_endpoint(P, remote_addr=("127.0.0.1", port))
        except OSError:
            w.write(b"\x00")
            return
        w.write(b"\x01")
        try:
            await w.drain()
            while True:
                n = struct.unpack(">H", await asyncio.wait_for(r.readexactly(2), 120))[0]
                t.sendto(await r.readexactly(n))
        except NETERR:
            pass
        finally:
            t.close()

    async def worker(self, i):
        await asyncio.sleep(0.15 * i)
        delay = 1.0
        while True:
            try:
                await self.session()
                delay = 0.05
            except PermissionError as e:
                log.error("%s", e)
                delay = 10
            except NETERR as e:
                key = type(e).__name__ + str(getattr(e, "errno", ""))
                if time.time() - self.last_err.get(key, 0) > 30:
                    self.last_err[key] = time.time()
                    log.warning("connection to server failed or dropped: %s %s", type(e).__name__, e)
                delay = min(delay * 2, 15)
            except Exception as e:
                log.error("unexpected: %r", e)
                delay = 5
            await asyncio.sleep(delay)

    async def status_loop(self):
        while True:
            await asyncio.sleep(60)
            log.info("status: %d/%d idle pool connections, %d busy sessions", self.up, self.size, self.busy)

    async def run(self):
        v = self.cfg.get("virtual_ip") or {}
        if v.get("enabled"):
            self.tun = TunDev(v)
        n = max(1, min(int(self.cfg.get("pool", 8)), 64))
        self.size = n
        spawn(self.status_loop())
        log.info("client -> %s:%d (%s), pool=%d", self.host, self.port,
                 "tls" if self.ctx else "tcp", n)
        await asyncio.gather(*(self.worker(i) for i in range(n)))


def main():
    ap = argparse.ArgumentParser(description="NetBridge core " + VERSION)
    ap.add_argument("-c", "--config", required=False)
    ap.add_argument("--version", action="store_true")
    a = ap.parse_args()
    if a.version:
        print(VERSION)
        return 0
    if not a.config:
        ap.error("-c/--config is required")
    with open(a.config, encoding="utf-8") as f:
        cfg = json.load(f)
    logging.basicConfig(level=getattr(logging, cfg.get("log_level", "info").upper(), logging.INFO),
                        format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S")
    if not cfg.get("psk") or cfg.get("mode") not in ("server", "client"):
        print("invalid config: need mode and psk", file=sys.stderr)
        return 78
    if cfg.get("uvloop"):
        try:
            import uvloop
            asyncio.set_event_loop_policy(uvloop.EventLoopPolicy())
            log.info("uvloop enabled")
        except ImportError:
            log.warning("uvloop requested but not installed; using the standard event loop")
    obj = Server(cfg) if cfg["mode"] == "server" else Client(cfg)
    try:
        asyncio.run(obj.run())
    except KeyboardInterrupt:
        pass
    except OSError as e:
        log.error("fatal: %s", e)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
PYEOF
    python3 -c 'import ast,sys; ast.parse(open(sys.argv[1]).read())' "${CORE}.new" \
        || { rm -f "${CORE}.new"; error "Embedded core failed validation."; }
    chmod 0755 "${CORE}.new"
    mv -f "${CORE}.new" "$CORE"
}

install_core_if_missing() {
    if [ ! -f "$CORE" ] || ! cmp -s <(python3 "$CORE" --version 2>/dev/null) <(echo "$CORE_VERSION"); then
        install_core
    fi
}

# ------------------------------------------------------------------ prompts
ask() {
    local var="$1" prompt="$2" default="$3" input
    while true; do
        if [ -n "$default" ]; then printf '%b  ?%b %s [%s]: ' "$CYAN" "$NC" "$prompt" "$default"
        else printf '%b  ?%b %s: ' "$CYAN" "$NC" "$prompt"; fi
        if ! read -r input; then printf '\n' >&2; exit 130; fi
        [ -z "$input" ] && [ -n "$default" ] && input="$default"
        case "$prompt" in
            *'(y/n)'*)
                case "${input,,}" in y|yes) input=y ;; n|no) input=n ;; *) warn "Enter y or n."; continue ;; esac ;;
            *'(yes/no)'*)
                case "${input,,}" in yes) input=yes ;; no) input=no ;; *) warn "Enter yes or no."; continue ;; esac ;;
        esac
        break
    done
    printf -v "$var" '%s' "$input"
}

ask_required() {
    local var="$1" prompt="$2"
    while true; do
        ask "$var" "$prompt" ""
        [ -n "${!var}" ] && break
        warn "This field cannot be empty."
    done
}

ask_num_range() {
    local __var="$1" prompt="$2" def="$3" lo="$4" hi="$5" val
    while true; do
        ask val "$prompt" "$def"
        case "$val" in ''|*[!0-9]*) warn "Enter a whole number."; continue ;; esac
        [ "${#val}" -gt 9 ] && { warn "Number is too large."; continue; }
        val=$((10#$val))
        if [ "$val" -lt "$lo" ] || [ "$val" -gt "$hi" ]; then warn "Out of range: ${lo}..${hi}."; continue; fi
        printf -v "$__var" '%s' "$val"; return
    done
}

validate_label() { [[ "$1" =~ ^[A-Za-z0-9_-]{1,40}$ ]]; }

validate_ip() {
    local value="$1" part
    [[ "$value" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
    local -a o; IFS=. read -r -a o <<< "$value"
    for part in "${o[@]}"; do (( 10#$part <= 255 )) || return 1; done
}

validate_host() {  # IPv4 or DNS name
    validate_ip "$1" && return 0
    [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]]
}

port_in_use() {  # $1 port  $2 tcp|udp
    local flag="-ltn"; [ "$2" = udp ] && flag="-lun"
    ss $flag 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${1}\$"
}

ask_psk() {
    local mode="$1" gen
    if [ "$mode" = "server" ]; then
        ask gen "Generate a random PSK? (y/n)" "y"
        if [ "$gen" = "y" ]; then
            PSK=$(openssl rand -hex 24 2>/dev/null || python3 -c 'import secrets;print(secrets.token_hex(24))')
            ok "PSK generated (shown in the summary; copy it to the other server)."
            return
        fi
    fi
    while true; do
        ask_required PSK "PSK (shared secret; must be identical on both servers)"
        if [ "${#PSK}" -lt 8 ]; then warn "Use at least 8 characters."; continue; fi
        break
    done
}

ask_profile_id() {
    info "Profile ID must be identical on both servers of a tunnel (any letters/digits)."
    while true; do
        ask PROFILE_ID "Profile ID" "default"
        [[ "$PROFILE_ID" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ ]] && break
        warn "Use 1-64 letters, digits, dots, underscores or hyphens."
    done
}

ask_transport() {
    echo ""
    echo -e "  ${BOLD}Transport${NC}"
    echo "    1) tcp   plain TCP, fastest (traffic inside is only as private as what you tunnel)"
    echo "    2) tls   TCP wrapped in TLS (encrypted; recommended)"
    echo ""
    while true; do
        ask T_CHOICE "Transport" "2"
        case "$T_CHOICE" in 1|tcp) TRANSPORT=tcp; break ;; 2|tls) TRANSPORT=tls; break ;; *) warn "Enter 1 or 2." ;; esac
    done
}

service_exists() {
    [ -f "/etc/systemd/system/${APP}-$1.service" ] || [ -f "${CONFIG_DIR}/$1.json" ]
}

ask_service_name() {
    local ow
    while true; do
        ask LABEL "Service name (e.g. iran-foreign)" ""
        [ -z "$LABEL" ] && { warn "Service name cannot be empty."; continue; }
        validate_label "$LABEL" || { warn "Only letters, numbers, - and _ are allowed."; continue; }
        if service_exists "$LABEL"; then
            warn "Already exists: ${LABEL}"
            ask ow "Overwrite? (y/n)" "n"
            [ "$ow" = "y" ] && break
            continue
        fi
        break
    done
    SERVICE_NAME="${APP}-${LABEL}"
    SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
    CONFIG="${CONFIG_DIR}/${LABEL}.json"
}

# Port maps: <public port>[=<target port on the client machine>], tcp/udp/both
parse_port_entry() {
    local e="$1" bind target
    e="${e// /}"
    if [[ "$e" == *=* ]]; then bind="${e%%=*}"; target="${e#*=}"; else bind="$e"; target="$e"; fi
    [[ "$bind" =~ ^[0-9]{1,5}$ && "$target" =~ ^[0-9]{1,5}$ ]] || return 1
    bind=$((10#$bind)); target=$((10#$target))
    (( bind >= 1 && bind <= 65535 && target >= 1 && target <= 65535 )) || return 1
    printf '%s|%s' "$bind" "$target"
}

ask_ports() {
    local p ptype parsed bind target entry prev dup
    PORTS=()
    echo ""
    echo -e "  ${BOLD}Port mappings${NC}"
    info "Users connect to a PUBLIC port on THIS server; traffic comes out on the other"
    info "server at 127.0.0.1:<target>. Format: 443  or  2083=443  (public=target)."
    info "Comma-separated lists are fine (e.g. 80,443,2083=8443). Blank line to finish."
    while true; do
        ask p "Port(s)" ""
        [ -z "$p" ] && break
        while true; do
            ask ptype "Type for '$p' - tcp, udp or both" "tcp"
            ptype="${ptype,,}"
            case "$ptype" in tcp|udp|both) break ;; *) warn "Type tcp, udp or both." ;; esac
        done
        local IFS=','; local -a parts=($p); unset IFS
        for e in "${parts[@]}"; do
            [ -z "${e// /}" ] && continue
            if ! parsed=$(parse_port_entry "$e"); then warn "Invalid mapping: ${e}"; continue; fi
            bind="${parsed%%|*}"; target="${parsed##*|}"
            if [ "$bind" = "$PORT" ] && [ "$ptype" != udp ]; then warn "Port ${bind} is the tunnel port itself."; continue; fi
            dup=0
            for prev in "${PORTS[@]}"; do
                IFS='|' read -r pt pb pg <<< "$prev"
                if [ "$pb" = "$bind" ] && { [ "$pt" = both ] || [ "$ptype" = both ] || [ "$pt" = "$ptype" ]; }; then dup=1; break; fi
            done
            [ "$dup" = 1 ] && { warn "Public port ${bind}/${ptype} is already mapped."; continue; }
            for k in tcp udp; do
                [ "$ptype" = both ] || [ "$ptype" = "$k" ] || continue
                port_in_use "$bind" "$k" && warn "Port ${bind}/${k} is already in use on this machine; the service may fail to start."
            done
            PORTS+=("${ptype}|${bind}|${target}")
        done
    done
    [ ${#PORTS[@]} -eq 0 ] && warn "No port mappings: the tunnel will connect but forward nothing."
    return 0
}

# ------------------------------------------------------------------ TLS
make_cert() {
    mkdir -p "$TLS_DIR"; chmod 700 "$TLS_DIR"
    CERT_FILE="${TLS_DIR}/${LABEL}.crt"; KEY_FILE="${TLS_DIR}/${LABEL}.key"
    info "Creating a self-signed certificate (valid 10 years)..."
    openssl req -x509 -newkey rsa:2048 -sha256 -days 3650 -nodes \
        -keyout "$KEY_FILE" -out "$CERT_FILE" -subj "/CN=${LABEL}.netbridge" >/dev/null 2>&1 \
        || error "openssl could not create the certificate."
    chmod 600 "$KEY_FILE"; chmod 644 "$CERT_FILE"
    TLS_FP=$(cert_fingerprint "$CERT_FILE")
    ok "Certificate: ${CERT_FILE}"
}

cert_fingerprint() {
    openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f'
}


# ------------------------------------------------------------------ virtual IP
# Helper: pick | check <local> <peer> | mirror <ip>
vip_tool() {
    python3 - "$CONFIG_DIR" "$CONFIG" "$@" << 'PY'
import glob, ipaddress, json, os, random, socket, struct, sys
cfgdir, current, mode = sys.argv[1:4]
args = sys.argv[4:]
def used_nets():
    nets = []
    for p in glob.glob(cfgdir + "/*.json"):
        if p == current:
            continue
        try:
            v = json.load(open(p)).get("virtual_ip") or {}
            if v.get("enabled"):
                nets.append(ipaddress.ip_interface(v["local"].split("/")[0] + "/30").network)
        except Exception:
            pass
    try:
        for line in open("/proc/net/route").read().splitlines()[1:]:
            f = line.split()
            d = socket.inet_ntoa(struct.pack("<L", int(f[1], 16)))
            m = socket.inet_ntoa(struct.pack("<L", int(f[7], 16)))
            if m != "0.0.0.0":
                nets.append(ipaddress.ip_network(d + "/" + m, strict=False))
    except Exception:
        pass
    return nets
if mode == "pick":
    nets = used_nets()
    for _ in range(5000):
        n = ipaddress.ip_network("10.%d.%d.%d/30" % (random.randint(16, 250), random.randint(0, 255), 4 * random.randint(0, 63)))
        if not any(n.overlaps(x) for x in nets):
            h = list(n.hosts())
            taken = set(os.listdir("/sys/class/net")) if os.path.isdir("/sys/class/net") else set()
            name = next("nb%d" % i for i in range(100000, 999999) if "nb%d" % i not in taken)
            print(h[0], h[1], name)
            sys.exit(0)
    sys.exit(1)
elif mode == "check":
    try:
        a, b = (ipaddress.ip_interface(x + "/30") for x in args[:2])
        ok = a.version == 4 and a.network == b.network and a.ip != b.ip and a.ip.is_private and b.ip.is_private \
            and all(i.ip not in (i.network.network_address, i.network.broadcast_address) for i in (a, b))
        if not ok:
            sys.exit(1)
        if any(a.network.overlaps(x) for x in used_nets()):
            sys.exit(2)
    except ValueError:
        sys.exit(1)
elif mode == "mirror":
    i = ipaddress.ip_interface(args[0] + "/30")
    h = list(i.network.hosts())
    if i.ip not in h:
        sys.exit(1)
    print(h[1] if i.ip == h[0] else h[0])
PY
}

ask_virtual_ip() {
    local role="$1" ans suggestion rc other
    VIP_ENABLED="false"; VIP_LOCAL=""; VIP_PEER=""; VIP_NAME=""
    echo ""
    echo -e "  ${BOLD}Virtual IP (private IP for each server)${NC}"
    info "Creates a private network interface on both servers (a TUN device), each with its own"
    info "private IP. Programs on one server can then reach the other directly by that IP."
    info "It rides on the same tunnel connection, no extra port. Enable it on BOTH servers."
    ask ans "Enable Virtual IP? (y/n)" "y"
    [ "$ans" = "y" ] || return 0
    if [ ! -e /dev/net/tun ]; then
        warn "/dev/net/tun is missing (common in OpenVZ/LXC containers; enable TUN/TAP in your panel)."
        ask ans "Continue anyway? (y/n)" "n"; [ "$ans" = "y" ] || return 0
    fi
    if [ "$role" = "server" ]; then
        suggestion=$(vip_tool pick) || error "Could not find a free private IP range."
        read -r VIP_LOCAL VIP_PEER VIP_NAME <<< "$suggestion"
        info "Randomly allocated private IPs (press Enter to accept):"
        while true; do
            ask VIP_LOCAL "Virtual IP of THIS server" "$VIP_LOCAL"
            ask VIP_PEER  "Virtual IP of the OTHER server" "$VIP_PEER"
            rc=0; vip_tool check "$VIP_LOCAL" "$VIP_PEER" || rc=$?
            [ "$rc" -eq 0 ] && break
            if [ "$rc" -eq 2 ]; then warn "That range overlaps a network/tunnel already on this machine."
            else warn "Use two different private IPv4 addresses of one /30, e.g. 10.88.5.1 and 10.88.5.2."; fi
        done
    else
        info "Enter the virtual IP shown at the end of the SERVER install (the server's own virtual IP)."
        while true; do
            ask_required VIP_PEER "Virtual IP of the SERVER"
            VIP_LOCAL=$(vip_tool mirror "$VIP_PEER") && break
            warn "Not a valid /30 host address (expected e.g. 10.88.5.1 or 10.88.5.2)."
        done
        rc=0; vip_tool check "$VIP_LOCAL" "$VIP_PEER" || rc=$?
        [ "$rc" -eq 2 ] && warn "That range overlaps a network already on this machine; the link may not work."
        VIP_NAME=$(vip_tool pick | awk '{print $3}')
        ok "This server's virtual IP will be ${VIP_LOCAL}"
    fi
    VIP_ENABLED="true"
}

show_vip_summary() {
    [ "$VIP_ENABLED" = true ] || return 0
    echo -e "  Virtual IP : this server ${BOLD}${VIP_LOCAL}${NC}  <->  other server ${BOLD}${VIP_PEER}${NC}  ${DIM}(device ${VIP_NAME})${NC}"
}

# ------------------------------------------------------------------ config + service
write_config() {
    local mode="$1" old_umask
    mkdir -p "$CONFIG_DIR"; chmod 700 "$CONFIG_DIR"
    old_umask=$(umask); umask 077
    NB_MODE="$mode" NB_PSK="$PSK" NB_PID="$PROFILE_ID" NB_TLS="$([ "$TRANSPORT" = tls ] && echo 1 || echo 0)" \
    NB_PORT="$PORT" NB_SERVER="${SERVER_IP}:${SERVER_PORT}" NB_POOL="$POOL" \
    NB_VIP="$VIP_ENABLED" NB_VLOCAL="$VIP_LOCAL" NB_VPEER="$VIP_PEER" NB_VNAME="$VIP_NAME" \
    NB_CERT="$CERT_FILE" NB_KEY="$KEY_FILE" NB_FP="$TLS_FP" NB_MAPS="$(printf '%s\n' "${PORTS[@]}")" \
    python3 - "$CONFIG" << 'PY'
import json, os, sys
e = os.environ
tls = e["NB_TLS"] == "1"
cfg = {"mode": e["NB_MODE"], "psk": e["NB_PSK"], "profile_id": e["NB_PID"], "log_level": "info"}
if e["NB_MODE"] == "server":
    cfg["listen"] = "0.0.0.0:" + e["NB_PORT"]
    cfg["tls"] = {"enabled": tls, "cert": e["NB_CERT"], "key": e["NB_KEY"]} if tls else {"enabled": False}
    maps = []
    for line in e["NB_MAPS"].splitlines():
        if line.strip():
            t, b, g = line.split("|")
            maps.append({"type": t, "bind": "0.0.0.0:" + b, "target": int(g)})
    cfg["maps"] = maps
else:
    cfg["server"] = e["NB_SERVER"]
    cfg["pool"] = int(e["NB_POOL"])
    cfg["tls"] = {"enabled": tls, "fingerprint": e["NB_FP"]} if tls else {"enabled": False}
if e.get("NB_VIP") == "true":
    cfg["virtual_ip"] = {"enabled": True, "name": e["NB_VNAME"], "local": e["NB_VLOCAL"], "peer": e["NB_VPEER"], "mtu": 1280}
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
PY
    local rc=$?
    umask "$old_umask"
    [ $rc -eq 0 ] || error "Could not write the configuration."
    chmod 600 "$CONFIG"
    ok "Config written: ${CONFIG}"
}

install_service() {
    local py; py=$(command -v python3)
    cat > "$SERVICE_FILE" << EOF
[Unit]
Description=NetBridge Tunnel (${LABEL})
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=${py} ${CORE} -c ${CONFIG}
Restart=always
RestartSec=5
RestartPreventExitStatus=78
TimeoutStopSec=15
LimitNOFILE=1048576
NoNewPrivileges=true
StandardOutput=journal
StandardError=journal
SyslogIdentifier=${SERVICE_NAME}

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable "$SERVICE_NAME" >/dev/null 2>&1
    ok "Service installed: ${SERVICE_NAME}"
}

SERVICE_STARTED="false"
start_service() {
    local waited=0
    SERVICE_STARTED="false"
    systemctl restart "$SERVICE_NAME"
    while [ "$waited" -lt 4 ]; do sleep 1; waited=$((waited+1)); systemctl is-active --quiet "$SERVICE_NAME" || break; done
    if systemctl is-active --quiet "$SERVICE_NAME"; then SERVICE_STARTED="true"; ok "Service is running."
    else warn "Service failed to start. Logs:"; journalctl -u "$SERVICE_NAME" -n 20 --no-pager; fi
}

detect_public_ip() {
    ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src"){print $(i+1);exit}}'
}

# ------------------------------------------------------------------ install flows
install_server() {
    hr "Install Server  (this machine has the PUBLIC ports users connect to - e.g. the Iran server)"
    install_core_if_missing
    ask_service_name
    ask_profile_id
    ask_transport
    echo ""
    ask_num_range PORT "Tunnel port (the other server connects here)" 8443 1 65535
    port_in_use "$PORT" tcp && warn "TCP ${PORT} is already in use here."
    echo ""
    ask_psk server
    [ "$TRANSPORT" = tls ] && { echo ""; make_cert; }
    ask_ports
    ask_virtual_ip server
    echo ""
    write_config server
    install_service
    start_service

    local pub; pub=$(detect_public_ip)
    echo ""
    if [ "$SERVICE_STARTED" = true ]; then echo -e "${GREEN}${BOLD}  Server installed successfully.${NC}"
    else echo -e "${YELLOW}${BOLD}  Server installed, but the service is not running. See logs above.${NC}"; fi
    echo ""
    echo -e "  Service    : ${BOLD}${SERVICE_NAME}${NC}"
    echo -e "  Transport  : ${BOLD}${TRANSPORT}${NC}"
    echo -e "  Tunnel port: ${BOLD}${PORT}${NC}   (this server's IP: ${BOLD}${pub:-?}${NC})"
    echo -e "  Profile ID : ${BOLD}${PROFILE_ID}${NC}"
    echo -e "  PSK        : ${BOLD}${PSK}${NC}"
    [ "$TRANSPORT" = tls ] && echo -e "  TLS fingerprint (SHA-256): ${BOLD}${TLS_FP}${NC}"
    local m; for m in "${PORTS[@]}"; do IFS='|' read -r t b g <<< "$m"; echo -e "  Map        : ${t} public ${BOLD}${b}${NC}  ->  other server 127.0.0.1:${BOLD}${g}${NC}"; done
    echo ""
    show_vip_summary
    [ "$VIP_ENABLED" = true ] && echo -e "  ${DIM}On the client choose the same Virtual IP option and enter the SERVER's virtual IP: ${VIP_LOCAL}${NC}"
    echo -e "  ${YELLOW}Firewall: allow TCP ${PORT} (tunnel)$(printf ' and each mapped port with its protocol').${NC}"
    echo -e "  ${DIM}Now run 'Install Client' on the OTHER server with the same transport, profile ID and PSK.${NC}"
    echo -e "  Logs       : journalctl -u ${SERVICE_NAME} -f"
    echo ""
}

install_client() {
    hr "Install Client  (this machine dials the server and hosts the real services - e.g. the foreign server)"
    install_core_if_missing
    ask_service_name
    ask_profile_id
    ask_transport
    echo ""
    while true; do
        ask_required SERVER_IP "Server IP or domain (the machine you ran 'Install Server' on)"
        validate_host "$SERVER_IP" && break
        warn "Enter a valid IPv4 address or domain name."
    done
    ask_num_range SERVER_PORT "Server tunnel port" 8443 1 65535
    echo ""
    ask_psk client
    TLS_FP=""
    if [ "$TRANSPORT" = tls ]; then
        echo ""
        info "Paste the server's TLS fingerprint to pin its certificate (protects against"
        info "man-in-the-middle). Leave blank to skip pinning (not recommended)."
        while true; do
            ask TLS_FP "TLS fingerprint (SHA-256 hex)" ""
            TLS_FP="$(echo "${TLS_FP,,}" | tr -d ': ')"
            [ -z "$TLS_FP" ] && { warn "Certificate pinning disabled."; break; }
            [[ "$TLS_FP" =~ ^[0-9a-f]{64}$ ]] && break
            warn "A SHA-256 fingerprint is 64 hex characters."
        done
    fi
    echo ""
    info "Pool = idle tunnel connections kept ready (more = better for many simultaneous users)."
    ask_num_range POOL "Connection pool size" 8 1 64
    ask_virtual_ip client
    echo ""
    PORTS=()
    write_config client
    install_service
    start_service

    echo ""
    if [ "$SERVICE_STARTED" = true ]; then echo -e "${GREEN}${BOLD}  Client installed successfully.${NC}"
    else echo -e "${YELLOW}${BOLD}  Client installed, but the service is not running. See logs above.${NC}"; fi
    echo ""
    echo -e "  Service   : ${BOLD}${SERVICE_NAME}${NC}"
    echo -e "  Server    : ${BOLD}${SERVER_IP}:${SERVER_PORT}${NC} (${TRANSPORT})"
    echo -e "  Pool      : ${BOLD}${POOL}${NC}"
    show_vip_summary
    echo ""
    echo -e "  ${DIM}Look for 'Connected !' in the logs. Real services (x-ui, SSH, ...) must listen on"
    echo -e "  127.0.0.1:<target> on THIS machine.${NC}"
    echo -e "  Logs      : journalctl -u ${SERVICE_NAME} -f"
    echo ""
}

# ------------------------------------------------------------------ performance tuning
SYSCTL_KEYS="net.core.default_qdisc net.ipv4.tcp_congestion_control net.core.rmem_max net.core.wmem_max net.ipv4.tcp_rmem net.ipv4.tcp_wmem net.ipv4.tcp_slow_start_after_idle net.ipv4.tcp_mtu_probing net.core.somaxconn net.core.netdev_max_backlog net.ipv4.tcp_max_syn_backlog"

kernel_tune_apply() {
    command -v sysctl >/dev/null 2>&1 || { warn "sysctl not found."; return 1; }
    local k v cc="" avail
    mkdir -p "$CONFIG_DIR"
    if [ ! -f "$SYSCTL_ORIG" ]; then
        for k in $SYSCTL_KEYS; do
            v=$(sysctl -n "$k" 2>/dev/null) && printf '%s=%s\n' "$k" "$v"
        done > "$SYSCTL_ORIG"
        ok "Original values saved: ${SYSCTL_ORIG}"
    fi
    modprobe tcp_bbr >/dev/null 2>&1 || true
    avail=$(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null)
    if [[ " $avail " == *" bbr "* ]]; then cc="bbr"; else warn "BBR is not available on this kernel/virtualization (have: ${avail:-unknown}); skipping it."; fi
    {
        echo "# NetBridge network tuning (remove with: Performance tuning -> Revert)"
        echo "net.core.default_qdisc=fq"
        [ -n "$cc" ] && echo "net.ipv4.tcp_congestion_control=${cc}"
        echo "net.core.rmem_max=33554432"
        echo "net.core.wmem_max=33554432"
        echo "net.ipv4.tcp_rmem=4096 131072 33554432"
        echo "net.ipv4.tcp_wmem=4096 131072 33554432"
        echo "net.ipv4.tcp_slow_start_after_idle=0"
        echo "net.ipv4.tcp_mtu_probing=1"
        echo "net.core.somaxconn=4096"
        echo "net.core.netdev_max_backlog=16384"
        echo "net.ipv4.tcp_max_syn_backlog=4096"
    } > "$SYSCTL_FILE"
    # apply line by line so one unsupported key (containers) does not stop the rest
    local line failed=0
    while IFS= read -r line; do
        [[ "$line" == \#* || -z "$line" ]] && continue
        sysctl -w "$line" >/dev/null 2>&1 || { warn "Could not set: ${line%%=*} (not allowed here)"; failed=$((failed+1)); }
    done < "$SYSCTL_FILE"
    ok "Kernel tuning applied (${failed} setting(s) not permitted by this system)."
    info "It persists across reboots. Existing tunnel connections pick up BBR when they reconnect;"
    info "restart services (menu 4) to apply to all now. Apply this on BOTH servers."
}

kernel_tune_revert() {
    local line
    if [ -f "$SYSCTL_ORIG" ]; then
        while IFS= read -r line; do [ -n "$line" ] && sysctl -w "$line" >/dev/null 2>&1; done < "$SYSCTL_ORIG"
        rm -f "$SYSCTL_ORIG"
        ok "Original kernel values restored."
    else
        warn "No saved original values; they return to defaults after a reboot."
    fi
    rm -f "$SYSCTL_FILE"
}

kernel_tune_show() {
    local k
    for k in net.ipv4.tcp_congestion_control net.core.default_qdisc net.core.rmem_max net.core.wmem_max net.ipv4.tcp_rmem net.ipv4.tcp_wmem net.ipv4.tcp_slow_start_after_idle net.ipv4.tcp_mtu_probing; do
        printf '    %-42s %s\n' "$k" "$(sysctl -n "$k" 2>/dev/null || echo n/a)"
    done
    [ -f "$SYSCTL_FILE" ] && ok "NetBridge tuning is installed." || info "NetBridge tuning is not installed."
}

set_uvloop() {  # $1 = true|false : edit every config
    local cfg
    for cfg in "${CONFIG_DIR}"/*.json; do
        [ -f "$cfg" ] || continue
        python3 - "$cfg" "$1" << 'PY'
import json, sys
p, v = sys.argv[1], sys.argv[2] == "true"
c = json.load(open(p))
if "mode" not in c:
    sys.exit(0)
if v: c["uvloop"] = True
else: c.pop("uvloop", None)
json.dump(c, open(p, "w"), indent=2); open(p, "a").write("\n")
PY
    done
}

perf_menu() {
    hr "Performance tuning"
    echo "    1)  Apply kernel TCP tuning (BBR + bigger buffers)   <- biggest gain on long/lossy links"
    echo "    2)  Show current kernel values"
    echo "    3)  Revert kernel tuning"
    echo "    4)  Enable uvloop (faster event loop, experimental)"
    echo "    5)  Disable uvloop"
    echo "    0)  Back"
    echo ""
    ask PCH "Choice" "1"
    case "$PCH" in
        1) kernel_tune_apply ;;
        2) kernel_tune_show ;;
        3) kernel_tune_revert ;;
        4)
            python3 -c 'import uvloop' 2>/dev/null || install_packages python3-uvloop -- python3-uvloop -- py3-uvloop -- python-uvloop || true
            if python3 -c 'import uvloop' 2>/dev/null; then
                set_uvloop true; ok "uvloop enabled in all configs. Restart services (menu 4) to apply."
            else
                warn "uvloop could not be installed from the system packages (try: pip3 install uvloop)."
            fi ;;
        5) set_uvloop false; ok "uvloop disabled. Restart services (menu 4) to apply." ;;
        0|"") return 0 ;;
        *) warn "Invalid choice." ;;
    esac
}

# ------------------------------------------------------------------ management
list_services() {
    local cfg name
    for cfg in "${CONFIG_DIR}"/*.json; do
        [ -f "$cfg" ] || continue
        name=$(basename "$cfg" .json)
        [ -f "/etc/systemd/system/${APP}-${name}.service" ] && echo "${APP}-${name}.service"
    done | sort -u
}

PICKED_SVC=""
pick_service() {
    PICKED_SVC=""
    local prompt="${1:-Select service}" i st
    mapfile -t SERVICES < <(list_services)
    if [ ${#SERVICES[@]} -eq 0 ]; then warn "No NetBridge services found."; return 1; fi
    if [ ${#SERVICES[@]} -eq 1 ]; then PICKED_SVC="${SERVICES[0]}"; return 0; fi
    echo -e "  ${BOLD}Available services:${NC}"
    for i in "${!SERVICES[@]}"; do
        if systemctl is-active --quiet "${SERVICES[$i]}"; then st="${GREEN}running${NC}"; else st="${RED}stopped${NC}"; fi
        echo -e "    $((i+1)))  ${SERVICES[$i]}   [${st}]"
    done
    echo ""
    ask_num_range IDX "$prompt" 1 1 "${#SERVICES[@]}"
    PICKED_SVC="${SERVICES[$((IDX-1))]}"
}

cfg_of() { echo "${CONFIG_DIR}/${1#${APP}-}"; }

show_status() {
    hr "Service Status"
    mapfile -t SERVICES < <(list_services)
    [ ${#SERVICES[@]} -eq 0 ] && { warn "No NetBridge services found."; return; }
    local svc
    for svc in "${SERVICES[@]}"; do
        echo -e "${BOLD}${svc}${NC}"
        systemctl status "$svc" --no-pager --lines=5 2>/dev/null || true
        echo ""
    done
}

service_control() {
    hr "Service Control"
    pick_service "Manage" || return 0
    local svc="${PICKED_SVC%.service}"
    echo ""
    echo "  1)  Restart"; echo "  2)  Stop"; echo "  3)  Start"; echo "  4)  Status"; echo "  0)  Back"; echo ""
    ask ACT "Action" "1"
    case "$ACT" in
        1) systemctl restart "$svc"; sleep 2; systemctl is-active --quiet "$svc" && ok "Running." || warn "Failed to start - see logs." ;;
        2) systemctl stop "$svc" && ok "Stopped." || warn "Could not stop." ;;
        3) systemctl start "$svc"; sleep 2; systemctl is-active --quiet "$svc" && ok "Running." || warn "Failed to start - see logs." ;;
        4) systemctl status "$svc" --no-pager --lines=10 2>/dev/null || true ;;
        0|"") return 0 ;;
        *) warn "Invalid action." ;;
    esac
}

edit_config() {
    hr "Edit Config"
    pick_service "Edit config for" || return 0
    local svc="${PICKED_SVC%.service}" cfg ed="${EDITOR:-}" cand
    cfg="$(cfg_of "$svc").json"
    [ -f "$cfg" ] || { warn "No config file for ${svc}."; return 0; }
    if [ -z "$ed" ]; then for cand in nano vim vi; do command -v "$cand" >/dev/null 2>&1 && { ed="$cand"; break; }; done; fi
    [ -z "$ed" ] && { warn "No editor found (nano/vim/vi)."; return 0; }
    cp "$cfg" "${cfg}.bak" && info "Backup saved: ${cfg}.bak"
    "$ed" "$cfg"
    if ! python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$cfg" 2>/dev/null; then
        warn "The file is not valid JSON."
        ask REVERT "Restore the backup? (y/n)" "y"
        [ "$REVERT" = "y" ] && cp "${cfg}.bak" "$cfg" && ok "Reverted."
        return 0
    fi
    ask DORESTART "Restart the service to apply changes? (y/n)" "y"
    [ "$DORESTART" = "y" ] && { systemctl restart "$svc"; sleep 2; systemctl is-active --quiet "$svc" && ok "Running with new config." || warn "Failed to start - check the config."; }
}

show_logs() { hr "Logs"; pick_service "Logs for" || return 0; journalctl -u "$PICKED_SVC" -n 80 --no-pager; }

show_logs_live() {
    hr "Live Logs"
    pick_service "Follow logs for" || return 0
    info "Following ${PICKED_SVC} - press Ctrl+C to return to the menu."
    trap ' ' INT
    journalctl -u "$PICKED_SVC" -n 40 -f --no-pager
    trap - INT
    echo ""; ok "Stopped following logs."
}

show_info() {
    hr "Connection Info"
    pick_service "Show info for" || return 0
    local svc="${PICKED_SVC%.service}" cfg
    cfg="$(cfg_of "$svc").json"
    python3 - "$cfg" << 'PY'
import hashlib, json, ssl, sys
c = json.load(open(sys.argv[1]))
print("  Mode       :", c["mode"])
print("  Profile ID :", c.get("profile_id"))
print("  PSK        :", c["psk"])
t = c.get("tls") or {}
print("  Transport  :", "tls" if t.get("enabled") else "tcp")
if c["mode"] == "server":
    print("  Tunnel     :", c["listen"])
    if t.get("enabled"):
        der = ssl.PEM_cert_to_DER_cert(open(t["cert"]).read())
        print("  Fingerprint:", hashlib.sha256(der).hexdigest())
    for m in c.get("maps", []):
        print("  Map        : %s %s -> client 127.0.0.1:%s" % (m["type"], m["bind"], m["target"]))
else:
    print("  Server     :", c["server"])
    print("  Pool       :", c.get("pool"))
    print("  Pinned FP  :", t.get("fingerprint") or "(none)")
v = c.get("virtual_ip") or {}
if v.get("enabled"):
    print("  Virtual IP : this server %s <-> other %s (device %s)" % (v["local"], v["peer"], v["name"]))
PY
}

diagnose() {
    hr "Diagnose - why does traffic not pass?"
    pick_service "Diagnose" || return 0
    local svc="${PICKED_SVC%.service}" cfg mode vname vpeer p
    cfg="$(cfg_of "$svc").json"
    [ -f "$cfg" ] || { warn "No config for ${svc}."; return 0; }
    mode=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["mode"])' "$cfg")
    if systemctl is-active --quiet "$svc"; then ok "Service is running ($mode)."; else warn "Service is NOT running."; journalctl -u "$svc" -n 15 --no-pager; return 0; fi
    echo ""; info "Recent warnings/errors from the tunnel:"
    journalctl -u "$svc" -n 300 --no-pager 2>/dev/null | grep -aE "WARNING|ERROR" | tail -8 | sed 's/^/    /'
    echo ""; info "Connection status lines:"
    journalctl -u "$svc" -n 300 --no-pager 2>/dev/null | grep -aE "status:|accepted|Connected" | tail -4 | sed 's/^/    /'
    echo ""
    if [ "$mode" = server ]; then
        info "Public ports this server must be listening on:"
        python3 - "$cfg" << 'PY' | while read -r t b; do
import json, sys
c = json.load(open(sys.argv[1]))
print("tcp", c["listen"].rsplit(":", 1)[1])
for m in c.get("maps", []):
    for k in (("tcp", "udp") if m["type"] == "both" else (m["type"],)):
        print(k, m["bind"].rsplit(":", 1)[1])
PY
            local flag="-ltn"; [ "$t" = udp ] && flag="-lun"
            if ss $flag 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${b}\$"; then ok "${t}/${b} is listening"; else warn "${t}/${b} is NOT listening"; fi
        done
        info "If users connect but nothing flows: on the CLIENT server look for 'cannot reach local service"
        info "127.0.0.1:<port>' (= the real service is not listening there). Here, 'no free tunnel connection'"
        info "means the client is not connected (or all connections are busy). Also open these ports in the firewall."
    else
        ask p "Local service port to test on THIS server (blank = skip)" ""
        if [ -n "$p" ]; then
            if timeout 4 bash -c "exec 3<>/dev/tcp/127.0.0.1/${p}" 2>/dev/null; then ok "127.0.0.1:${p} accepts connections."
            else warn "Nothing is listening on 127.0.0.1:${p}. The tunnel forwards to 127.0.0.1 only, so the service must listen on 127.0.0.1 or 0.0.0.0 (not only on the public IP)."; fi
        fi
    fi
    vname=$(python3 -c 'import json,sys; v=json.load(open(sys.argv[1])).get("virtual_ip") or {}; print(v.get("name","") if v.get("enabled") else "")' "$cfg")
    vpeer=$(python3 -c 'import json,sys; v=json.load(open(sys.argv[1])).get("virtual_ip") or {}; print(v.get("peer","") if v.get("enabled") else "")' "$cfg")
    if [ -n "$vname" ]; then
        echo ""
        if [ -d "/sys/class/net/${vname}" ]; then ok "Virtual interface ${vname} exists ($(cat /sys/class/net/${vname}/operstate 2>/dev/null))."; else warn "Virtual interface ${vname} is missing (TUN not available?)."; fi
        if command -v ping >/dev/null 2>&1; then
            if ping -c 2 -W 2 "$vpeer" >/dev/null 2>&1; then ok "ping ${vpeer} works through the virtual link."
            else warn "ping ${vpeer} failed. Is the other side running with the same Virtual IP pair (mirrored)?"; fi
        fi
    fi
}

update_core() {
    hr "Update Core"
    install_core
    ok "Core written: ${CORE} (v${CORE_VERSION})"
    mapfile -t SERVICES < <(list_services)
    [ ${#SERVICES[@]} -eq 0 ] && return 0
    ask RS "Restart all services now to use it? (y/n)" "y"
    if [ "$RS" = "y" ]; then
        local s; for s in "${SERVICES[@]}"; do systemctl restart "${s%.service}"; ok "Restarted ${s%.service}"; done
    fi
}

tester() {
    hr "Tester - can this machine reach the other server's tunnel port?"
    local host port
    while true; do ask_required host "Other server IP or domain"; validate_host "$host" && break; warn "Invalid host."; done
    ask_num_range port "Tunnel port" 8443 1 65535
    if timeout 6 bash -c "exec 3<>/dev/tcp/${host}/${port}" 2>/dev/null; then
        ok "TCP ${host}:${port} is reachable."
    else
        warn "Cannot connect to ${host}:${port}. Check that the server is running, the port matches,"
        warn "and the firewall / cloud security group allows TCP ${port}."
    fi
}

uninstall() {
    hr "Remove"
    mapfile -t SERVICES < <(list_services)
    [ ${#SERVICES[@]} -eq 0 ] && { warn "No NetBridge services found."; return; }
    local i
    echo "Installed services:"
    for i in "${!SERVICES[@]}"; do echo "  $((i+1)))  ${SERVICES[$i]}"; done
    echo "  a)  Remove ALL"; echo ""
    ask IDX "Select number (or a)" ""
    if [ "$IDX" = "a" ]; then TARGETS=("${SERVICES[@]}")
    else
        if ! [[ "$IDX" =~ ^[0-9]{1,9}$ ]] || (( 10#$IDX < 1 || 10#$IDX > ${#SERVICES[@]} )); then warn "Invalid selection."; return 1; fi
        TARGETS=("${SERVICES[$((10#$IDX-1))]}")
    fi
    warn "Will stop and remove: ${TARGETS[*]}"
    ask CONFIRM "Confirm? (yes/no)" "no"
    [ "$CONFIRM" != "yes" ] && { info "Cancelled."; return; }
    local svc n
    for svc in "${TARGETS[@]}"; do
        n="${svc%.service}"
        systemctl stop "$n" 2>/dev/null || true
        systemctl disable "$n" 2>/dev/null || true
        rm -f "/etc/systemd/system/${n}.service" "${CONFIG_DIR}/${n#${APP}-}.json" "${CONFIG_DIR}/${n#${APP}-}.json.bak"
        rm -f "${TLS_DIR}/${n#${APP}-}.crt" "${TLS_DIR}/${n#${APP}-}.key"
        ok "Removed: ${n}"
    done
    systemctl daemon-reload
    rmdir "$TLS_DIR" "$CONFIG_DIR" 2>/dev/null || true
    mapfile -t SERVICES < <(list_services)
    [ ${#SERVICES[@]} -eq 0 ] && rm -rf "$CORE_DIR"
    ok "Done."
}

show_banner() { echo ""; echo -e "  ${CYAN}${BOLD}NetBridge Tunnel Manager${NC}  v${CORE_VERSION}"; echo ""; }

show_menu() {
    echo -e "${BOLD}  Select an option:${NC}"
    echo ""
    echo -e "  ${BOLD}Install${NC}"
    echo "    1)  Install Server  (public ports - e.g. Iran)"
    echo "    2)  Install Client  (real services - e.g. foreign)"
    echo ""
    echo -e "  ${BOLD}Manage${NC}"
    echo "    3)  Service Status"
    echo "    4)  Service Control"
    echo "    5)  Edit Config"
    echo "    6)  Connection Info (PSK / fingerprint / maps / virtual IP)"
    echo "    7)  Diagnose (why does traffic not pass?)"
    echo ""
    echo -e "  ${BOLD}Logs${NC}"
    echo "    8)  Recent Logs"
    echo "    9)  Live Logs"
    echo ""
    echo -e "  ${BOLD}Other${NC}"
    echo "   10)  Tester (is the other server's port reachable?)"
    echo "   11)  Update Core"
    echo "   12)  Remove"
    echo "   13)  Performance tuning (BBR, buffers)"
    echo "    0)  Exit"
    echo ""
    ask CHOICE "Choice" ""
}

run_action() { ( "$@" ); return 0; }
pause() { echo ""; printf '  Press Enter to return: '; read -r _ || exit 130; }

if [ "${BASH_SOURCE[0]}" != "${0}" ]; then return 0 2>/dev/null || true; fi

[ "$EUID" -ne 0 ] && { echo -e "${RED}[ERR ]${NC}  Run as root: sudo bash $0"; exit 1; }
ensure_runtime_dependencies

while true; do
    clear 2>/dev/null || true
    show_banner
    show_menu
    case "$CHOICE" in
        1) run_action install_server ;;
        2) run_action install_client ;;
        3) run_action show_status ;;
        4) run_action service_control ;;
        5) run_action edit_config ;;
        6) run_action show_info ;;
        7) run_action diagnose ;;
        8) run_action show_logs ;;
        9) run_action show_logs_live ;;
        10) run_action tester ;;
        11) run_action update_core ;;
        12) run_action uninstall ;;
        13) run_action perf_menu ;;
        0) echo -e "\n  ${CYAN}Bye.${NC}\n"; exit 0 ;;
        *) warn "Invalid choice: ${CHOICE}" ;;
    esac
    pause
done
