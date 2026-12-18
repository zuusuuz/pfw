# ---------------------------------------------------------------- the logger

NFNL_SUBSYS_ULOG = 4
NFULA_PACKET_HDR, NFULA_IFINDEX_INDEV, NFULA_PAYLOAD, NFULA_PREFIX, NFULA_CT = 1, 4, 9, 10, 18


def _nla(t, data):
    n = 4 + len(data)
    return struct.pack("=HH", n, t) + data + b"\0" * ((4 - n % 4) % 4)


def _nl_msgs(data):
    off = 0
    while off + 16 <= len(data):
        n, typ, flags, seq, pid = struct.unpack_from("=IHHII", data, off)
        if n < 16:
            break
        yield typ, data[off + 16:off + n]
        off += (n + 3) & ~3


def _attrs(b):
    d, off = {}, 0
    while off + 4 <= len(b):
        n, t = struct.unpack_from("=HH", b, off)
        if n < 4:
            break
        d[t & 0x3fff] = b[off + 4:off + n]
        off += (n + 3) & ~3
    return d


class Nflog:
    """Reads packets that nftables logs with 'log group N', straight from the kernel."""

    def __init__(self, group):
        self.group, self.seq = group, 0
        self.s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)  # NETLINK_NETFILTER
        for opt in (33, socket.SO_RCVBUF):  # SO_RCVBUFFORCE, then the normal one
            try:
                self.s.setsockopt(socket.SOL_SOCKET, opt, 4 << 20)
                break
            except OSError:
                pass
        self.s.bind((0, 0))
        self._cfg(_nla(1, struct.pack("B", 1)))                     # bind to the group
        self._cfg(_nla(2, struct.pack(">IBB", 96, 2, 0)))           # copy 96 bytes of each packet
        try:
            self._cfg(_nla(6, struct.pack(">H", 2)))                # with connection tracking details
            self.ct = True
        except OSError:
            self.ct = False

    def _cfg(self, attrs):
        self.seq += 1
        body = struct.pack("BBH", 0, 0, socket.htons(self.group)) + attrs
        self.s.send(struct.pack("=IHHII", 16 + len(body), (NFNL_SUBSYS_ULOG << 8) | 1, 1 | 4, self.seq, 0) + body)
        self.s.settimeout(2)
        while True:
            for typ, body in _nl_msgs(self.s.recv(65536)):
                if typ == 2:
                    err = struct.unpack("=i", body[:4])[0]
                    if err:
                        raise OSError(-err, os.strerror(-err))
                    return

    def read(self, timeout=1.0):
        """yields (prefix, in-interface, src, dst, proto, dport)"""
        self.s.settimeout(timeout)
        try:
            data = self.s.recv(1 << 20)
        except socket.timeout:
            return
        except OSError:
            return  # ENOBUFS: the kernel dropped some, carry on
        for typ, body in _nl_msgs(data):
            if typ != (NFNL_SUBSYS_ULOG << 8):
                continue
            a = _attrs(body[4:])
            ev = self._decode(a)
            if ev:
                yield ev

    @staticmethod
    def _decode(a):
        prefix = a.get(NFULA_PREFIX, b"").rstrip(b"\0").decode(errors="replace")
        dev = ""
        if NFULA_IFINDEX_INDEV in a:
            try:
                dev = socket.if_indextoname(struct.unpack(">I", a[NFULA_IFINDEX_INDEV])[0])
            except OSError:
                dev = "?"
        src = dst = ""
        proto, sport, dport, orig = 0, 0, 0, False
        p = a.get(NFULA_PAYLOAD, b"")
        if len(p) >= 20 and p[0] >> 4 == 4:
            ihl = (p[0] & 15) * 4
            proto, src, dst = p[9], socket.inet_ntoa(p[12:16]), socket.inet_ntoa(p[16:20])
            if proto in (6, 17) and len(p) >= ihl + 4:
                sport, dport = struct.unpack(">HH", p[ihl:ihl + 4])
        if NFULA_CT in a:  # the original destination, before Docker's port forwarding changed it
            try:
                tup = _attrs(_attrs(a[NFULA_CT])[1])
                ip = _attrs(tup[1])
                pr = _attrs(tup[2])
                src, dst = socket.inet_ntoa(ip[1]), socket.inet_ntoa(ip[2])
                proto = pr[1][0]
                if 2 in pr:
                    sport = struct.unpack(">H", pr[2][:2])[0]
                if 3 in pr:
                    dport = struct.unpack(">H", pr[3][:2])[0]
                orig = True
            except (KeyError, IndexError, OSError, struct.error):
                pass
        if not dst:
            return None
        return prefix, dev, src, sport, dst, {6: "tcp", 17: "udp", 1: "icmp"}.get(proto, str(proto)), dport, orig


def parse_prefix(prefix):
    w = prefix.split()
    action = w[1] if len(w) > 1 else "?"
    rule = int(w[2]) if len(w) > 2 and w[2].isdigit() else 0
    return action, rule


class RotatingLog:
    def __init__(self, path, max_bytes, keep):
        self.path, self.max, self.keep = path, max_bytes, keep

    def write(self, lines):
        if not lines:
            return
        data = "".join(lines)
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        try:
            size = os.path.getsize(self.path)
        except OSError:
            size = 0
        if size and size + len(data) > self.max:
            self.rotate()
        with open(self.path, "a") as f:
            f.write(data)

    def rotate(self):
        if self.keep <= 0:
            open(self.path, "w").close()
            return
        for i in range(self.keep - 1, 0, -1):
            if os.path.exists(f"{self.path}.{i}"):
                os.replace(f"{self.path}.{i}", f"{self.path}.{i + 1}")
        os.replace(self.path, self.path + ".1")
        for old in range(self.keep + 1, self.keep + 20):  # tidy up after 'keep' was lowered
            try:
                os.remove(f"{self.path}.{old}")
            except OSError:
                break


def load_marks():
    try:
        m = json.loads(read_file(TEST_MARKS, "{}"))
        return dict(until=m.get("until", 0), set=set(m.get("tuples", [])))
    except ValueError:
        return None


def logger_main():
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    os.makedirs(RUN, exist_ok=True)
    reader, last_try = None, 0
    s, last_reload = pconf_load(), 0
    cls = None
    live, hist = {}, {}
    last_live = last_hist = time.time()
    names = {}

    fwd = {}

    subnets = []

    def reload():
        nonlocal s, cls, names, fwd, subnets
        s = pconf_load()
        cls = Classifier(pconf=s, ports=published_ports())
        names = bridge_names()
        nets = docker_networks()[0]
        fwd = forwarded_ports(nets)
        subnets = []
        for n in (nets or {}).values():
            for x in (n.get("subnet") or "").split(","):
                try:
                    subnets.append(ipaddress.IPv4Network(x.strip(), strict=False))
                except ValueError:
                    pass

    run("modprobe", "nf_conntrack_netlink")  # lets the kernel tell us the address before port forwarding

    def add(buf, key, ev):
        cur = buf.get(key)
        if cur:
            cur["n"] += 1
            cur["t"] = ev["t"]
        else:
            buf[key] = dict(ev)

    def flush_hist():
        d = history_dir(s)
        if not d or not hist:
            hist.clear()
            return
        mx, keep = pint(s, "max_mb", 1) << 20, pint(s, "keep")
        lines = [json.dumps(e, separators=(",", ":")) + "\n" for e in hist.values()]
        RotatingLog(d + "/events.log", mx, keep).write(lines)
        RotatingLog(d + "/flagged.log", mx, keep).write([l for e, l in zip(hist.values(), lines) if e["c"] == "flag"])
        hist.clear()

    marks, marks_mtime = None, None
    last_dns = 0
    pub = load_pubseen()
    pub_dirty = False
    reload()
    write_file(LOGGER_VERSION, VERSION + "\n")  # so the test can tell an older logger is still running
    while not stop:
        now = time.time()
        if reader is None and now - last_try > 10:
            last_try = now
            try:
                reader = Nflog(LOGGROUP)
                print(f"listening on nflog group {LOGGROUP}" + ("" if reader.ct else " (no conntrack details)"),
                      flush=True)
            except OSError as e:
                print(f"can't listen for firewall events yet: {e}", file=sys.stderr, flush=True)
        if now - last_reload > 30:
            last_reload = now
            reload()
        if reader:
            try:
                mt = os.path.getmtime(TEST_MARKS)
            except OSError:
                mt = 0
            if mt != marks_mtime:
                marks_mtime, marks = mt, load_marks()
            for prefix, dev, src, sport, dst, proto, port, orig in reader.read(1.0):
                action, rule = parse_prefix(prefix)
                if action in ("pub", "pubout"):
                    pub_dirty |= note_pub(pub, action, src, dst, proto, port, orig, fwd, cls.host, subnets)
                    continue
                if not orig and (dst, port, proto) in fwd and cls.host["addr"]:
                    # no connection details from the kernel: undo Docker's port forwarding ourselves
                    dst, port = cls.host["addr"], fwd[(dst, port, proto)]
                test = marks and time.time() < marks["until"] and f"{src}|{sport}|{dst}|{port}" in marks["set"]
                if action == "late":
                    port = 0
                app = names.get(dev, dev)
                if action == "limit":
                    app = "outside Docker"
                ev = dict(t=round(time.time(), 1), a=action, app=app, src=src, dst=dst, p=proto, port=port,
                          n=1, c="test" if test else cls.category(action, dst, proto, port), hi=cls.high(dst), r=rule)
                ev["f"] = ev["t"]
                key = (action, app, dst, proto, port, bool(test))
                add(live, key, ev)
                add(hist, key, ev)
        else:
            time.sleep(1)
        now = time.time()
        if live and now - last_live >= 1:
            RotatingLog(LIVE, pint(s, "live_kb", 16) << 10, 1).write(
                [json.dumps(e, separators=(",", ":")) + "\n" for e in live.values()])
            live.clear()
            last_live = now
        if now - last_hist >= pint(s, "flush_secs", 1):
            flush_hist()
            if pub_dirty:
                save_pubseen(pub)
                pub_dirty = False
            if now - last_dns > 300:
                keep_dns_used()  # the firewall forgets these when its rules are reloaded
                last_dns = now
            last_hist = now
    flush_hist()
    save_pubseen(pub)


def dns_used(st=None):
    """{(ip, proto, port): last time} for the last 30 days, from the firewall and what was kept before"""
    try:
        kept = {tuple(k.split("|")): v for k, v in json.loads(read_file(DNSUSED, "{}")).items()}
    except ValueError:
        kept = {}
    for (ip, proto, port), (last, n) in (st if st is not None else nft_state()).get("dnsused", {}).items():
        k = (ip, proto, str(port))
        kept[k] = max(kept.get(k, 0), last)
    old = time.time() - 30 * 86400
    return {(ip, proto, int(port)): t for (ip, proto, port), t in kept.items() if t > old}


def keep_dns_used():
    d = dns_used()
    write_file(DNSUSED, json.dumps({f"{ip}|{p}|{port}": t for (ip, p, port), t in d.items()}))


def load_pubseen():
    try:
        d = json.loads(read_file(PUBSEEN, "")) or {}
    except ValueError:
        d = {}
    d.setdefault("since", time.time())
    d.setdefault("ports", {})
    return d


def save_pubseen(d):
    old = time.time() - 180 * 86400  # forget sources not seen for half a year
    for k in list(d["ports"]):
        d["ports"][k] = {s: v for s, v in d["ports"][k].items() if v[1] > old}
    write_file(PUBSEEN, json.dumps(d, separators=(",", ":")))


def note_pub(pub, action, src, dst, proto, port, orig, fwd, host, subnets=()):
    """Records a connection to a port Docker publishes. True if anything changed."""
    if proto not in ("tcp", "udp"):
        return False
    if (dst, port, proto) in fwd:
        hport = fwd[(dst, port, proto)]
    elif dst in host["addrs"] or orig:
        hport = port  # the address before Docker's port forwarding: a port on this server
    else:
        return False
    if action == "pubout":
        # From this server. Its address on a Docker network means docker-proxy (or something talking to the
        # container directly): whoever really connected can't be seen. Any other address of its own: this server.
        try:
            gw = any(ipaddress.IPv4Address(src) in n for n in subnets)
        except ValueError:
            gw = True
        if gw or src not in host["addrs"]:
            src = "unknown"
    key = f"{hport}/{proto}"
    t = round(time.time())
    e = pub["ports"].setdefault(key, {}).get(src)
    if e:
        e[1], e[2] = t, e[2] + 1
    else:
        pub["ports"][key][src] = [t, t, 1]
    return True


# ---------------------------------------------------------------- history

def read_history(kind="flagged", s=None):
    """events from the history files, oldest file first"""
    s = s or pconf_load()
    d = history_dir(s)
    if not d:
        return []
    base = f"{d}/{kind}.log"
    files = [f"{base}.{i}" for i in range(pint(s, "keep") + 5, 0, -1)] + [base]
    out = []
    for f in files:
        try:
            with open(f) as fh:
                for line in fh:
                    try:
                        out.append(json.loads(line))
                    except ValueError:
                        pass
        except OSError:
            pass
    return out


def flagged_summary(cls, st=None, s=None):
    """(app, dst, proto, port) -> dict with first, last, count, high, action"""
    agg = {}
    for e in read_history("flagged", s):
        k = (e.get("app"), e.get("dst"), e.get("p"), e.get("port"))
        a = agg.get(k)
        if a:
            a["f"] = min(a["f"], e.get("f", e["t"]))
            a["t"] = max(a["t"], e["t"])
            a["n"] += e.get("n", 1)
            a["a"] = e.get("a", a["a"])
        else:
            agg[k] = dict(app=k[0], dst=k[1], p=k[2], port=k[3], f=e.get("f", e["t"]), t=e["t"],
                          n=e.get("n", 1), a=e.get("a", "block"))
    st = st or nft_state()
    names = bridge_names()
    mode = fw_mode()
    runs = test_runs()
    for (br, ip, proto, port), (last, n) in st.get("seen", {}).items():
        if cls.category("block", ip, proto, port) != "flag":
            continue
        k = (names.get(br, br), ip, proto, port)
        first = st.get("first", {}).get((br, ip, proto, port), (last,))[0]
        tk = f"{br}|{ip}|{proto}|{port}"
        if k not in agg and any(r["start"] - 5 <= first and last <= r["end"] + 5 and n <= 3 * r["keys"].get(tk, 0)
                                for r in runs):
            continue  # only the self-test tried this (up to 3 tries per connection): leave it out of Flagged
        a = agg.get(k)
        if a:
            a["n"] = max(a["n"], n)
            a["t"] = max(a["t"], last)
            a["f"] = min(a["f"], first)
        else:
            agg[k] = dict(app=k[0], dst=ip, p=proto, port=port, f=first, t=last, n=n,
                          a="watch" if mode == "watch" else "block")
    for a in agg.values():
        a["hi"] = cls.high(a["dst"])
        a["what"] = cls.what(a["dst"], a["p"], a["port"])
    return agg


def load_dismissed():
    try:
        return json.loads(read_file(DISMISSED, "{}"))
    except ValueError:
        return {}


def save_dismissed(d):
    write_file(DISMISSED, json.dumps(d))


def clear_history():
    s = pconf_load()
    d = history_dir(s)
    if d and os.path.isdir(d):
        for f in os.listdir(d):
            if f.startswith(("flagged.log", "events.log")):
                os.remove(os.path.join(d, f))
    for f in os.listdir(RUN) if os.path.isdir(RUN) else []:
        if f.startswith("live.log"):
            os.remove(os.path.join(RUN, f))
    if os.path.exists(DISMISSED):
        os.remove(DISMISSED)
    if fw_mode() != "off":
        fw("clear")


