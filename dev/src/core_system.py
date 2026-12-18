# ---------------------------------------------------------------- the system

def fw_mode():
    return read_file(FWDIR + "/mode", "off").strip() or "off"


def fw(*args):
    return run(FW, *args)


def bridge_names():
    out = {}
    for line in read_file(FWDIR + "/names").splitlines():
        w = line.split()
        if len(w) == 2:
            out[w[0]] = w[1]
    return out


def docker_networks():
    """name -> details for every Docker network. (None, error) if Docker can't be reached."""
    rc, out, err = run("docker", "network", "ls", "--format", "{{.Name}}")
    if rc:
        return None, (err.strip() or "Docker can't be reached")
    names = out.split()
    if not names:
        return {}, ""
    rc, out, err = run("docker", "network", "inspect", *names)
    try:
        data = json.loads(out or "[]")
    except ValueError:
        return None, "couldn't read Docker's network list"
    nets = {}
    for n in data:
        opts = n.get("Options") or {}
        br = opts.get("com.docker.network.bridge.name") or "br-" + n.get("Id", "")[:12]
        conts = sorted(c.get("Name", "?") for c in (n.get("Containers") or {}).values())
        ips = {c.get("Name", "?"): c.get("IPv4Address", "").split("/")[0]
               for c in (n.get("Containers") or {}).values() if c.get("IPv4Address")}
        subnet = ", ".join(c.get("Subnet", "") for c in ((n.get("IPAM") or {}).get("Config") or [])
                           if c.get("Subnet"))
        nets[n["Name"]] = dict(name=n["Name"], driver=n.get("Driver", ""), bridge=br, containers=conts, ips=ips,
                               subnet=subnet, ipv6=bool(n.get("EnableIPv6")),
                               internal=bool(n.get("Internal")))
    return nets, ""


def containers_of(nets):
    """container -> its networks"""
    out = {}
    for n in nets.values():
        for c in n["containers"]:
            out.setdefault(c, []).append(n["name"])
    return out


def published_ports():
    rc, out, _ = run("docker", "ps", "--format", "{{.Names}}\t{{.Ports}}")
    ports = {}
    for line in out.splitlines():
        n, _, p = line.partition("\t")
        for x in p.split(", "):
            if "->" in x:
                ports[x.split("->")[0].rsplit(":", 1)[-1] + "/" + x.rsplit("/", 1)[-1]] = n
    return ports


def forwarded_ports(nets):
    """(container address, container port, proto) -> port on this server, from Docker's published ports"""
    rc, out, _ = run("docker", "ps", "--format", "{{.Names}}\t{{.Ports}}")
    ips = {}
    for n in (nets or {}).values():
        for c, ip in n.get("ips", {}).items():
            ips.setdefault(c, []).append(ip)
    m = {}
    for line in out.splitlines():
        name, _, p = line.partition("\t")
        for x in p.split(", "):
            mm = re.match(r".*:(\d+)->(\d+)/(\w+)$", x.strip())
            if mm:
                for ip in ips.get(name, []):
                    m[(ip, int(mm[2]), mm[3])] = int(mm[1])
    return m


def host_info():
    info = dict(addrs=set(), casts={"255.255.255.255"}, gateway="", dev="", lan="", addr="")
    rc, out, _ = run("ip", "-j", "-4", "route", "show", "default")
    try:
        r = json.loads(out or "[]")
        if r:
            info["gateway"], info["dev"] = r[0].get("gateway", ""), r[0].get("dev", "")
    except ValueError:
        pass
    rc, out, _ = run("ip", "-j", "-4", "addr")
    try:
        for i in json.loads(out or "[]"):
            for a in i.get("addr_info", []):
                info["addrs"].add(a["local"])
                net = ipaddress.ip_network(f"{a['local']}/{a['prefixlen']}", False)
                if a["prefixlen"] < 31:
                    info["casts"].add(str(net.broadcast_address))
                if i.get("ifname") == info["dev"] and not info["lan"]:
                    info["lan"], info["addr"] = str(net), a["local"]
    except ValueError:
        pass
    return info


def parse_sets(js):
    now, days = time.time(), 30 * 86400
    st = dict(loaded=True, seen={}, first={}, late={}, allow_hits={}, dnsused={})
    for x in js.get("nftables", []):
        if "set" in x and x["set"].get("name") in ("seen", "first", "late", "dnsused"):
            rows = {}
            for e in x["set"].get("elem", []):
                e = e.get("elem", e) if isinstance(e, dict) else e
                if not isinstance(e, dict):
                    continue
                key = tuple(e["val"]["concat"]) if isinstance(e.get("val"), dict) else (e.get("val"),)
                rows[key] = (now - days + e.get("expires", days), e.get("counter", {}).get("packets", 0))
            st[x["set"]["name"]] = rows
        if "rule" in x:
            c = x["rule"].get("comment", "")
            if c.startswith("allow "):
                n = sum(e["counter"].get("packets", 0) for e in x["rule"].get("expr", []) if "counter" in e)
                try:
                    st["allow_hits"][int(c[6:])] = n
                except ValueError:
                    pass
    return st


def nft_state():
    rc, out, _ = run("nft", "-j", "list", "table", "inet", "public_firewall")
    if rc:
        return dict(loaded=False, seen={}, first={}, late={}, allow_hits={}, dnsused={})
    try:
        return parse_sets(json.loads(out))
    except (ValueError, KeyError, TypeError):
        return dict(loaded=True, seen={}, first={}, late={}, allow_hits={}, dnsused={})


class Classifier:
    """Says what an address is, and whether a blocked event is noise or worth a look."""

    def __init__(self, conf=None, pconf=None, host=None, ports=None):
        self.conf = conf or FwConf.load()
        self.host = host or host_info()
        self.ports = ports if ports is not None else {}
        self.sensitive = []
        for s in (pconf or pconf_load()).get("sensitive", "").replace(",", " ").split():
            try:
                self.sensitive.append(ipaddress.IPv4Network(s, strict=False))
            except ValueError:
                pass

    def is_sensitive(self, ip):
        try:
            a = ipaddress.IPv4Address(ip)
        except ValueError:
            return False
        return any(a in n for n in self.sensitive)

    def what(self, ip, proto="", port=0):
        lbl = self.conf.label(ip)
        if lbl:
            return lbl
        if ip in self.host["addrs"]:
            c = self.ports.get(f"{port}/{proto}")
            return f"{c} (on this server)" if c else "this server"
        if ip == self.host["gateway"]:
            return "router"
        if self.is_sensitive(ip):
            return "sensitive address"
        return ""

    def category(self, action, ip, proto, port):
        if action == "late":
            return "late"
        if action in ("allow", "net", "dns"):
            return "ok"
        if action in ("dnsoff", "limit"):
            return action
        try:
            first = int(ip.split(".")[0])
        except ValueError:
            first = 0
        if proto == "udp" and (ip in self.host["casts"] or 224 <= first <= 239):
            return "noise"
        if proto == "udp" and int(port or 0) == 5351 and ip in self.host["addrs"]:
            return "noise"
        return "flag"

    def high(self, ip):
        return self.is_sensitive(ip) or ip in self.host["addrs"] or ip == self.host["gateway"]


# ---------------------------------------------------------------- the 60 second undo

def undo_pending():
    """seconds left before the last change is undone, or None"""
    d = read_file(SNAP + "/deadline").strip()
    if not os.path.isdir(SNAP) or not d:
        return None
    try:
        return max(0, int(float(d) - time.time()))
    except ValueError:
        return 0


def snapshot():
    if os.path.isdir(SNAP):
        return  # a change is already waiting: keep the oldest copy
    os.makedirs(SNAP)
    for src, name in ((CONF, "conf"), (PCONF, "pconf"), (FWDIR + "/mode", "mode")):
        if os.path.exists(src):
            shutil.copy2(src, f"{SNAP}/{name}")


def _stop_undo_timer():
    if has_systemd():
        run("systemctl", "stop", "pfw-rollback.timer")
        run("systemctl", "reset-failed", "pfw-rollback.service", "pfw-rollback.timer")
    pid = read_file(SNAP + "/pid").strip()
    if pid.isdigit() and int(pid) != os.getpid():
        try:
            os.killpg(int(pid), signal.SIGTERM)
        except OSError:
            pass


def schedule_undo(secs=UNDO_SECS):
    """Undo the change in secs unless kept. Runs outside pfw, so it still happens if pfw or SSH dies."""
    _stop_undo_timer()
    cmd = [sys.executable, self_path(), "rollback"]
    ok = False
    if has_systemd() and shutil.which("systemd-run"):
        rc, _, _ = run("systemd-run", "--quiet", "--unit=pfw-rollback", f"--on-active={secs}",
                       "--timer-property=AccuracySec=1s", *cmd)
        ok = rc == 0
    if not ok:
        p = subprocess.Popen(["sh", "-c", f'sleep {secs}; exec "$0" "$@"', *cmd],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
        write_file(SNAP + "/pid", str(p.pid))
    write_file(SNAP + "/deadline", str(time.time() + secs))


def keep_change():
    if not os.path.isdir(SNAP):
        return False
    _stop_undo_timer()
    shutil.rmtree(SNAP, ignore_errors=True)
    return True


def rollback():
    """Put back the config and mode from before the change."""
    if not os.path.isdir(SNAP):
        return False, "nothing to undo"
    _stop_undo_timer()
    for name, dst in (("conf", CONF), ("pconf", PCONF), ("mode", FWDIR + "/mode")):
        if os.path.exists(f"{SNAP}/{name}"):
            shutil.copy2(f"{SNAP}/{name}", dst)
    m = read_file(SNAP + "/mode", "off").strip() or "off"
    shutil.rmtree(SNAP, ignore_errors=True)
    rc, out, err = fw(m if m in ("watch", "block") else "off")
    return rc == 0, (out + err).strip()


