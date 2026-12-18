def svc_kind(svc, conts):
    """how a reverse proxy or tunnel reaches the apps: remote, container, hostnet or host"""
    if svc["where"] == "other":
        return "remote"
    if svc["where"] == "host":
        return "host"
    c = next((c for c in conts if c["name"] == svc["container"]), None)
    if not c:
        return "missing"
    return "hostnet" if c["mode"] == "host" else "container"


def compose_where(c):
    cp = c["compose"]
    if cp.get("files"):
        return f"{cp['files']}, service {cp['service'] or c['name']}"
    return f"the docker run command (or the tool) that starts {c['name']}, as it isn't from Docker Compose"


def port_spec(p):
    return f"{p['hport']}:{p['cport']}" + ("/udp" if p["proto"] == "udp" else "")


def load_fine():
    try:
        return json.loads(read_file(CHECKUP_FINE, "{}"))
    except ValueError:
        return {}


def _port_in(spec, port):
    if spec in ("any", "?", ""):
        return spec == "any"
    for x in spec.split(","):
        a, _, b = x.partition("-")
        if a.isdigit() and int(a) <= port <= int(b or a):
            return True
    return False


def _addr_in(spec, ip):
    for x in addr_parts(spec):
        try:
            if ipaddress.IPv4Address(ip) in ipaddress.IPv4Network(x, strict=False):
                return True
        except ValueError:
            pass
    return False


def limit_text(addrs):
    """the shortest address list for a limit line: one range covers the addresses inside it"""
    nets = ipaddress.collapse_addresses(ipaddress.IPv4Network(a, strict=False) for a in addrs)
    return ",".join(str(n.network_address) if n.prefixlen == 32 else str(n) for n in nets)


def checkup(conts, conf, s, svcs, pub, st, host, now=None, dnsoff=None, nets=None, limit_hits=None, script=None):
    """Everything here is read only. Returns dict(findings, ports, dns, days, watching, ...).
    nets: Docker's networks (name -> subnet, driver). limit_hits: the logger's 'limit' events.
    script: what the installed firewall script understands (script_features)."""
    now = now or time.time()
    nets = nets or {}
    F = []
    addr = host.get("addr", "")
    addrs = set(host.get("addrs", ())) | ({addr} if addr else set())
    gw = host.get("gateway", "")
    ip6 = host.get("ipv6") or dict(state="unknown", addrs=[], text="unknown")
    apps = {a["name"] for a in conf.apps if a["mode"] != "paused"}
    byname = {c["name"]: c for c in conts}

    def eff(c):  # the container whose network this one uses
        return byname.get(c.get("shares")) or c

    by_ip, ip_net = {}, {}
    for c in conts:
        for n, ip in c["nets"].items():
            if ip:
                by_ip[ip], ip_net[ip] = c["name"], n
    svc_ip = {}
    for x in svcs:
        for a in x["addrs"]:
            svc_ip.setdefault(a, x["name"])
    proxies = [dict(x, kind=svc_kind(x, conts)) for x in svcs if x["role"] in ("proxy", "tunnel")]
    proxy_conts = {x["container"] for x in proxies if x["where"] == "container"}
    public = {c["name"] for c in conts if set(eff(c)["nets"]) & apps} | proxy_conts
    public |= {c["name"] for c in conts if c.get("shares") in public}
    remote = [x for x in proxies if x["kind"] == "remote"]
    local_c = [x for x in proxies if x["kind"] == "container"]
    local_h = [x for x in proxies if x["kind"] in ("hostnet", "host")]
    proxy_ips = {a for x in remote for a in x["addrs"]}

    def who(src):
        if src == "unknown":
            return "unknown (through docker-proxy, which hides the source)"
        if src in addrs:
            return "this server"
        n = svc_ip.get(src) or conf.label(src) or by_ip.get(src) or ("router" if src == gw else "")
        if not n and is_public_ip(src):
            n = "the internet"
        return f"{src} ({n})" if n else src

    def kind_of(src):
        if src == "unknown":
            return "hidden"
        if src in addrs:
            return "self"
        if src in by_ip:
            return "container"
        if src in proxy_ips:
            return "proxy"
        return "internet" if is_public_ip(src) else "lan"

    def v4_subnet(n):
        for x in (nets.get(n) or {}).get("subnet", "").replace(",", " ").split():
            if is_ipv4_net(x):
                return str(ipaddress.IPv4Network(x, strict=False))
        return ""

    def keep_for(src):
        k = kind_of(src)
        if k == "container":
            return v4_subnet(ip_net.get(src, "")) or src
        return src if k in ("proxy", "lan", "internet") else None

    def allow_users(hport, proto):
        """apps your allow rules let reach this server's address on this port, with the range to keep for them"""
        out = []
        for i, a in enumerate(conf.allows, 1):
            if a["proto"] not in ("any", proto, "both") or not _port_in(a["port"], hport):
                continue
            if not any(_addr_in(a["addr"], h) for h in addrs):
                continue
            rng = v4_subnet(a["app"]) or ",".join(sorted({ip for c in conts for n, ip in c["nets"].items()
                                                           if n == a["app"] and ip}))
            out.append((a["app"], i, rng))
        return out

    def add(fid, sev, title, what, why, fix, cont=None, where="", preview=None):
        F.append(dict(id=fid, sev=sev, title=title, what=what, why=why, fix=fix, preview=preview or [],
                      container=cont["name"] if cont else "", where=where or (compose_where(cont) if cont else "")))

    def need_limit():
        """None if the installed script has what a limit line needs, otherwise what to do first"""
        if script is None:
            return ("The firewall isn't installed on this server yet. Install it first (run pfw), then check "
                    "again.")
        if "limit" not in script["kinds"] or "reload" not in script["commands"]:
            ver = f"version {script['version']}" if script["version"] != "?" else "an older version"
            return (f"The firewall script installed on this server ({ver}) doesn't understand limit lines yet. "
                    "Update it first: run the new pfw file (sudo python3 pfw) and choose Update. Then check again.")
        return None

    def preview(srcs, keep=None, moved=()):
        """what a change would have done to everything seen using the port. keep: the addresses a limit line
        keeps (None: the port goes away). moved: sources that are the proxy itself, pointed somewhere new."""
        rows, hit = [], 0
        for x, v in sorted(srcs.items(), key=lambda kv: -kv[1][1]):
            k = kind_of(x)
            verdict = ("the proxy" if x in moved else "CUT OFF" if keep is None else
                       "not affected" if k in ("self", "hidden") else
                       "kept" if any(_addr_in(a, x) for a in keep) else "BLOCKED")
            hit += verdict in ("CUT OFF", "BLOCKED")
            rows.append(f"  {verdict:<13}{who(x)}: last {fmt_time(v[1], compact=True)}, {v[2]} times")
        return [f"Would have been blocked in the {int(days)} days pfw has watched: " +
                ("nothing." if not hit else f"{hit} of the {len(srcs)} sources below.")] + rows

    # how long published ports have been watched
    since = pub.get("since") if pub else None
    days = (now - since) / 86400 if since else 0
    watching = bool(st.get("loaded"))
    seen = (pub or {}).get("ports", {})
    gated = []

    # ---- reverse proxy known?
    for x in proxies:
        if x["kind"] == "missing":
            add(f"svc-missing:{x['name']}", "low", f"{x['name']}: no running container called {x['container']}",
                f"Known services says {x['name']} runs in the container {x['container']}, but no running "
                "container has that name.", "The advice about published ports depends on where it runs.",
                "Settings, Known services: correct the container name, or say where it runs.")
    if not proxies and s.get("proxy_answer") != "none":
        add("proxy-unknown", "info", "Reverse proxy: not answered",
            "No reverse proxy or tunnel is listed, and Settings, Reverse proxy isn't set to none.",
            "Which published ports must stay open depends on it.",
            "Settings, Reverse proxy: add yours (on this server or another machine), or choose 'none'.")

    # ---- each container
    for c in sorted(conts, key=lambda c: c["name"]):
        pub_app = c["name"] in public
        svc = next((x for x in svcs if x["where"] == "container" and x["container"] == c["name"]), None)
        if c["mode"] == "host":
            add(f"hostnet:{c['name']}", "low" if svc else "medium", f"{c['name']} uses the host's network",
                f"{c['name']} runs with network_mode: host" + (f" (it's your {ROLES[svc['role']]} {svc['name']})"
                                                               if svc else "") + ".",
                "The firewall works on Docker networks, so it can't see or limit this container at all. If it "
                "faces the internet, it can reach everything in your home network." +
                (" Some reverse proxies, DNS servers and monitoring agents need it, which is why this is only low."
                 if svc else ""),
                f"If it doesn't need the host's network: in {compose_where(c)}, remove `network_mode: host`, give "
                "it a network (`networks:`) and publish only the ports it really needs (`ports:`).", c)
        for n in c["nets"]:
            drv = (nets.get(n) or {}).get("driver", "")
            if drv in ("macvlan", "ipvlan"):
                add(f"macvlan:{c['name']}", "low" if svc else "medium",
                    f"{c['name']} has its own address in your home network",
                    f"{c['name']} is on {n}, a {drv} network: it gets an address of its own in your home network, "
                    f"like another machine ({c['nets'][n] or 'address not shown'}).",
                    "Its traffic never passes this server's Docker bridges, so the firewall can't see or limit it. "
                    "If it faces the internet, it can reach everything in your home network.",
                    f"If it doesn't need its own address: in {compose_where(c)}, move it to a normal (bridge) "
                    "network and publish the ports it needs. If it does (DNS servers often do), limit what it can "
                    "reach on your router instead.", c)
        if pub_app and c["privileged"]:
            add(f"priv:{c['name']}", "high", f"{c['name']} is public and privileged",
                f"{c['name']} faces the internet and runs with privileged: true.",
                "A privileged container can do almost anything the server can. If someone breaks into the app, "
                "they own the server, and the firewall can't stop that.",
                f"In {compose_where(c)}, remove `privileged: true`. If it needs a device or a permission, add just "
                "that (`devices:` or `cap_add:`).", c)
        if pub_app and c["sock"]:
            add(f"sock:{c['name']}", "high", f"{c['name']} is public and can reach the Docker socket",
                f"{c['name']} faces the internet and has /var/run/docker.sock mounted.",
                "Whoever controls the Docker socket can start a privileged container, so someone who breaks "
                "into this app controls the whole server.",
                f"In {compose_where(c)}, remove the docker.sock volume. If it really needs Docker (Traefik does, to "
                "read labels), give it a socket proxy that only allows the read-only calls it uses, on a network "
                "only the two of them share, and don't publish the socket proxy's port.", c)
        if re.search(SOCKET_PROXY, c["image"], re.I):
            for p in c["ports"]:
                if not p["hip"].startswith("127."):
                    add(f"sockproxy:{c['name']}:{p['hport']}", "high",
                        f"Docker socket proxy {c['name']} is published on port {p['hport']}",
                        f"{c['name']} (image {c['image']}) passes Docker commands on to the Docker socket, and its "
                        f"port {p['hport']} is published on " +
                        (p["hip"] if p["hip"] not in ("", "0.0.0.0") else "every address of this server") + ".",
                        "Anything that can reach that port can use the Docker commands the proxy allows, which is "
                        "often enough to take over the server. Its own instructions say never to publish it.",
                        f"In {compose_where(c)}, remove `{port_spec(p)}` from ports. The containers that need it "
                        f"can reach {c['name']}:{p['cport']} over a Docker network they share with it.", c)
        dc = direct_client(c["image"])
        dc_txt = (f"Careful: {dc[0]} is often used directly, not through the proxy: {dc[1]}. None may have been "
                  "seen yet (a TV that was off, a phone that was away). If you have any, add their addresses, or "
                  f"your whole home range ({conf.settings.get('lan', 'like 192.168.1.0/24')}), or they stop working."
                  if dc else "")

        for p in c["ports"]:
            key = f"{p['hport']}/{p['proto']}"
            srcs = seen.get(key, {})
            if p["hip"] in ("::", "[::]"):
                if s.get("ipv6", "no") == "yes" or ip6["state"] == "off":
                    continue  # IPv6 is switched off: nothing can use it
                local6 = ip6["state"] == "local"
                add(f"ipv6:{c['name']}:{key}", "low" if local6 or not pub_app else "medium",
                    f"{c['name']} port {p['hport']} is also published on IPv6",
                    f"Docker publishes {c['name']}'s port {p['hport']}/{p['proto']} on IPv6 too ([::]:{p['hport']}). "
                    f"IPv6 on this server: {ip6['text']}.",
                    ("Devices in your home network can still reach link-local and home-only IPv6 addresses, so they "
                     "can open this port over IPv6, around the firewall. The internet can't, which is why this is "
                     "only low." if local6 else
                     "With a global IPv6 address, this port may be reachable over IPv6 from your home network and, "
                     "if your router allows it, from the internet.") +
                    " The firewall and its limit lines only cover IPv4, and connections over IPv6 show up here as "
                    "'unknown'.",
                    f"In {compose_where(c)}, under ports, change `{port_spec(p)}` to `0.0.0.0:{port_spec(p)}`. "
                    "If you use IPv6 on purpose, set 'IPv6 warnings' to off in Settings.", c)
                continue
            if p["hip"].startswith("127."):
                continue  # only this server can use it
            is_db = re.search(DB_IMAGES, c["image"], re.I)
            kinds = {x: kind_of(x) for x in srcs}
            internet = sorted(x for x, k in kinds.items() if k == "internet")
            au = allow_users(p["hport"], p["proto"])
            seen_txt = ("Seen using it: " + ", ".join(who(x) for x in sorted(srcs)) + "." if srcs else
                        f"Nothing used it in the {int(days)} days pfw has watched." if days >= 1 else
                        "pfw only just started watching who uses it.")
            if internet:
                add(f"internet:{c['name']}:{key}", "low" if dc or not pub_app else "medium",
                    f"{c['name']} port {p['hport']} is reached straight from the internet",
                    f"Internet addresses used {c['name']}'s published port {key}: " +
                    ", ".join(internet[:5]) + (f" and {len(internet) - 5} more" if len(internet) > 5 else "") + ".",
                    "Your router forwards this port to this server, so anyone on the internet can open it, without "
                    "going through a reverse proxy." + (" For a game server that's often the point." if dc else ""),
                    "If that's meant, leave it. If the reverse proxy or tunnel should be the only way in, remove the "
                    "port forward on your router. pfw won't suggest limiting this port, as that would cut off "
                    "those internet users.", c)
            gate = (f"pfw is still finding out who uses it ({max(1, int(WATCH_DAYS - days + 0.999))} days left). "
                    "It suggests a safe change once it has watched for 30 days.")
            if is_db:
                keep, lim = set(), False
                if days < WATCH_DAYS:
                    fix = gate
                else:
                    keep = ({keep_for(x) for x in srcs} - {None}) | {r for _, _, r in au if r}
                    from_pub = sorted({by_ip[x] for x in srcs if kinds[x] == "container" and by_ip[x] in public})
                    from_priv = sorted({by_ip[x] for x in srcs if kinds[x] == "container" and by_ip[x] not in public})
                    others = [x for x in srcs if kinds[x] in ("lan", "proxy", "hidden")]
                    if all(k == "self" for k in kinds.values()) and not au:
                        fix = (("Only this server used it" if srcs else f"Nothing used it in {int(days)} days") +
                               f". In {compose_where(c)}, under ports, change `{port_spec(p)}` to "
                               f"`127.0.0.1:{port_spec(p)}`, so only this "
                               f"server can reach it (as 127.0.0.1:{p['hport']}). If nothing needs it at all, remove "
                               "the line instead.")
                    elif from_priv and not (from_pub or others or au or internet):
                        fix = (f"Only private containers use it ({', '.join(from_priv)}). Let them reach it as "
                               f"{c['name']}:{p['cport']} over a Docker network they share with it, then remove "
                               f"`{port_spec(p)}` from ports in {compose_where(c)}.")
                    elif internet:
                        fix = "Check the port forward on your router first (see the finding about the internet)."
                    else:
                        lim = True
                        fix = need_limit() or (
                            "Let only what uses it now reach it. Add this line to /etc/public-firewall.conf, then run: "
                            f"public-firewall reload\n  limit {p['proto']} {p['hport']} {limit_text(keep) if keep else addr}"
                            "\nIt keeps everything seen in the last 30 days (see the preview below)." +
                            (f" Public apps ({', '.join(from_pub)}) keep reaching it through their allow rules; "
                             "don't give them a shared network with it." if from_pub else "") +
                            (" Connections through docker-proxy ('unknown') aren't affected." if "hidden" in
                             kinds.values() else ""))
                add(f"db:{c['name']}:{key}", "high" if pub_app else "medium",
                    f"{c['name']} publishes database port {p['hport']}",
                    f"{c['name']} (image {c['image']}) publishes {key} on " +
                    (f"{p['hip']}" if p["hip"] not in ("", "0.0.0.0") else "every address of this server") + ". " +
                    seen_txt, "Databases are rarely meant to be reached from other machines, and many have weak or "
                    "no passwords out of the box.", fix, c,
                    preview=preview(srcs, [limit_text(keep)] if keep else [addr]) if lim and srcs else None)
                continue
            if not srcs and watching and days >= WATCH_DAYS:
                if p["proto"] == "udp" and p["hport"] in DISCOVERY_PORTS:
                    pass  # broadcasts never show up, so it always looks unused
                else:
                    add(f"unused:{c['name']}:{key}", "low", f"{c['name']} port {p['hport']} looks unused",
                        f"Nothing used {c['name']}'s published port {key} in the {int(days)} days pfw has watched.",
                        "A published port is a way in. If nothing uses it, it's only risk. This says 'looks unused', "
                        "not 'safe to close': something that runs rarely (a backup, a yearly job) may still need it." +
                        (" " + dc_txt if dc else ""),
                        f"If you're sure nothing needs it: in {compose_where(c)}, remove `{port_spec(p)}` from "
                        "ports.", c)

            # ---- what the reverse proxy means for this port
            if c["name"] in proxy_conts or not proxies:
                continue
            via = [x for x in srcs if kinds[x] == "proxy"]
            if local_h:
                via += [x for x in srcs if kinds[x] == "self"]
            if local_c:
                via += [x for x in srcs if (kinds[x] == "container" and by_ip[x] in proxy_conts) or kinds[x] == "hidden"]
            if not (pub_app or via):
                continue
            if days < WATCH_DAYS:
                gated.append(f"{c['name']} {p['hport']}")
                continue
            if internet or not srcs:
                continue  # reached from the internet (see above), or unused (see above)
            keep = {keep_for(x) for x in srcs} - {None}
            keep |= {r for _, _, r in au if r}
            only = set(kinds[x] for x in srcs)
            strong = None
            if local_h and only <= {"self"} and not au:
                strong = "loopback"
            elif local_c and srcs and all(kinds[x] == "container" and by_ip[x] in proxy_conts for x in srcs) and not au:
                strong = "network"
            names = ", ".join(f"{x['name']} at {', '.join(x['addrs'])}" if x["kind"] == "remote" else x["name"]
                              for x in proxies)
            kept = [who(x) for x in srcs if kinds[x] in ("lan", "container")]
            notes = []
            if kept:
                notes.append("Kept because they used it: " + ", ".join(kept) + f". Take out any that shouldn't reach "
                             f"{c['name']} directly.")
            if au:
                notes.append("Kept because of your allow rules: " + ", ".join(
                    f"{a}'s network (rule {i})" if r else f"{a} (rule {i}: pfw couldn't find its range, add it by hand)"
                    for a, i, r in au) + ".")
            if any(kinds[x] in ("self", "hidden") for x in srcs):
                notes.append("Not affected: this server itself, and connections through docker-proxy ('unknown').")
            lt = limit_text(keep) if keep else addr
            limit_fix = (f"Add this line to /etc/public-firewall.conf, then run: public-firewall reload\n"
                         f"  limit {p['proto']} {p['hport']} {lt}\n" +
                         ("Nothing from another machine or container used it, so the line keeps only this server's "
                          "own address." if not keep else "It keeps everything seen in the last 30 days (see the "
                          "preview below).") + " Limit lines cover IPv4 only.")
            nl = need_limit()
            if nl:
                limit_fix = nl
            dc_note = ("\n\n! " + dc_txt) if dc else ""
            sev = "medium" if pub_app else "low"
            body_why = (f"Anything in your home network, and any container that can reach this server, could open "
                        f"{c['name']} directly on its port, skipping the proxy (and its HTTPS and login).")
            if strong == "loopback":
                px = ", ".join(x["name"] for x in local_h)
                add(f"loopback:{c['name']}:{key}", sev, f"Publish {c['name']} port {p['hport']} on 127.0.0.1 only",
                    f"Your reverse proxy {px} runs on this server outside Docker's networks, and in {int(days)} days "
                    f"only this server used {c['name']}'s port {key}.", body_why,
                    f"In {compose_where(c)}, under ports, change `{port_spec(p)}` to `127.0.0.1:{port_spec(p)}`, "
                    f"and point the proxy at 127.0.0.1:{p['hport']}.{dc_note}\n\nOr, to keep the port as it is: "
                    f"{limit_fix}", c,
                    preview=preview(srcs, None, set(srcs)) if srcs else None)
            elif strong == "network":
                px = local_c[0]
                net = f"{px['container']}-{c['name']}"
                add(f"network:{c['name']}:{key}", sev, f"{c['name']} may not need port {p['hport']} published",
                    f"Your reverse proxy {px['name']} runs in a container on this server, and in {int(days)} days "
                    f"only it used {c['name']}'s port {key}. It can reach {c['name']} over a Docker network "
                    "instead.", body_why + " And if several apps share one network with the proxy, they can all "
                    "reach each other.",
                    f"Give the proxy a separate network with each app:\n"
                    f"  1. Create it once:  docker network create {net}\n"
                    f"  2. In {compose_where(c)}: add `{net}` under the service's `networks:`, and at the bottom:\n"
                    f"     networks:\n       {net}:\n         external: true\n"
                    f"  3. Do the same for {px['container']}'s service.\n"
                    f"  4. Point the proxy at {c['name']}:{p['cport']}, check it works, then remove "
                    f"`{port_spec(p)}` from {c['name']}'s ports.{dc_note}\n\nOr, to keep the port as it is: "
                    f"{limit_fix}", c,
                    preview=preview(srcs, None, set(srcs)))
            else:
                add(f"limit:{c['name']}:{key}", sev, f"Limit who can use {c['name']} port {p['hport']}",
                    (f"{c['name']} is published on {key}, and your reverse proxy or tunnel ({names}) uses it, so it "
                     f"has to stay published. {seen_txt}" if via else
                     f"{c['name']} is published on {key}. Your reverse proxy or tunnel ({names}) didn't use it in "
                     f"{int(days)} days (it reaches {c['name']} another way), but other things did. {seen_txt}"),
                    body_why,
                    limit_fix + ("\n\n" + "\n".join(notes) if notes and not nl else "") + dc_note, c,
                    preview=preview(srcs, [lt]) if srcs else None)

    if gated:
        left = max(1, int(WATCH_DAYS - days + 0.999))
        add("gathering", "info", f"Port advice: gathering data, {left} days left",
            (f"pfw has watched who uses published ports for {int(days)} days." if since and watching else
             "pfw isn't watching published ports right now (the firewall is off, or has no apps), so no data is "
             "being gathered.") + f" Advice to limit or close a published port waits for {WATCH_DAYS} days. "
            f"Waiting on: {', '.join(gated[:8])}" + (f" and {len(gated) - 8} more" if len(gated) > 8 else "") + ".",
            "Limiting a port before knowing everyone who uses it can cut off a TV, a phone app, a weekly backup or "
            "another container.", "Nothing to do now. Keep the firewall on (watch or block) with your public apps "
            f"listed, and look again in {left} days." if since and watching else
            "Turn the firewall on (watch mode is fine) with your public apps listed.")

    # ---- limit lines already in the config
    published = {f"{p['hport']}/{p['proto']}": c["name"] for c in conts for p in c["ports"]}
    hits = {}
    for e in limit_hits or []:
        k = (e.get("p"), int(e.get("port") or 0))
        h = hits.setdefault(k, {})
        x = h.setdefault(e.get("src", "?"), [e.get("t", 0), 0])
        x[0], x[1] = max(x[0], e.get("t", 0)), x[1] + e.get("n", 1)
    for lm in conf.limits:
        k = (lm["proto"], int(lm["port"]) if str(lm["port"]).isdigit() else 0)
        h = hits.get(k, {})
        if f"{k[1]}/{k[0]}" not in published:
            add(f"limit-stale:{k[0]}:{k[1]}", "low", f"Limit line for port {k[1]}/{k[0]}: nothing publishes it",
                f"/etc/public-firewall.conf has `limit {lm['proto']} {lm['port']} {lm['addr']}`, but no running "
                "container publishes that port.", "It does nothing now, but it would limit whatever publishes that "
                "port next.", "If the app is gone for good, remove the line and run: public-firewall reload")
        if h:
            add(f"limit-hits:{k[0]}:{k[1]}", "low", f"Your limit on port {k[1]}/{k[0]} blocked something",
                f"In the last 30 days the limit line `limit {lm['proto']} {lm['port']} {lm['addr']}` blocked: " +
                ", ".join(f"{who(x)} ({v[1]} times, last {fmt_time(v[0], compact=True)})" for x, v in
                          sorted(h.items(), key=lambda kv: -kv[1][0])[:6]) + ".",
                "That's the limit doing its job, unless one of them should be allowed.",
                "If one should reach it, add its address to the line (commas, no spaces), then run: "
                "public-firewall reload")

    # ---- networks shared by public and private apps
    by_net = {}
    for c in conts:
        if c["mode"] == "host":
            continue
        for n in c["nets"]:
            by_net.setdefault(n, []).append(c)
    for n, members in sorted(by_net.items()):
        if n in apps or (nets.get(n) or {}).get("driver") in ("macvlan", "ipvlan"):
            continue
        names = [c["name"] for c in members]
        pub_m = [c for c in members if c["name"] in public and c["name"] not in proxy_conts]
        priv_m = [c for c in members if c["name"] not in public]
        px = [c for c in members if c["name"] in proxy_conts]
        if pub_m and priv_m:
            a, b = pub_m[0], priv_m[0]
            add(f"shared:{n}", "medium", f"Public and private apps share the network {n}",
                f"On {n}: public {', '.join(c['name'] for c in pub_m)}; private "
                f"{', '.join(c['name'] for c in priv_m)}.",
                f"Containers on the same network reach each other directly, and the firewall can't step in. If "
                f"someone breaks into {a['name']}, {b['name']} is open to them.",
                f"Take {a['name']} off {n} (in {compose_where(a)}, remove it from the service's `networks:`). If it "
                f"needs {b['name']}, publish the port {b['name']} uses and add an allow rule (Apps tab, n) for "
                f"this server's address and that port. Don't connect a public app to a private one with "
                "container:port.", a)
        elif px and len(members) - len(px) >= 2:
            add(f"proxynet:{n}", "low", f"Apps behind {px[0]['name']} share the network {n}",
                f"{', '.join(c for c in names if c not in proxy_conts)} are all on {n} with the proxy.",
                "The proxy needs to reach each app, but the apps don't need to reach each other. On one shared "
                "network, someone who breaks into one app can reach all of them.",
                f"Give the proxy a separate network with each app (docker network create {px[0]['name']}-<app>, "
                "then add that network to the proxy and to the one app), and take the apps off " + n + ".",
                px[0])

    # ---- DNS
    dns_set = (conf.settings.get("dns") or "lan").strip()
    dns_svcs = [x for x in svcs if x["role"] == "dns"]
    listed = [(a, p) for x in dns_svcs for a in x["addrs"] for p in x["ports"]]
    used = st.get("dnsused", {}) or {}
    used_pairs = sorted({(ip, int(port)) for (ip, proto, port) in used})
    unlisted = [(ip, p) for ip, p in used_pairs if (ip, p) not in listed and not is_public_ip(ip)]
    use_txt = ("In use by public apps (last 30 days): " + ", ".join(f"{who(ip)} port {p}" for ip, p in used_pairs) +
               "." if used_pairs else "No DNS lookups from public apps seen yet.")
    dns_rows = [dict(addr=ip, port=p, name=svc_ip.get(ip) or conf.label(ip) or ("router" if ip == gw else ""),
                     listed=(ip, p) in listed, used=True) for ip, p in used_pairs]
    dns_rows += [dict(addr=a, port=p, name=svc_ip.get(a, ""), listed=True, used=False)
                 for a, p in listed if (a, p) not in used_pairs]
    if dns_set == "lan":
        if listed:
            fix = ("Settings, DNS for public apps: choose 'listed servers (watch the rest)'. That allows only " +
                   ", ".join(f"{a}:{p}" for a, p in listed) + ". Lookups anywhere else still work but are written "
                   "down; when none show up for a week, choose 'listed servers only'.")
            if unlisted:
                fix += (" First add these, which are in use but not listed, or names will stop working for the "
                        "apps that use them: " + ", ".join(f"{who(ip)} port {p}" for ip, p in unlisted) + ".")
        else:
            fix = ("First list your DNS servers in Settings, Known services (role DNS server, with the port they "
                   "really answer on). Then Settings, DNS for public apps: 'listed servers (watch the rest)'.")
        add("dns-lan", "medium", "Public apps may use DNS on any address at home",
            f"Public apps may send DNS lookups (port 53) to any address in {conf.settings.get('lan', 'your LAN')}. "
            + use_txt, "Anything at home answering on port 53 is reachable by a public app, not just your DNS "
            "server. Their admin pages stay blocked either way.", fix)
        for a, p in listed:
            if p != 53:
                add(f"dns-port:{a}:{p}", "medium", f"Public apps can't reach DNS at {a} port {p}",
                    f"{svc_ip.get(a, a)} answers DNS on port {p}, but the firewall only lets DNS through on port 53.",
                    "If public apps are meant to use it, their lookups are being blocked.",
                    "Settings, DNS for public apps: 'listed servers (watch the rest)'. Listed servers are allowed "
                    "on their own ports.")
    else:
        off = dnsoff or []
        mode_ = conf.settings.get("dns-mode", "watch")
        cfg = sorted((x.rpartition(":")[0] or x, int(x.rpartition(":")[2] or 53)) for x in
                     dns_set.replace(",", " ").split())
        if listed and sorted(set(listed)) != sorted(set(cfg)):
            add("dns-stale", "low", "The firewall's DNS list differs from Known services",
                "Allowed now: " + ", ".join(f"{a}:{p}" for a, p in cfg) + ". Known services: " +
                ", ".join(f"{a}:{p}" for a, p in sorted(set(listed))) + ".",
                "A DNS server you added or changed isn't allowed yet, or one you removed still is.",
                "Settings, DNS for public apps: choose the same option again to update the list.")
        if off:
            last = max(e["t"] for e in off)
            srv = sorted({(e["dst"], e.get("app", "?")) for e in off})
            add("dns-off", "medium" if mode_ == "watch" else "low",
                "DNS lookups to servers that aren't listed" + (" (they would be blocked)" if mode_ == "watch"
                                                                 else " (blocked)"),
                "Seen (last " + fmt_time(last, compact=True) + "): " + ", ".join(f"{who(d)} from {a}" for d, a in srv)
                + ".", "Once DNS is set to 'listed servers only', these lookups fail, and the app can't find names.",
                "If that server is meant to be used, add it in Settings, Known services (role DNS server). If not, "
                "fix the app's DNS setting.")
        elif mode_ == "watch":
            since_dns = float(read_file(STATE + "/dns-since", "0") or 0)
            if since_dns and now - since_dns > 7 * 86400:
                add("dns-ready", "low", "Ready to block DNS to other servers",
                    "No lookups to unlisted DNS servers for a week.", "Until then, any address at home answering "
                    "port 53 is still reachable.", "Settings, DNS for public apps: 'listed servers only'.")

    fine = load_fine()
    for f in F:
        f["fine"] = f["id"] in fine
    F.sort(key=lambda f: (f["fine"], SEVERITY[f["sev"]], f["title"]))

    # ---- the published ports table
    ports = []
    for c in sorted(conts, key=lambda c: c["name"]):
        for p in c["ports"]:
            if p["hip"] in ("::", "[::]"):
                continue
            srcs = seen.get(f"{p['hport']}/{p['proto']}", {})
            ports.append(dict(container=c["name"], port=p["hport"], cport=p["cport"], proto=p["proto"], hip=p["hip"],
                              public=c["name"] in public,
                              srcs=[dict(src=x, who=who(x), first=v[0], last=v[1], n=v[2])
                                    for x, v in sorted(srcs.items(), key=lambda kv: -kv[1][1])]))
    return dict(findings=F, ports=ports, dns=dns_rows, days=days, watching=watching, since=since,
                dns_set=dns_set, dns_mode=conf.settings.get("dns-mode", "watch"), ipv6=ip6,
                script=(script or {}).get("version"))


def is_public_ip(ip):
    try:
        return ipaddress.IPv4Address(ip).is_global
    except ValueError:
        return False


def run_checkup():
    conf, s = FwConf.load(), pconf_load()
    conts = running_containers()
    nets, _ = docker_networks()
    st = nft_state()
    st["dnsused"] = dns_used(st)
    recent = time.time() - 30 * 86400
    ev = [e for e in read_history("events", s) if e.get("a") in ("dnsoff", "limit") and e.get("t", 0) > recent]
    host = host_info()
    host["ipv6"] = ipv6_state()
    return checkup(conts, conf, s, load_services(), load_pubseen() if os.path.exists(PUBSEEN) else None, st, host,
                   dnsoff=[e for e in ev if e["a"] == "dnsoff"], nets=nets or {},
                   limit_hits=[e for e in ev if e["a"] == "limit"], script=script_features())


def dns_list_from_services(svcs):
    return ", ".join(f"{a}:{p}" for x in svcs if x["role"] == "dns" for a in x["addrs"] for p in x["ports"])
