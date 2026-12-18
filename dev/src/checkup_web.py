# ---------------------------------------------------------------- reverse proxy, web server or web UI?

def _target(t):
    """'http://127.0.0.1:8080/x' -> ('127.0.0.1', 8080). Host '$' means it's worked out for each request."""
    t = t.strip().strip("\"'")
    scheme = t.split("://", 1)[0].lower() if "://" in t else ""
    t = re.sub(r"^[a-z0-9+]+://", "", t, flags=re.I)
    if t.startswith(("unix:", "unix/")):
        return "unix", 0
    if t.startswith("["):
        host, _, rest = t[1:].partition("]")
        port = rest[1:].split("/")[0] if rest.startswith(":") else ""
    else:
        host, _, port = t.split("/")[0].partition(":")
    if "$" in host or "{" in host or not host:
        return "$", 0
    return host.lower(), int(port) if port.isdigit() else (443 if scheme in ("https", "wss") else 80)


def _is_local(h):
    return h in ("unix", "localhost", "::1", "0.0.0.0", "") or h.startswith("127.")


def _strip_comments(text):
    return "\n".join(re.sub(r"(^|\s)#.*", r"\1", line) for line in text.splitlines())


def classify_web(kind, text, app_ports=None):
    """What a web server's settings say it does: reverse proxy, web UI front-end or web server.
    app_ports: {port: container} published on this server, when 127.0.0.1 is this server (not a container's own).
    None when there's nothing to read."""
    if not (text or "").strip():
        return None
    files = re.findall(r"^# configuration file (\S+?):?\s*$", text, re.M)
    body = _strip_comments(text)
    targets, apps, roots = [], [], []
    if kind == "nginx":
        ups = {n: re.findall(r"\bserver\s+([^\s;]+)", b) for n, b in re.findall(r"\bupstream\s+(\S+)\s*\{([^}]*)\}", body)}
        for d, t in re.findall(r"\b(proxy_pass|grpc_pass|uwsgi_pass|scgi_pass|fastcgi_pass)\s+([^;]+);", body):
            if d in ("uwsgi_pass", "scgi_pass", "fastcgi_pass"):
                apps.append(t)  # runs an app (PHP and the like): a front-end, not a proxy for other apps
                continue
            h, p = _target(t)
            name = re.sub(r"^[a-z]+://", "", t.strip(), flags=re.I).split("/")[0].split(":")[0]
            targets += [_target(u if "://" in u else "http://" + u) for u in ups[name]] if name in ups else [(h, p)]
        roots = re.findall(r"\broot\s+([^;]+);", body)
        names = re.findall(r"\bserver_name\s+([^;]+);", body)
    elif kind == "caddy":
        for m in re.finditer(r"^\s*reverse_proxy\b([^\n{]*)(\{[^}]*\})?", body, re.M):
            toks = [x for x in m[1].split() if not x.startswith(("@", "/", "*"))]
            if m[2]:
                toks += [x for line in re.findall(r"^\s*to\s+(.+)$", m[2], re.M) for x in line.split()]
            targets += [_target(x if "://" in x or x.startswith("unix/") else "http://" + x) for x in toks]
            if not toks:
                targets.append(("$", 0))
        apps = re.findall(r"^\s*php_fastcgi\b(.*)$", body, re.M)
        roots = re.findall(r"^\s*(?:root|file_server)\b(.*)$", body, re.M)
        names = re.findall(r"^([^\s{#][^{\n]*)\{", body, re.M)
    elif kind == "apache":
        for t in re.findall(r"^\s*(?:ProxyPass|ProxyPassMatch)\s+\S+\s+(\S+)", body, re.M | re.I) + \
                re.findall(r"^\s*BalancerMember\s+(\S+)", body, re.M | re.I) + \
                re.findall(r"^\s*RewriteRule\s+\S+\s+(\S+)\s+\[[^\]]*\bP\b", body, re.M | re.I):
            t = t.strip("\"'")
            if t == "!":
                continue
            if t.startswith(("fcgi:", "unix:")) or "|fcgi:" in t:
                apps.append(t)
            else:
                targets.append(_target(t))
        apps += re.findall(r"SetHandler\s+\S*proxy:(?:unix|fcgi)\S*", body, re.I)
        roots = re.findall(r"^\s*DocumentRoot\s+(\S+)", body, re.M | re.I)
        names = re.findall(r"^\s*ServerName\s+(\S+)", body, re.M | re.I)
    else:  # lighttpd
        for blk in re.findall(r"proxy\.server\s*[+:]?=\s*\((.*?)\)\s*\)", body, re.S):
            hosts = re.findall(r'"host"\s*=>\s*"([^"]+)"', blk)
            ports = re.findall(r'"port"\s*=>\s*(\d+)', blk)
            targets += [(h.lower(), int(p)) for h, p in zip(hosts, ports + ["80"] * len(hosts))]
        apps = re.findall(r"fastcgi\.server", body)
        roots = re.findall(r"server\.document-root\s*=\s*\"([^\"]+)\"", body)
        names = []
    sites = [os.path.basename(f).replace(".conf", "") for f in files
             if re.search(r"/(sites-enabled|conf\.d|http\.d)/", f)]
    known = [KNOWN_SITES[x] for x in sites if x in KNOWN_SITES]
    to_apps, local, remote, var = [], [], [], False
    for h, p in targets:
        if h == "$":
            var = True
        elif _is_local(h):
            if app_ports and p in app_ports:
                to_apps.append(f"{app_ports[p]} (port {p} on this server)")
            else:
                local.append(f"{h}:{p}" if h != "unix" else "a socket")
        else:
            remote.append(f"{h}:{p}")
    remote = sorted(set(remote)) + sorted(set(to_apps))
    if remote or var:
        shown = remote[:4] + ([f"{len(remote) - 4} more"] if len(remote) > 4 else [])
        return dict(what="reverse proxy", sure="sure" if remote else "likely",
                    detail=("passes requests on to " + ", ".join(shown) if remote else
                            "passes requests on to addresses it works out for each request"))
    label = ", ".join(known) or ", ".join(x for x in sites if x != "default")[:60]
    if local or apps:
        return dict(what="web UI front-end", sure="likely",
                    detail="serves " + (label or "the web UI of a program") + " on this server" +
                           (" (and passes nothing on to other machines or containers)"))
    return dict(what="web server", sure="likely",
                detail="serves files" + (f" from {roots[0].split()[0] if roots[0].split() else roots[0]}"
                                         if roots and roots[0].strip() else "") + ", and passes nothing on")


def _read_text(path, limit=512 * 1024):
    try:
        if os.path.getsize(path) > limit:
            return ""
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return ""
    return "" if b"\0" in data else data.decode("utf-8", "replace")


def _conf_files(path, kind):
    """settings files at path (a file, or a folder of them)"""
    if os.path.isfile(path):
        return [path]
    out = []
    for root, dirs, fs in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d not in ("sites-available", "logs", "log", "cache", "html", "www",
                                                       "letsencrypt", "ssl", "certs", "data"))
        for f in sorted(fs):
            ok = f.endswith(".conf") or (kind == "caddy" and ("caddyfile" in f.lower() or f.endswith(".caddy")))
            if ok or os.path.basename(root) == "sites-enabled":
                out.append(os.path.join(root, f))
        if len(out) > 300:
            break
    return out[:300]


def conf_mounts(kind, mounts):
    """the folders or files mounted from this server where the container keeps its web server settings"""
    inside = WEB_CONF_IN_CONTAINER[kind]
    return [src for src, dst in mounts if any(dst == d or dst.startswith(d + "/") or d.startswith(dst.rstrip("/") + "/")
                                              for d in inside)]


def read_web_config(kind, mounts=None):
    """The settings of a web server: on this server (mounts None) or in a container (from its mounted files)."""
    if mounts is None:
        if kind == "nginx":
            rc, out, _ = run("nginx", "-T")
            if rc == 0 and out.strip():
                return out
        paths = WEB_CONF_ON_HOST[kind]
    else:
        paths = conf_mounts(kind, mounts)
    text = []
    for p in paths:
        for f in _conf_files(p, kind):
            t = _read_text(f)
            if t:
                text.append(f"# configuration file {f}:\n{t}")
    return "\n".join(text)


def product_for(image):
    return next((p for p in PRODUCTS if re.search(p["rx"], image, re.I)), None)


def web_kind(image):
    return next(((k, src) for rx, k, src in WEB_IMAGES if re.search(rx, image, re.I)), (None, ""))


def direct_client(image):
    return next(((n, how, src) for rx, n, how, src in DIRECT_CLIENTS if re.search(rx, image, re.I)), None)


def suggest_services(conts, host, procs, dns_servers, dnsused, have=(), label=lambda a: "", pub=None,
                     web=read_web_config):
    """What pfw could find. Each has 'found' (where it came from), 'what' it seems to be and 'sure' (sure, likely
    or unsure). Ones with info=True are only shown: they aren't something your containers depend on."""
    out = []
    addr = host.get("addr", "")
    mine = set(host.get("addrs", ())) | ({addr} if addr else set())
    app_ports = {p["hport"]: c["name"] for c in conts for p in c["ports"]}
    seen_names = set()

    def item(role, name, what, sure, found, ports=(), where="host", container="", addrs=None, info=False, src=""):
        out.append(dict(role=role, name=name, what=what, sure=sure, found=found, ports=sorted(set(ports)),
                        where=where, container=container, addrs=[addr] if addrs is None and addr else addrs or [],
                        info=info, src=src))

    def listen_ports(pname, role):
        ls = [(a, p, pr) for a, p, pr in (procs.get(pname) or [])] if pname else []
        ports = sorted({p for a, p, pr in ls})
        if role == "dns":
            return [53] if 53 in ports else sorted({p for a, p, pr in ls if pr == "udp" and p not in (67, 68, 123, 547)})
        return ports

    for c in conts:
        hostnet = c["mode"] == "host"
        where_txt = f"container {c['name']} (image {c['image']})" + (", host network" if hostnet else "")
        v4 = [p for p in c["ports"] if p["hip"] not in ("::", "[::]")]
        p_ = product_for(c["image"])
        if p_:
            if hostnet:
                seen_names.add(p_["name"])
            pname = next((k for k, v in PROCESSES.items() if v == p_["name"]), None)
            if p_["role"] == "dns":
                ports = sorted({p["hport"] for p in v4 if p["cport"] == 53}) or \
                    (listen_ports(pname, "dns") if hostnet else sorted({p["hport"] for p in v4}))
            else:
                ports = sorted({p["hport"] for p in v4}) or (listen_ports(pname, p_["role"]) if hostnet else [])
            item(p_["role"], p_["name"], p_["what"], p_["sure"], where_txt + (". " + p_["note"] if p_["note"] else ""),
                 ports, "container", c["name"], src=p_["src"])
            continue
        kind, src = web_kind(c["image"])
        if not kind:
            continue
        ports = sorted({p["hport"] for p in v4})
        if not conf_mounts(kind, c["mounts"]):
            if re.search(OFFICIAL_WEB, c["image"], re.I):
                item("other", WEB_NAME[kind], "web server", "likely", where_txt + ": no settings of its own are "
                     "mounted, so it uses the image's default, which only serves files. Not a reverse proxy, so "
                     "nothing to add.", ports, "container", c["name"], info=True, src=src)
            else:
                item("proxy", WEB_NAME[kind], "reverse proxy, web server or web UI", "unsure",
                     where_txt + ". Its settings are inside the image, where pfw can't read them, so it can't tell "
                     "what it does.", ports, "container", c["name"], src=src)
            continue
        r = classify_web(kind, web(kind, c["mounts"]), app_ports if hostnet else None)
        if r is None:
            item("proxy", WEB_NAME[kind], "reverse proxy, web server or web UI", "unsure",
                 where_txt + ". pfw couldn't read the settings mounted into it, so it can't tell what "
                 "it does.", ports, "container", c["name"], src=src)
        elif r["what"] == "reverse proxy":
            item("proxy", WEB_NAME[kind], "reverse proxy", r["sure"], where_txt + ": " + r["detail"] + ".", ports,
                 "container", c["name"], src=src)
        else:
            item("other", WEB_NAME[kind], r["what"], r["sure"], where_txt + ": " + r["detail"] + ". Not a reverse "
                 "proxy, so nothing to add.", ports, "container", c["name"], info=True, src=src)

    for pname, ls in sorted(procs.items()):
        ls = [x if isinstance(x, tuple) else ("*", x, "tcp") for x in ls]
        key = PROCESSES.get(pname)
        if not key:
            continue
        ports = sorted({p for a, p, pr in ls})
        if key.startswith("web:"):
            kind = key[4:]
            r = classify_web(kind, web(kind, None), app_ports)
            found = f"program {pname} running on this server, port{'s' if len(ports) > 1 else ''} " + \
                ", ".join(map(str, ports))
            if r is None:
                item("proxy", WEB_NAME[kind], "reverse proxy, web server or web UI", "unsure",
                     found + ". pfw couldn't read its settings, so it can't tell what it does.", ports)
            elif r["what"] == "reverse proxy":
                item("proxy", WEB_NAME[kind], "reverse proxy", r["sure"], found + ": " + r["detail"] + ".", ports)
            else:
                item("other", WEB_NAME[kind], r["what"], r["sure"], found + ": " + r["detail"] + ". Not a reverse "
                     "proxy, so nothing to add.", ports, info=True)
            continue
        p_ = PRODUCT_BY_NAME.get(key)
        if not p_ or p_["name"] in seen_names:
            continue
        found = f"program {pname} running on this server"
        if p_["role"] == "dns":
            addrs_ = {a for a, p, pr in ls if p in listen_ports(pname, "dns")}
            wide = {"0.0.0.0", "*", "::", ""} | ({addr} if addr else set())
            if addrs_ and not addrs_ & wide:
                item("dns", p_["name"], "DNS server for this server only", "likely",
                     found + ", answering only on " + ", ".join(sorted(addrs_)) + ": this server itself, or its "
                     "containers or virtual machines, not your home network. Nothing to add.",
                     listen_ports(pname, "dns"), info=True, src=p_["src"])
                continue
        item(p_["role"], p_["name"], p_["what"], p_["sure"], found + (". " + p_["note"] if p_["note"] else ""),
             listen_ports(pname, p_["role"]), src=p_["src"])

    gw = host.get("gateway", "")
    for a, f in dns_servers:
        router = a == gw
        if is_public_ip(a):
            item("dns", label(a) or "DNS server", "internet DNS server", "sure",
                 f"listed in {f}. It's on the internet, which public apps may always reach, so nothing to add.",
                 [53], "other", addrs=[a], info=True)
            continue
        # most home routers answer DNS themselves: OpenWrt (dnsmasq, https://openwrt.org/docs/guide-user/base-system/dhcp),
        # OPNsense and pfSense (Unbound, https://docs.opnsense.org/manual/unbound.html)
        item("dns", label(a) or ("Router" if router else "DNS server"), "DNS server", "sure",
             f"listed in {f}" + (". It's this server's default gateway, so most likely your router answering DNS "
                                 "itself" if router else "") + ". That file can only use port 53.",
             [53], "host" if a in mine else "other", addrs=[a])
    for (ip, proto, port), _ in sorted((dnsused or {}).items()):
        if not any(ip in x["addrs"] and port in x["ports"] for x in out):
            item("dns", label(ip) or ("Router" if ip == gw else "DNS server"), "DNS server", "sure",
                 f"public apps sent DNS lookups to {ip} port {port}", [int(port)],
                 "host" if ip in mine else "other", addrs=[ip])

    # someone on another machine using the published ports of several apps: likely a reverse proxy
    if pub:
        port_app = {f"{p['hport']}/{p['proto']}": c["name"] for c in conts for p in c["ports"]}
        by_src = {}
        for key, srcs in (pub.get("ports") or {}).items():
            if key in port_app:
                for s_ in srcs:
                    by_src.setdefault(s_, set()).add(port_app[key])
        cont_ips = {ip for c in conts for ip in c["nets"].values() if ip}
        known = {a for x in list(have) + out for a in x["addrs"]}
        for s_, apps_ in sorted(by_src.items()):
            if s_ == "unknown" or s_ in mine or s_ in cont_ips or s_ in known or is_public_ip(s_) or len(apps_) < 2:
                continue
            lbl = label(s_)
            proxyish = re.search(r"proxy|npm|caddy|traefik|nginx|haproxy|pangolin|swag|zoraxy|gateway", lbl, re.I)
            names = sorted(apps_)
            item("proxy", lbl or "Reverse proxy?", "reverse proxy on another machine?",
                 "likely" if proxyish else "unsure",
                 f"{s_} used the published ports of {len(names)} apps ({', '.join(names[:5])}" +
                 (f" and {len(names) - 5} more" if len(names) > 5 else "") + "). A reverse proxy on another machine "
                 "does that, but so do dashboards, monitoring and people. Check it before saving.", [], "other",
                 addrs=[s_])
    have_keys = {(x["name"], x["where"], x.get("container", "")) for x in have}
    have_addr = {(a, x["role"]) for x in have for a in x["addrs"] if x["where"] == "other"}
    return [x for x in out if (x["name"], x["where"], x["container"]) not in have_keys and
            not (x["where"] == "other" and any((a, x["role"]) in have_addr for a in x["addrs"]))]


