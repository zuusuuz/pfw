# ---------------------------------------------------------------- the self-test

COMMON_PORTS = [443, 80, 8443, 8080, 22, 8006, 3000, 81, 5000, 5001, 8123, 9000, 9443, 8000, 8081, 8888,
                445, 139, 21, 23, 25, 3389, 5432, 3306, 6379, 1883, 8291, 4443, 10443, 9090, 7443]

# Runs inside a container's network (nsenter -n), with the server's own python. Opens a TCP connection to each
# target and closes it straight away, sending nothing. It binds every socket first and reports the source
# ports, then waits for a line on stdin, so the logger can be told which connections are the test's.
PROBE = r'''
import errno, json, socket, struct, sys, threading
targets = json.loads(sys.argv[1])
gw = ""
try:
    for l in open("/proc/net/route").read().splitlines()[1:]:
        f = l.split()
        if f[1] == "00000000":
            gw = socket.inet_ntoa(struct.pack("<I", int(f[2], 16)))
            break
except OSError:
    pass
socks = []
for d, p in targets:
    s = socket.socket()
    s.settimeout(3)
    s.bind(("0.0.0.0", 0))
    socks.append(s)
print(json.dumps({"gw": gw, "sports": [s.getsockname()[1] for s in socks]}), flush=True)
sys.stdin.readline()
res = [None] * len(targets)
gate = threading.Semaphore(32)
def go(i):
    s, (d, p) = socks[i], targets[i]
    with gate:
        try:
            s.connect((d, p))
            res[i] = "reached"
        except socket.timeout:
            res[i] = "no answer"
        except ConnectionRefusedError:
            res[i] = "refused"
        except OSError as e:
            res[i] = "blocked" if e.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EACCES, errno.EPERM) \
                else "error: " + (e.strerror or str(e))
        finally:
            s.close()
th = [threading.Thread(target=go, args=(i,)) for i in range(len(targets))]
for t in th: t.start()
for t in th: t.join()
print(json.dumps(res), flush=True)
'''


def docker_containers():
    """name -> dict(pid, running, nets {network: ip}, mode)"""
    rc, out, _ = run("docker", "ps", "-q")
    ids = out.split()
    if rc or not ids:
        return {}
    rc, out, _ = run("docker", "inspect", *ids)
    try:
        data = json.loads(out or "[]")
    except ValueError:
        return {}
    res = {}
    for c in data:
        nets = (c.get("NetworkSettings") or {}).get("Networks") or {}
        res[c.get("Name", "?").lstrip("/")] = dict(
            pid=(c.get("State") or {}).get("Pid", 0), running=(c.get("State") or {}).get("Running", False),
            nets={n: (v or {}).get("IPAddress", "") for n, v in nets.items()},
            mode=(c.get("HostConfig") or {}).get("NetworkMode", ""))
    return res


def tcp_answers(targets, timeout=2.0):
    """{(ip, port): True if something answers there, tried from this server}"""
    import concurrent.futures as cf

    def one(t):
        try:
            with socket.create_connection(t, timeout):
                return True
        except ConnectionRefusedError:
            return False
        except OSError:
            return False
    targets = list(dict.fromkeys(targets))
    if not targets:
        return {}
    with cf.ThreadPoolExecutor(64) as ex:
        return dict(zip(targets, ex.map(one, targets)))


def listening_ports(host):
    """TCP ports this server listens on for its LAN address"""
    rc, out, _ = run("ss", "-Htln")
    ports = set()
    for line in out.splitlines():
        w = line.split()
        if len(w) < 4:
            continue
        addr, _, port = w[3].rpartition(":")
        addr = addr.strip("[]").split("%")[0]
        if port.isdigit() and (addr in ("0.0.0.0", "*", "::", "") or addr in host["addrs"]) and \
                not addr.startswith("127."):
            ports.add(int(port))
    return ports


def port_match(spec, port):
    if spec == "any":
        return True
    for x in str(spec).split(","):
        a, _, b = x.partition("-")
        if a.isdigit() and int(a) <= port <= int(b or a):
            return True
    return False


def rule_covers(rule, ip, port):
    if rule["proto"] == "udp":
        return False
    try:
        a = ipaddress.IPv4Address(ip)
        return any(a in ipaddress.IPv4Network(x, strict=False) for x in addr_parts(rule["addr"])) and \
            port_match(rule["port"], port)
    except ValueError:
        return False


def run_selftest(progress=lambda text: None, cancel=None):
    """Proves the firewall works by making real connections. Saves and returns the result.
    Returns None when cancel (a threading.Event) is set; the last result is kept."""
    t0 = time.time()
    conf, s = FwConf.load(), pconf_load()
    host = host_info()
    cls = Classifier(conf, s, host)
    nets, err = docker_networks()
    items = []

    def item(status, check, target="", container="", app="", got="", fix=""):
        items.append(dict(status=status, check=check, target=target, container=container, app=app, got=got,
                          fix=fix))

    mode = fw_mode()
    st = nft_state()
    if nets is None:
        item("problem", "Docker can't be reached, so nothing could be tested", fix=err)
        return save_test(t0, items, mode)
    if not shutil.which("nsenter"):
        item("problem", "nsenter is missing, so nothing could be tested", fix="Install it: apt install util-linux")
        return save_test(t0, items, mode)
    conts = docker_containers()
    names = {a["name"]: a for a in conf.apps}
    active = [a for a in conf.apps if a["mode"] != "paused"]
    for a in conf.apps:
        if a["mode"] == "paused":
            item("untested", f"{a['name']} is paused, so it isn't checked or tested", app=a["name"],
                 fix="Select it on the Apps tab and press m to set it to watch or block.")
        elif a["name"] not in nets:
            item("problem", f"Docker has no network called {a['name']}, so that app isn't protected",
                 app=a["name"], fix="Edit the app (Apps tab, e) if the network was renamed, or remove it.")
    if not active:
        item("untested", "There are no apps to test", fix="Add your public apps on the Apps tab.")
        return save_test(t0, items, mode)

    # --- which containers to test, and are any of them on networks pfw doesn't cover
    members = {}  # container -> its public networks
    for a in active:
        for c in (nets.get(a["name"]) or {}).get("containers", []):
            members.setdefault(c, []).append(a["name"])
    for c, pubs in sorted(members.items()):
        info = conts.get(c)
        if not info:
            continue
        for n in info["nets"]:
            if n in pubs:
                continue
            if n in names and names[n]["mode"] == "paused":
                item("problem", f"{c} is also on {n}, which is paused", f"network {n}", c, pubs[0],
                     fix=f"While {n} is paused, {c} can use it to reach your home network. Set {n} to watch or "
                         "block on the Apps tab (key m).")
            elif n not in names:
                item("problem", f"{c} is also on {n}, which pfw doesn't cover", f"network {n}", c, pubs[0],
                     fix=f"Through {n}, {c} can reach your home network freely. Add {n} as an app (Apps tab, a), "
                         f"or take {c} off that network.")

    # --- targets, each checked from the server first
    progress("checking what answers, from the server")
    inet = s.get("test_internet", "1.1.1.1:443")
    ih, _, ip_ = inet.rpartition(":")
    inet_t = (ih, int(ip_)) if ip_.isdigit() else ("1.1.1.1", 443)
    sens = []
    for x in s.get("sensitive", "").replace(",", " ").split():
        if "/" in x and not x.endswith("/32"):
            item("untested", f"Sensitive range {x}", x, fix="Ranges aren't tested. List single addresses to have "
                 "them tested.")
        else:
            sens.append(x.split("/")[0])
    probe = [(a, p) for a in sens for p in COMMON_PORTS] + [inet_t]
    me = host.get("addr", "")
    hports = sorted(p for p in listening_ports(host) | {int(k.split("/")[0]) for k in published_ports()
                                                        if k.endswith("/tcp")} if p != 53) if me else []
    probe += [(me, p) for p in hports]
    rule_targets = []  # (index, rule, ip, port)
    for i, r in enumerate(conf.allows, 1):
        if r["app"] not in names or names[r["app"]]["mode"] == "paused":
            continue
        if r["proto"] == "udp":
            item("untested", f"Allow rule {i}: {r['app']} may reach {r['addr']} port {r['port']}/udp", app=r["app"],
                 fix="UDP can't be checked with a connection test.")
            continue
        for a in addr_parts(r["addr"]):
            if "/" in a and not a.endswith("/32"):
                item("untested", f"Allow rule {i}: {r['app']} may reach the range {a}", app=r["app"],
                     fix="Ranges aren't tested. Allow single addresses to have them tested.")
                continue
            a = a.split("/")[0]
            if r["port"] == "any":
                cands = hports if a == me else COMMON_PORTS
            else:
                cands = []
                for x in r["port"].split(","):
                    lo, _, hi = x.partition("-")
                    if hi:
                        rng = range(int(lo), int(hi) + 1)
                        cands += [p for p in rng if p in hports] if a == me else list(rng)[:256]
                    else:
                        cands.append(int(lo))
            cands = [p for p in cands if p != 53]
            probe += [(a, p) for p in cands]
            rule_targets.append((i, r, a, cands, r["port"] == "any" or "-" in r["port"]))
    ans = tcp_answers(probe)

    if not ans.get(inet_t):
        item("untested", "Internet", f"{inet_t[0]}:{inet_t[1]}",
             fix="This server couldn't reach it either. Check the server's internet, or change the test address "
                 "in Settings.")
        inet_t = None
    sens_t = []
    for a in sens:
        p = next((p for p in COMMON_PORTS if ans.get((a, p))), None)
        lbl = cls.what(a) or "sensitive address"
        if p is None:
            item("untested", f"Sensitive address {a} ({lbl})", a,
                 fix="Nothing answered on any common port when tried from this server, so a 'blocked' result "
                     "wouldn't prove anything. Check the address is right and the machine is on.")
        else:
            sens_t.append((a, p, lbl))
    host_t = [p for p in hports if ans.get((me, p))]
    rules_t = []
    for i, r, a, cands, pick_one in rule_targets:
        ok = [p for p in cands if ans.get((a, p))]
        if not ok:
            item("untested", f"Allow rule {i}: {r['app']} may reach {a} port {r['port']}", f"{a}:{r['port']}",
                 app=r["app"], fix="Nothing answered there when tried from this server, so the rule can't be "
                 "proved. Check the app at that address is running.")
            continue
        for p in (ok[:1] if pick_one else ok):
            rules_t.append((i, r, a, p))

    # --- connect from inside each container
    runs_keys, marks = {}, []
    done = 0
    for c, pubs in sorted(members.items()):
        if cancel and cancel.is_set():
            save_runs(t0, runs_keys)  # what it did try still stays out of Flagged
            return None
        done += 1
        progress(f"testing {c} ({done}/{len(members)})")
        info = conts.get(c)
        app = pubs[0]
        if not info or not info["running"] or not info["pid"]:
            item("untested", f"{c} isn't running", container=c, app=app, fix="Start it and run the test again.")
            continue
        allows = [r for r in conf.allows if r["app"] in pubs]
        plan = []  # (target ip, port, expect, check, rule index)
        if inet_t:
            plan.append((inet_t[0], inet_t[1], "reached", "can reach the internet", 0))
        for a, p, lbl in sens_t:
            if any(rule_covers(r, a, p) for r in allows):
                continue  # you allowed it on purpose
            plan.append((a, p, "blocked", f"can't reach {lbl} ({a}, sensitive)", 0))
        for p in host_t:
            if any(rule_covers(r, me, p) for r in allows):
                continue
            what = cls.what(me, "tcp", p)
            plan.append((me, p, "blocked", f"can't reach this server's port {p}" +
                         (f" ({what})" if what and what != "this server" else ""), 0))
        for i, r, a, p in rules_t:
            if r["app"] in pubs:
                plan.append((a, p, "reached", f"allow rule {i} works: {a}:{p}" +
                             (f" ({r['note']})" if r["note"] else ""), i))
        if not plan:
            continue
        got, gw = probe_from(info["pid"], [(a, p) for a, p, *_ in plan], info, marks)
        if got is None:
            item("untested", f"Couldn't connect from inside {c}", container=c, app=app, fix=gw)
            continue
        route_net = next((n for n in info["nets"] if nets.get(n) and gw and any(
            ipaddress.IPv4Address(gw) in ipaddress.IPv4Network(x.strip(), strict=False)
            for x in nets[n]["subnet"].split(",") if x.strip())), "")
        brs = [nets[n]["bridge"] for n in ([route_net] if route_net in nets else pubs) if n in nets]
        for (a, p, expect, check, ri), g in zip(plan, got):
            res = "reached" if g in ("reached", "refused") else "blocked" if g in ("blocked", "no answer") else None
            for br in brs:
                k = f"{br}|{a}|tcp|{p}"
                runs_keys[k] = runs_keys.get(k, 0) + 1
            target = f"{a}:{p}"
            if res is None:
                item("untested", f"{c} {check}", target, c, app, g, "The connection attempt failed in an "
                     "unexpected way. Run the test again; if it repeats, paste the result to Claude.")
            elif res == expect:
                item("ok", f"{c} {check}", target, c, app, g)
            elif expect == "reached":
                item("problem", f"{c} {check.replace('can reach', 'CAN NOT reach').replace(' works', ' does NOT work')}",
                     target, c, app, g, fix_reach(c, ri, route_net, pubs, a, p, conf, mode, a == inet_t[0]
                                                  if inet_t else False))
            else:
                item("problem", f"{c} " + check.replace("can't reach", "CAN reach"), target, c, app, g,
                     fix_block(c, app, pubs, info, names, mode, st))
    save_runs(t0, runs_keys)
    return save_test(t0, items, mode)


def fix_reach(c, ri, route_net, pubs, a, p, conf, mode, internet):
    if internet:
        return ("Check the container's own network settings (an 'internal' Docker network has no internet), and "
                "that the server itself is online.")
    r = conf.allows[ri - 1] if ri else None
    if r and route_net and route_net != r["app"]:
        return (f"Its traffic to your home network goes out through {route_net}, not {r['app']}. Add the same "
                f"allow rule for {route_net}.")
    return (f"Check the address and port in the rule, and that the app at {a}:{p} accepts connections from "
            "Docker networks.")


def fix_block(c, app, pubs, info, names, mode, st):
    if mode == "off":
        return "The firewall is OFF, so nothing is blocked. Press w to watch or b to block."
    if mode == "watch":
        return "The firewall is in WATCH mode, so it only writes things down. Press b to block once you're happy."
    if not st.get("loaded"):
        return "No firewall rules are loaded. Settings, Check the config, then press b."
    w = [n for n in pubs if names.get(n, {}).get("mode") == "watch"]
    if w:
        return f"{w[0]} is in watch mode. Select it on the Apps tab and press m until it says block."
    other = [n for n in info["nets"] if n not in pubs]
    if other:
        return f"{c} is also on {other[0]}, which isn't checked, so it gets around the firewall. See that problem."
    return f"An allow rule for {app} may be wider than you meant (a range or port any). Check its rules."


def probe_from(pid, targets, info, marks):
    """connect from inside the network of process pid. Returns (results, default gateway) or (None, error)"""
    try:
        p = subprocess.Popen(["nsenter", "-t", str(pid), "-n", sys.executable, "-I", "-c", PROBE,
                              json.dumps(targets)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True)
        first = json.loads(p.stdout.readline() or "{}")
        if "sports" not in first:
            p.kill()
            return None, (p.stderr.read() or "nsenter failed").strip()
        srcs = [ip for ip in info["nets"].values() if ip]
        for (d, port), sp in zip(targets, first["sports"]):
            marks += [f"{s}|{sp}|{d}|{port}" for s in srcs]
        write_file(TEST_MARKS, json.dumps(dict(until=time.time() + 120, tuples=marks)))
        time.sleep(1.2)  # the logger looks for new marks every second
        out, err = p.communicate("go\n", timeout=120)
        return json.loads(out.strip().splitlines()[-1]), first.get("gw", "")
    except (OSError, ValueError, IndexError, subprocess.TimeoutExpired) as e:
        return None, str(e)


def save_runs(t0, keys):
    try:
        runs = json.loads(read_file(TEST_RUNS, "[]"))
    except ValueError:
        runs = []
    runs = (runs + [dict(start=t0, end=time.time(), keys=keys)])[-20:]
    write_file(TEST_RUNS, json.dumps(runs))


def test_runs():
    try:
        return json.loads(read_file(TEST_RUNS, "[]"))
    except ValueError:
        return []


def save_test(t0, items, mode):
    order = {"problem": 0, "untested": 1, "ok": 2}
    items.sort(key=lambda i: order[i["status"]])
    n = {k: sum(1 for i in items if i["status"] == k) for k in order}
    result = "PROBLEMS" if n["problem"] else "NOT FULLY TESTED" if n["untested"] else "ALL GOOD"
    res = dict(time=t0, secs=round(time.time() - t0, 1), result=result, mode=mode, counts=n, items=items)
    old = logger_outdated()
    if old:
        res["note"] = (f"The background logger is still pfw {old}, which can't tell test connections apart, so "
                       f"this test's attempts will show in Flagged. Run this pfw once without arguments to "
                       f"update, or: systemctl restart pfw-logger")
    write_file(LAST_TEST, json.dumps(res))
    return res


def last_test():
    try:
        return json.loads(read_file(LAST_TEST, "")) or None
    except ValueError:
        return None


def test_report(res, verbose=False):
    n = res["counts"]
    o = [f"pfw test: {res['result']}",
         f"{fmt_time(res['time'])}, firewall mode {res['mode'].upper()}, took {res['secs']}s: "
         f"{n['ok']} ok, {n['problem']} problems, {n['untested']} not tested", ""]
    if res.get("note"):
        o[2:2] = ["Note: " + res["note"]]
    for status, title in (("problem", "PROBLEMS"), ("untested", "NOT TESTED")):
        its = [i for i in res["items"] if i["status"] == status]
        if its:
            o.append(title)
            for k, i in enumerate(its):
                o.append(f"  - {i['check']}" + (f"  [{i['target']}]" if i["target"] and i["target"] not in i["check"]
                                                 else ""))
                if i["fix"] and not (k + 1 < len(its) and its[k + 1]["fix"] == i["fix"]):  # once per group
                    o.append(f"    What to do: {i['fix']}" if status == "problem" else f"    Why: {i['fix']}")
            o.append("")
    ok = [i for i in res["items"] if i["status"] == "ok"]
    if ok:
        o.append(f"OK ({len(ok)})")
        if verbose:
            o += [f"  - {i['check']}" for i in ok]
        else:
            per = {}
            for i in ok:
                per[i["container"]] = per.get(i["container"], 0) + 1
            o += [f"  - {c}: {k} checks passed" for c, k in sorted(per.items())]
    return "\n".join(o) + "\n"


# ---------------------------------------------------------------- markdown

def markdown():
    c, s = FwConf.load(), pconf_load()
    st = nft_state()
    cls = Classifier(c, s, ports=published_ports())
    nets, _ = docker_networks()
    nets = nets or {}
    mode = fw_mode()
    o = ["# public-firewall status", "", f"Updated {time.strftime('%Y-%m-%d %H:%M')} on {socket.gethostname()}", "",
         f"**Mode: {mode.upper()}**" + ("" if st["loaded"] or mode == "off" else " (no rules loaded!)"), "",
         "## Apps", "", "| App (network) | Mode | Containers | May reach |", "|---|---|---|---|"]
    for a in c.apps:
        reach = [f"{x['addr']}:{x['port']}/{x['proto']}" + (f" ({x['note'] or cls.what(x['addr'])})"
                 if (x['note'] or cls.what(x['addr'])) else "") for x in c.allows if x["app"] == a["name"]]
        conts = ", ".join(nets.get(a["name"], {}).get("containers", [])) or "-"
        o.append(f"| {a['name']} | {a['mode']} | {conts} | {'<br>'.join(reach) or 'internet only'} |")
    agg = sorted(flagged_summary(cls, st, s).values(), key=lambda a: -a["t"])
    o += ["", "## Flagged", ""]
    if agg:
        o += ["| | App | Wanted | What that is | First | Last | Tries |", "|---|---|---|---|---|---|---|"]
        for a in agg[:50]:
            o.append(f"| {'⚠️' if a['hi'] else ''} | {a['app']} | {a['dst']}:{a['port']}/{a['p']} | {a['what']} | "
                     f"{fmt_time(a['f'])} | {fmt_time(a['t'])} | {a['n']} |")
    else:
        o.append("Nothing flagged.")
    return "\n".join(o) + "\n"
