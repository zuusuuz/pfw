# ---------------------------------------------------------------- install and uninstall

def installed_state():
    """'none', 'old' (public-firewall without pfw, or an older script) or 'ok'"""
    if not os.path.exists(FW):
        return "none"
    rc, out, _ = fw("version")
    if rc or out.strip() != SCRIPT_VERSION:
        return "old"
    if not os.path.exists(f"{UNITDIR}/pfw-logger.service") or not os.path.exists(PFW):
        return "old"
    if pfw_differs() or units_outdated() or not pfw_clean():
        return "update"
    return "ok"


def pfw_differs():
    """True if the installed pfw isn't this file (ignoring a BOM, blank lines before #! and line endings)"""
    return self_path() != PFW and clean_pfw(read_bytes(PFW)) != clean_pfw(read_bytes(self_path()))


def pfw_clean():
    """False if the installed pfw has a BOM, blank lines before #! or Windows line endings"""
    data = read_bytes(PFW)
    return not data or clean_pfw(data) == data


def units_outdated():
    """the installed service files that aren't what this pfw writes (pfw 1.4 and older started the logger
    without python3)"""
    return [n for n in UNITS if os.path.exists(f"{UNITDIR}/{n}") and read_file(f"{UNITDIR}/{n}") != unit_text(n)]


def install_self():
    """copy this file to PFW, cleaned (see clean_pfw), ready to run"""
    data = clean_pfw(read_bytes(self_path()))
    if not data.startswith(b"#!"):
        raise OSError(f"can't read {self_path()} to install it")
    os.makedirs(os.path.dirname(PFW), exist_ok=True)
    tmp = f"{PFW}.pfw-tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.chmod(tmp, 0o755)
    os.replace(tmp, PFW)


def installed_version():
    m = re.search(r'^VERSION = "([^"]+)"', read_file(PFW, ""), re.M)
    return m[1] if m else "unknown"


def logger_outdated():
    """the version of a running logger that isn't this one, or None"""
    if not logger_active():
        return None
    v = read_file(LOGGER_VERSION, "").strip() or "1.0"
    return v if v != VERSION else None


def logger_active():
    if has_systemd():
        return run("systemctl", "is-active", "--quiet", "pfw-logger.service")[0] == 0
    try:
        return time.time() - os.path.getmtime(LIVE) < 600
    except OSError:
        return False


def update_backup(old=None):
    """where the installed pfw is kept before an update, so you can go back to it"""
    return f"{STATE}/pfw-{old or installed_version()}.bak"


def do_update():
    """keep a copy of the installed pfw, copy this one over it (cleaned), rewrite service files that changed,
    restart the logger, and tidy up after the old logger. To go back: sudo python3 <the copy>, and choose
    Update."""
    if pfw_differs():
        if os.path.exists(PFW):
            os.makedirs(STATE, exist_ok=True)
            shutil.copy2(PFW, update_backup())
        install_self()
    elif not pfw_clean():
        data = clean_pfw(read_bytes(PFW))
        with open(f"{PFW}.pfw-tmp", "wb") as f:
            f.write(data)
        os.chmod(f"{PFW}.pfw-tmp", 0o755)
        os.replace(f"{PFW}.pfw-tmp", PFW)
    units = units_outdated()
    for name in units:
        write_file(f"{UNITDIR}/{name}", unit_text(name))
    if has_systemd():
        if units:
            run("systemctl", "daemon-reload")
        run("systemctl", "stop", "pfw-logger.service")
    n = forget_test_attempts()
    if has_systemd():
        run("systemctl", "reset-failed", "pfw-logger.service")
        run("systemctl", "start", "pfw-logger.service")
    return n


def forget_test_attempts(s=None):
    """An older logger couldn't label the self-test's own connections, so they were written to history as
    ordinary blocks. Take out the ones that match a test run exactly: same app, address and port, inside
    the run's time, and no more tries than the test made (up to 3 per connection)."""
    s = s or pconf_load()
    d, runs = history_dir(s), test_runs()
    if not d or not runs:
        return 0
    names = bridge_names()
    wins = []
    for r in runs:
        keys = {}
        for k, cnt in r["keys"].items():
            br, ip, p, port = k.split("|")
            keys[(names.get(br, br), ip, p, str(port))] = cnt
        wins.append((r["start"] - 5, r["end"] + 5, keys))

    def is_test(e):
        if e.get("c") == "test":
            return False
        k = (e.get("app"), e.get("dst"), e.get("p"), str(e.get("port")))
        f, t = e.get("f", e.get("t", 0)), e.get("t", 0)
        return any(lo <= f and t <= hi and k in keys and e.get("n", 1) <= 3 * keys[k] for lo, hi, keys in wins)

    removed = 0
    for kind in ("flagged", "events"):
        base = f"{d}/{kind}.log"
        for f in [base] + [f"{base}.{i}" for i in range(1, pint(s, "keep") + 5)]:
            try:
                with open(f) as fh:
                    lines = fh.readlines()
            except OSError:
                continue
            keep = []
            for line in lines:
                try:
                    if is_test(json.loads(line)):
                        removed += kind == "flagged"
                        continue
                except ValueError:
                    pass
                keep.append(line)
            if len(keep) != len(lines):
                with open(f + ".tmp", "w") as fh:
                    fh.writelines(keep)
                os.replace(f + ".tmp", f)
    return removed


def requirements():
    """list of (ok: True/False/None for a warning, what, detail)"""
    out = []
    out.append((os.geteuid() == 0, "Running as root", "" if os.geteuid() == 0 else "run it with sudo"))
    osr = read_file("/etc/os-release")
    deb = "debian" in osr.lower()
    name = re.search(r'^PRETTY_NAME="?([^"\n]*)', osr, re.M)
    out.append((True if deb else None, "Debian based system", name[1] if name else "unknown system"))
    out.append((has_systemd() or None, "systemd", "" if has_systemd() else "services can't be installed without it"))
    out.append((bool(shutil.which("nft")), "nftables (nft)", "apt install nftables" if not shutil.which("nft") else ""))
    out.append((bool(shutil.which("ip")), "iproute2 (ip)", "" if shutil.which("ip") else "apt install iproute2"))
    out.append((True if shutil.which("nsenter") else None, "nsenter (for the self-test)",
                "" if shutil.which("nsenter") else "apt install util-linux"))
    nets, err = docker_networks()
    out.append((nets is not None, "Docker is running", err))
    rc, o, _ = run("iptables", "-V")
    if rc == 0:
        out.append((True if "nf_tables" in o else None, "iptables uses nf_tables", o.strip()))
    dj = read_file("/etc/docker/daemon.json")
    if '"nftables"' in dj:
        out.append((None, "Docker's own nftables mode", "untested with public-firewall"))
    if nets and any(n["ipv6"] for n in nets.values()):
        out.append((None, "Some Docker networks use IPv6", "public apps on them will lose IPv6 internet"))
    return out


def install_plan(lan, upgrading):
    me = self_path()
    p = []
    if upgrading:
        p.append(f"Replace {FW} with version {SCRIPT_VERSION} (old copy kept in {STATE}/)")
        p.append(f"Keep {CONF}" + ("" if FwConf.load().settings.get("lan") else f", adding 'set lan {lan}'"))
        p.append("Keep the current mode: " + fw_mode().upper())
    else:
        p.append(f"Create {FW} (the firewall script)")
        p.append(f"Create {CONF} with your home network {lan} and no apps yet")
        p.append("Start in WATCH mode: it only writes things down until you choose block")
    if me != PFW:
        p.append(f"Copy this program to {PFW}")
    if not os.path.exists(PCONF):
        p.append(f"Create {PCONF} (history on disk, 5 MB per file, 3 old files)")
    p.append(f"Create {FWDIR}, {STATE} and {DISKLOG}")
    p.append("Add and start services: " + ", ".join(ENABLE))
    p.append("Nothing in Docker, your containers or your other firewall rules is changed")
    return p


def do_install(lan, sensitive, upgrading):
    log = []
    for d in (FWDIR, STATE, DISKLOG, RUN):
        os.makedirs(d, exist_ok=True)
    if upgrading and os.path.exists(FW):
        shutil.copy2(FW, f"{STATE}/public-firewall.old")
    write_file(FW, FIREWALL_SCRIPT, 0o755)
    log.append(f"wrote {FW}")
    if self_path() != PFW or not pfw_clean():
        install_self()
        log.append(f"copied pfw to {PFW}")
    c = FwConf.load()
    if not c.settings.get("lan"):
        c.settings["lan"] = lan
        c.settings.move_to_end("lan", last=False)
    c.settings.setdefault("log-allowed", "home")
    if upgrading and os.path.exists(CONF):
        shutil.copy2(CONF, f"{STATE}/public-firewall.conf.before-pfw")
    c.save()
    log.append(f"wrote {CONF}")
    s = pconf_load()
    if sensitive:
        s["sensitive"] = sensitive
    pconf_save(s)
    if not upgrading:
        write_file(FWDIR + "/mode", "watch\n")
    for name in UNITS:
        write_file(f"{UNITDIR}/{name}", unit_text(name))
    if has_systemd():
        run("systemctl", "daemon-reload")
        rc, o, e = run("systemctl", "enable", "--now", *ENABLE)
        log.append("services enabled" if rc == 0 else f"systemctl said: {(o + e).strip()}")
        run("systemctl", "stop", "pfw-logger.service")
        forget_test_attempts()
        run("systemctl", "start", "pfw-logger.service")
    m = fw_mode()
    if m != "off" and c.apps:
        rc, o, e = fw(m)
        log.append((o + e).strip())
    return log


def do_uninstall(delete_all):
    log = []
    backup = ""
    if not delete_all:
        backup = "/root/pfw-backup-" + time.strftime("%Y%m%d-%H%M%S")
        os.makedirs(backup, exist_ok=True)
        for f in (CONF, PCONF, SERVICES):
            if os.path.exists(f):
                shutil.copy2(f, backup)
        log.append(f"config saved in {backup}")
    if os.path.exists(FW):
        fw("off")
    run("nft", "delete", "table", "inet", "public_firewall")
    log.append("firewall rules removed")
    _stop_undo_timer()
    if has_systemd():
        run("systemctl", "disable", "--now", *ENABLE, "public-firewall-sync.service")
    for name in UNITS:
        if os.path.exists(f"{UNITDIR}/{name}"):
            os.remove(f"{UNITDIR}/{name}")
    if has_systemd():
        run("systemctl", "daemon-reload")
    log.append("services removed")
    for f in (FW, CONF, PCONF, SERVICES):
        if os.path.exists(f):
            os.remove(f)
    for d in (FWDIR, STATE, RUN, DISKLOG):
        shutil.rmtree(d, ignore_errors=True)
    log.append("files removed")
    if os.path.exists(PFW):
        os.remove(PFW)
        log.append(f"removed {PFW}")
    return log, backup


