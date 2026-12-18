#!/usr/bin/env python3
"""pfw: a terminal app for public-firewall.

public-firewall keeps internet-facing Docker apps away from the rest of your
home network. pfw installs it, shows what it blocks and allows, and lets you
manage apps and allow rules. Python 3 standard library only.

  pfw                  open the app (run as root)
  pfw --markdown [F]   write a status page as Markdown (to F, or the screen)
  pfw test [-v]        prove the firewall works with real connections. Exit code: 0 all good,
                       1 problems, 2 not fully tested. -v lists every check that passed
  pfw checkup [-a]     list what the Checkup tab found (-a: also acknowledged ones)
  pfw keep             keep the last change (stops the 60 second undo)
  pfw rollback         undo the last change now
  pfw logger           the background logger (run by systemd)
"""
import curses, ipaddress, json, locale, os, re, shutil, signal, socket, struct, subprocess, sys, threading, time
from collections import OrderedDict, deque

VERSION = "1.5"
SCRIPT_VERSION = "5"
E = os.environ.get  # the PFW_* variables are only for the test in a pretend network
FW = E("PFW_FW", "/usr/local/sbin/public-firewall")
PFW = E("PFW_BIN", "/usr/local/sbin/pfw")
CONF = E("PFW_CONF", "/etc/public-firewall.conf")
PCONF = E("PFW_PCONF", "/etc/pfw.conf")
FWDIR = E("PFW_FWDIR", "/var/lib/public-firewall")
STATE = E("PFW_STATE", "/var/lib/pfw")
SNAP = STATE + "/rollback"
DISMISSED = STATE + "/dismissed.json"
RUN = E("PFW_RUN", "/run/pfw")
LIVE = RUN + "/live.log"
DISKLOG = E("PFW_LOG", "/var/log/pfw")
LAST_TEST = STATE + "/last-test.json"
LOGGER_VERSION = RUN + "/logger.version"
PUBSEEN = STATE + "/published.json"
DNSUSED = STATE + "/dns-used.json"         # DNS servers public apps used, kept across firewall reloads      # who used each published port, first and last time
CHECKUP_FINE = STATE + "/checkup-fine.json"  # findings acknowledged in the Checkup tab
SERVICES = E("PFW_SERVICES", "/etc/pfw-services.conf")  # known services: reverse proxies, DNS, ...
TEST_MARKS = STATE + "/test-marks.json"   # the test's own connections, so the logger can label them
TEST_RUNS = STATE + "/test-runs.json"     # what each test tried, so Flagged can leave it out
RAMLOG = RUN + "/history"
UNITDIR = E("PFW_UNITDIR", "/etc/systemd/system")
LOGGROUP = 7710
UNDO_SECS = 60

FIREWALL_SCRIPT = r'''@@FIREWALL_SCRIPT@@'''

UNITS = {
    "public-firewall.service": """[Unit]
Description=Load the public app firewall before Docker starts
Before=docker.service
After=local-fs.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/public-firewall boot

[Install]
WantedBy=multi-user.target
""",
    "public-firewall-sync.service": """[Unit]
Description=Keep the public app firewall matched to Docker

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/public-firewall sync
""",
    "public-firewall-sync.timer": """[Unit]
Description=Keep the public app firewall matched to Docker

[Timer]
OnBootSec=1min
OnUnitActiveSec=5min

[Install]
WantedBy=timers.target
""",
    "pfw-logger.service": """[Unit]
Description=pfw logger: records what public-firewall blocks and allows
After=public-firewall.service

[Service]
ExecStart={python} /usr/local/sbin/pfw logger
Restart=always
RestartSec=5
Nice=10

[Install]
WantedBy=multi-user.target
""",
}
ENABLE = ["public-firewall.service", "public-firewall-sync.timer", "pfw-logger.service"]

PDEFAULTS = OrderedDict([
    ("log_to", "disk"),       # disk | ram | off
    ("max_mb", "5"),          # size of each history file before a new one starts
    ("keep", "3"),            # old history files to keep
    ("flush_secs", "60"),     # how often history is written out
    ("sensitive", ""),        # addresses that should never be allowed (reverse proxy, ...)
    ("live_kb", "512"),       # size of the live list in RAM
    ("test_internet", "1.1.1.1:443"),  # what the test connects to, to prove the internet works
    ("proxy_answer", ""),     # "none" when there's no reverse proxy anywhere; empty when not answered
    ("ipv6", "no"),           # yes if published ports are meant to be reachable over IPv6
])
PHELP = {
    "log_to": "disk keeps history across reboots, ram keeps it until reboot (no disk writes), off keeps none",
}


# ---------------------------------------------------------------- helpers

def run(*cmd, input=None, timeout=60):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, input=input, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, "", str(e)


def write_file(path, text, mode=0o644):
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    tmp = f"{path}.pfw-tmp"
    with open(tmp, "w") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def read_file(path, default=""):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return default


def has_systemd():
    return os.path.isdir("/run/systemd/system") and shutil.which("systemctl") is not None


def self_path():
    return os.path.realpath(sys.argv[0])


def read_bytes(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return b""


def clean_pfw(data):
    """pfw as it's installed: no BOM or blank lines before the #! line, and Unix line endings. A file that
    went through an editor or a Windows copy can get those, and then running it directly (sudo pfw, or the
    logger service) fails with 'Exec format error'. python3 pfw still works, which hides it."""
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    if data.lstrip().startswith(b"#!"):
        data = data.lstrip()
    return data.replace(b"\r\n", b"\n")


def python_bin():
    """the python that runs the logger: Debian's own when it's there, else the one running pfw now"""
    return "/usr/bin/python3" if os.path.exists("/usr/bin/python3") else (sys.executable or "/usr/bin/python3")


def unit_text(name):
    """a service file as pfw writes it. The logger starts through python3, so it doesn't depend on the
    first line of the installed pfw."""
    return UNITS[name].replace("{python}", python_bin())


def fmt_time(t, short=False, compact=False):
    if not t:
        return ""
    lt = time.localtime(t)
    if compact:
        return time.strftime("%d %b %H:%M", lt)
    if short and time.strftime("%Y%m%d", lt) == time.strftime("%Y%m%d"):
        return time.strftime("%H:%M:%S", lt)
    return time.strftime("%a %d %b %H:%M", lt)


def is_ipv4_net(s):
    try:
        ipaddress.IPv4Network(s, strict=False)
        return True
    except ValueError:
        return False


def addr_list_error(text, single=False, ranges=True, private=False):
    """None if text is a valid list of IPv4 addresses (or ranges), otherwise a message saying what to fix"""
    parts = text.replace(",", " ").split()
    if single and len(parts) > 1:
        return "Enter only one address here, like 192.168.1.20."
    for p in parts:
        if "://" in p or p.lower().startswith(("http", "www")):
            return (f"'{p}' is a web address. Enter only the IP address of that machine, like 192.168.1.10, "
                    "with no https:// and no name.")
        if re.fullmatch(r"[\d.]+:\d+", p):
            return (f"'{p}' has a port. Enter only the IP address, like {p.split(':')[0]}. "
                    "Every port on it is covered.")
        if re.search(r"[A-Za-z]", p):
            return f"'{p}' is a name. Enter the IP address of that machine instead, like 192.168.1.10."
        if "/" in p and not ranges:
            return f"'{p}' is a range. Enter one address, like {p.split('/')[0]}."
        if not is_ipv4_net(p):
            return f"'{p}' isn't an IPv4 address. It should look like 192.168.1.10" + (
                ", or a range like 192.168.1.0/24." if ranges else ".")
        if private and not ipaddress.IPv4Network(p, strict=False).is_private:
            return f"'{p}' isn't a home network address. Home ranges look like 192.168.1.0/24 or 10.0.0.0/24."
    return None


def port_ok(p):
    """any, 8096, 8000-8100, or several of those separated by commas: 80,443,8000-8100"""
    if p == "any":
        return True
    for x in p.split(","):
        m = re.fullmatch(r"(\d+)(?:-(\d+))?", x)
        if not m:
            return False
        a, b = int(m[1]), int(m[2] or m[1])
        if not 1 <= a <= b <= 65535:
            return False
    return True


def addr_parts(addr):
    return [x for x in addr.replace(",", " ").split() if x]


# ---------------------------------------------------------------- config files

class FwConf:
    """/etc/public-firewall.conf: settings, apps, allow rules and names."""

    def __init__(self):
        self.settings = OrderedDict()
        self.apps, self.allows, self.names, self.limits = [], [], [], []

    @classmethod
    def load(cls, path=CONF):
        c = cls()
        for line in read_file(path).splitlines():
            body, _, note = line.partition("#")
            w, note = body.split(), note.strip()
            if not w:
                continue
            k = w[0]
            if k == "set" and len(w) >= 2:
                c.settings[w[1]] = " ".join(w[2:])
            elif k == "app" and len(w) >= 2:
                c.apps.append(dict(name=w[1], mode=w[2] if len(w) > 2 else "block", note=note))
            elif k == "allow":
                w += ["?"] * (4 - len(w))
                c.allows.append(dict(app=w[1], addr=w[2], port=w[3],
                                     proto=w[4] if len(w) > 4 else "any", note=note))
            elif k == "limit" and len(w) >= 4:
                c.limits.append(dict(proto=w[1], port=w[2], addr=w[3], note=note))
            elif k == "name" and len(w) >= 3:
                c.names.append(dict(addr=w[1], label=" ".join(w[2:])))
        return c

    def text(self):
        def rows(lines):
            if not lines:
                return []
            width = [max(len(r[i]) for r in lines) for i in range(len(lines[0]) - 1)]
            out = []
            for r in lines:
                s = "  ".join(v.ljust(width[i]) for i, v in enumerate(r[:-1]))
                out.append((s + ("  # " + r[-1] if r[-1] else "")).rstrip())
            return out
        o = ["# public-firewall configuration. pfw manages this file, but you can edit it by hand.",
             "# After editing it by hand, run: public-firewall reload", "",
             "# Settings. lan: your home network(s), comma separated. log-allowed: none, home or all"]
        o += [f"set {k} {v}" for k, v in self.settings.items()]
        o += ["", "# Internet-facing apps. An app is a Docker network:  app <network> <block|watch|paused>"]
        o += rows([["app", a["name"], a["mode"], a["note"]] for a in self.apps])
        o += ["", "# What they may reach at home:  allow <network> <address(es)> <port(s), range or any> <tcp|udp|any>",
              "# Several addresses or ports: commas, no spaces. Example: allow myapp 192.168.1.20,192.168.1.21 80,443 tcp"]
        o += rows([["allow", a["app"], a["addr"], a["port"], a["proto"], a["note"]] for a in self.allows])
        if self.limits:
            o += ["", "# Ports Docker publishes that only these addresses may use:  limit <tcp|udp> <port> <address(es)>"]
            o += rows([["limit", x["proto"], x["port"], x["addr"], x["note"]] for x in self.limits])
        o += ["", "# Names for the lists only. These don't allow anything."]
        o += rows([["name", n["addr"], n["label"], ""] for n in self.names])
        return "\n".join(o) + "\n"

    def save(self, path=CONF):
        write_file(path, self.text())

    def app(self, name):
        return next((a for a in self.apps if a["name"] == name), None)

    def label(self, addr):
        return next((n["label"] for n in self.names if n["addr"] == addr), "")


def pconf_load():
    s = OrderedDict(PDEFAULTS)
    for line in read_file(PCONF).splitlines():
        line = line.split("#")[0].strip()
        if "=" in line:
            k, v = (x.strip() for x in line.split("=", 1))
            if k in s:
                s[k] = v
    return s


def pconf_save(s):
    o = ["# pfw settings. Change these in pfw (Settings), or here by hand."]
    for k, v in s.items():
        if k in PHELP:
            o.append("# " + PHELP[k])
        o.append(f"{k} = {v}")
    write_file(PCONF, "\n".join(o) + "\n")


def pint(s, key, lo=0):
    try:
        return max(lo, int(s.get(key, PDEFAULTS[key])))
    except ValueError:
        return max(lo, int(PDEFAULTS[key]))


def history_dir(s):
    return {"disk": DISKLOG, "ram": RAMLOG}.get(s.get("log_to"))


