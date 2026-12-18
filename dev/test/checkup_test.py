# Checks the Checkup tab with made-up setups: fake `docker inspect` output, fake web server settings files and
# fake firewall configs. No network or Docker needed. Each scenario prints what the Checkup should say.
#   python3 checkup_test.py ../dist/pfw
# CHECKUP_LIMITS=file: also write every limit line the Checkup suggests there (test.sh checks them with nft)
import json, os, re, runpy, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
T = tempfile.mkdtemp()
os.environ.update(PFW_STATE=T, PFW_CONF=T + "/conf", PFW_PCONF=T + "/pfw.conf", PFW_SERVICES=T + "/services",
                  PFW_FW=T + "/no-script")
m = runpy.run_path(sys.argv[1], run_name="lib")
PASS = FAIL = 0
FIXES, LIMITS = [], set()


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  ok    {name}")
    else:
        FAIL += 1
        print(f"  FAIL  {name}" + (f"\n        {detail}" if detail else ""))


def scenario(title, should):
    print(f"##### scenario: {title}\n      the Checkup should say: {should}")


NOW = time.time()
HOST = dict(addr="192.168.1.100", addrs={"192.168.1.100", "172.17.0.1"}, gateway="192.168.1.1", lan="192.168.1.0/24")
IP6 = {"off": dict(state="off", addrs=[], text="switched off"),
       "local": dict(state="local", addrs=["fe80::1 (eth0)"], text="on, link-local addresses only"),
       "global": dict(state="global", addrs=["2001:db8::5 (eth0)"], text="on, with a global address: 2001:db8::5")}
NETS = {  # what `docker network inspect` says, as docker_networks() returns it
    "jellyfin": dict(subnet="172.30.0.0/16", driver="bridge"), "seerr": dict(subnet="172.31.0.0/16", driver="bridge"),
    "media": dict(subnet="172.32.0.0/16", driver="bridge"), "docs": dict(subnet="172.33.0.0/16", driver="bridge"),
    "backupd": dict(subnet="172.35.0.0/16", driver="bridge"), "proxy": dict(subnet="172.40.0.0/16", driver="bridge"),
    "tunnel": dict(subnet="172.42.0.0/16", driver="bridge"), "front": dict(subnet="172.41.0.0/16", driver="bridge"),
    "vpn": dict(subnet="172.43.0.0/16", driver="bridge"), "game": dict(subnet="172.44.0.0/16", driver="bridge"),
    "lan_mac": dict(subnet="192.168.1.0/24", driver="macvlan"), "dns": dict(subnet="172.51.0.0/16", driver="bridge"),
    "sockp": dict(subnet="172.52.0.0/16", driver="bridge")}
FEAT = m["script_features"](HERE + "/../src/public-firewall")
OLD_FEAT = m["script_features"](HERE + "/old-public-firewall")


def inspect(name, image, nets=None, ports=(), mode=None, mounts=(), privileged=False, sock=False, cid=None,
            compose=True):
    """one container as `docker inspect` prints it, with a secret in its environment and labels"""
    nets = nets or {}
    P = {}
    for h, c, pr, hip in ports:
        P.setdefault(f"{c}/{pr}", []).append({"HostIp": hip, "HostPort": str(h)})
    labels = {"secret.basicauth": "me:SECRET-LABEL"}
    if compose:
        labels.update({"com.docker.compose.project.config_files": f"/srv/{name}/compose.yaml",
                       "com.docker.compose.service": name, "com.docker.compose.project": name})
    mts = [{"Type": "bind", "Source": s, "Destination": d} for s, d in mounts]
    if sock:
        mts.append({"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock"})
    return {"Id": cid or (name + "0" * 64)[:64], "Name": "/" + name, "State": {"Running": True, "Pid": 100},
            "Config": {"Image": image, "Env": ["DB_PASSWORD=SECRET-ENV"], "Labels": labels},
            "HostConfig": {"NetworkMode": mode or (next(iter(nets)) if nets else "default"), "Privileged": privileged},
            "Mounts": mts, "NetworkSettings": {"Networks": {n: {"IPAddress": ip} for n, ip in nets.items()},
                                               "Ports": P}}


def home():
    """an ordinary home server: two public apps, private ones, a database and a backup tool"""
    return [
        inspect("jellyfin", "jellyfin/jellyfin:10.10", {"jellyfin": "172.30.0.2"},
                [(8096, 8096, "tcp", "0.0.0.0"), (8096, 8096, "tcp", "::")]),
        inspect("seerr", "example/seerr", {"seerr": "172.31.0.2", "media": "172.32.0.3"}, [(5055, 5055, "tcp", "0.0.0.0")]),
        inspect("radarr", "example/radarr", {"media": "172.32.0.2"}, [(7878, 7878, "tcp", "0.0.0.0")]),
        inspect("paperless", "example/paperless", {"docs": "172.33.0.2"}),
        inspect("postgres", "postgres:16", {"docs": "172.33.0.3"}, [(5432, 5432, "tcp", "0.0.0.0")]),
        inspect("backupd", "example/backup", {"backupd": "172.35.0.2"}, [(8200, 8200, "tcp", "0.0.0.0")]),
    ]


CONF = "set lan 192.168.1.0/24\napp jellyfin block\napp seerr block\n"


def seen(d):
    """{"port/proto": {source: (days ago first, hours ago last, times)}} -> published.json's ports"""
    return {k: {s: [NOW - a * 86400, NOW - b * 3600, n] for s, (a, b, n) in v.items()} for k, v in d.items()}


def checkup(raw, svcs=(), conf=CONF, s=None, used=None, days=40, st=None, dnsoff=None, nets=NETS, hits=None,
            script=FEAT, ipv6="off", extra=""):
    open(T + "/conf", "w").write(conf + extra)
    c = m["FwConf"].load(T + "/conf")
    ss = dict(m["PDEFAULTS"])
    ss.update(s or {})
    pub = dict(since=NOW - days * 86400, ports=seen(used or {}))
    r = m["checkup"](m["normalize_containers"](raw), c, ss, list(svcs), pub, st or dict(loaded=True, dnsused={}),
                     dict(HOST, ipv6=IP6[ipv6]), NOW, dnsoff=dnsoff, nets=nets, limit_hits=hits, script=script)
    for f in r["findings"]:
        FIXES.append(f["fix"])
        LIMITS.update(re.findall(r"^\s+(limit (?:tcp|udp) \d+ \S+)$", f["fix"], re.M))
    return {f["id"]: f for f in r["findings"]}, r


def svc(role, name, addrs, ports, where="other", container=""):
    return dict(role=role, name=name, addrs=addrs, ports=ports, where=where, container=container)


def suggest(raw, procs=None, dns=(), dnsused=None, have=(), used=None, web=None, label=lambda a: ""):
    return m["suggest_services"](m["normalize_containers"](raw), HOST, procs or {}, list(dns), dnsused or {}, have,
                                 label, dict(since=NOW - 40 * 86400, ports=seen(used or {})) if used else None,
                                 web or m["read_web_config"])


def host_web(files):
    """web server settings on this server (as `nginx -T` prints them), and real mounted files for containers"""
    return lambda kind, mounts: files.get(kind, "") if mounts is None else m["read_web_config"](kind, mounts)


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "w").write(text)
    return os.path.dirname(path)


def find(sug, name):
    return next((x for x in sug if x["name"] == name), None)


# ------------------------------------------------------------------------------------------- scenarios
PROXY_C = inspect("npm", "jc21/nginx-proxy-manager:latest", {"proxy": "172.40.0.2"},
                  [(80, 80, "tcp", "0.0.0.0"), (443, 443, "tcp", "0.0.0.0"), (81, 81, "tcp", "0.0.0.0")])
NPM_SVC = svc("proxy", "Nginx Proxy Manager", ["192.168.1.100"], [80, 443], "container", "npm")

scenario("reverse proxy in a container (Nginx Proxy Manager)",
         "it's a reverse proxy (sure). If only the proxy uses an app's published port, the proxy can reach the app "
         "over its own Docker network instead; if a TV uses the port too, limit it to the proxy's network and the TV, "
         "and warn that Jellyfin apps connect directly")
sug = suggest([PROXY_C] + home())
x = find(sug, "Nginx Proxy Manager")
check("suggested as a reverse proxy, sure", x and x["role"] == "proxy" and x["sure"] == "sure" and not x["info"], str(x))
check("with a source link", x and x["src"].startswith("https://github.com/NginxProxyManager"))
f, r = checkup([PROXY_C] + home(), [NPM_SVC], used={"8096/tcp": {"172.40.0.2": (35, 1, 300)}})
n = f.get("network:jellyfin:8096/tcp")
check("only the proxy used it: use a Docker network instead", n and "docker network create npm-jellyfin" in n["fix"])
check("preview: nothing would have been blocked", n and "nothing." in n["preview"][0] and "the proxy" in n["preview"][1])
check("Jellyfin: warns about apps that connect directly", n and "Jellyfin apps on TVs" in n["fix"])
f, r = checkup([PROXY_C] + home(), [NPM_SVC], used={"8096/tcp": {"172.40.0.2": (35, 1, 300), "192.168.1.30": (30, 5, 12)}})
lim = f.get("limit:jellyfin:8096/tcp")
check("a TV used it too: limit, keeping the proxy's network and the TV",
      lim and "limit tcp 8096 172.40.0.0/16,192.168.1.30" in lim["fix"] and "network:jellyfin:8096/tcp" not in f,
      lim and lim["fix"])
check("preview lists both as kept, nothing blocked",
      lim and lim["preview"][0].endswith("nothing.") and sum("kept" in l for l in lim["preview"]) == 2)
check("says limit lines are IPv4 only", lim and "IPv4 only" in lim["fix"])

scenario("reverse proxy on the host network (NPMplus)",
         "a reverse proxy in a host-network container: the host-network finding is only low; if only this server "
         "used an app's port, publish it on 127.0.0.1")
plus = inspect("npmplus", "zoeyvid/npmplus:latest", mode="host")
sug = suggest([plus] + home())
x = find(sug, "NPMplus")
check("suggested as a reverse proxy in its container", x and x["role"] == "proxy" and x["container"] == "npmplus")
check("says its own compose file uses the host's network", x and "host's network" in x["found"])
PLUS_SVC = svc("proxy", "NPMplus", ["192.168.1.100"], [443], "container", "npmplus")
f, r = checkup([plus] + home(), [PLUS_SVC], used={"8096/tcp": {"192.168.1.100": (35, 1, 300)}})
lb = f.get("loopback:jellyfin:8096/tcp")
check("only this server used it: publish on 127.0.0.1", lb and "127.0.0.1:8096:8096" in lb["fix"])
check("and offers a limit as the gentler choice", lb and "limit tcp 8096 192.168.1.100" in lb["fix"])
check("the proxy's host network is low", f.get("hostnet:npmplus", {}).get("sev") == "low")
f, r = checkup([plus] + home(), [PLUS_SVC], used={"8096/tcp": {"192.168.1.100": (35, 1, 300), "192.168.1.31": (20, 2, 4)}})
check("a phone used it too: no 127.0.0.1, a limit that keeps the phone",
      "loopback:jellyfin:8096/tcp" not in f and "limit tcp 8096 192.168.1.31" in f.get("limit:jellyfin:8096/tcp", {}).get("fix", ""))

scenario("reverse proxy on another machine",
         "pfw can't see it, but one address using several apps' ports looks like one: suggest it, unsure (likely "
         "when its name says proxy). Once listed: limit each port to it and to everything else that used it")
used = {"8096/tcp": {"192.168.1.20": (38, 1, 500), "192.168.1.30": (30, 2, 9)}, "5055/tcp": {"192.168.1.20": (38, 1, 80)},
        "7878/tcp": {"192.168.1.20": (38, 3, 5)}}
sug = suggest(home(), used=used)
x = next((y for y in sug if y["addrs"] == ["192.168.1.20"]), None)
check("suggested from who uses the ports, marked unsure", x and x["role"] == "proxy" and x["sure"] == "unsure"
      and x["where"] == "other" and "3 apps" in x["found"], str(x))
x = next((y for y in suggest(home(), used=used, label=lambda a: "npm box" if a == "192.168.1.20" else "")
          if y["addrs"] == ["192.168.1.20"]), None)
check("named like a proxy: likely", x and x["sure"] == "likely" and x["name"] == "npm box")
check("one app only isn't enough to guess", not any(y["addrs"] == ["192.168.1.30"] for y in sug))
check("not suggested again once listed", not any(y["addrs"] == ["192.168.1.20"] for y in
                                                  suggest(home(), used=used, have=[svc("proxy", "Edge", ["192.168.1.20"], [443])])))
EDGE = svc("proxy", "Edge proxy", ["192.168.1.20"], [443])
f, r = checkup(home(), [EDGE], used=used)
lim = f.get("limit:jellyfin:8096/tcp")
check("limit keeps the proxy and the other machine seen", lim and "limit tcp 8096 192.168.1.20,192.168.1.30" in lim["fix"])
check("names who else is kept", lim and "192.168.1.30" in lim["fix"] and "Take out any" in lim["fix"])
check("a private app the proxy uses gets a limit too", "limit tcp 7878 192.168.1.20" in f.get("limit:radarr:7878/tcp", {}).get("fix", ""))
check("never says to remove a port the proxy uses",
      not any(k.startswith(("unused:jellyfin", "network:jellyfin", "loopback:jellyfin")) for k in f))

scenario("tunnel agent (Cloudflare Tunnel in a container, Newt on the host network)",
         "a tunnel (sure) is treated like a proxy where it runs. Connections through docker-proxy hide their source, "
         "aren't affected by a limit, and are never a reason to remove a port")
tun = inspect("cloudflared", "cloudflare/cloudflared:latest", {"tunnel": "172.42.0.2"})
x = find(suggest([tun] + home()), "Cloudflare Tunnel (cloudflared)")
check("suggested as a tunnel, sure", x and x["role"] == "tunnel" and x["sure"] == "sure")
TUN = svc("tunnel", "cloudflared", [], [], "container", "cloudflared")
f, r = checkup([tun] + home(), [TUN], used={"8096/tcp": {"unknown": (35, 1, 200)}})
lim = f.get("limit:jellyfin:8096/tcp")
check("only docker-proxy used it: limit to this server's own address, nothing removed",
      lim and "limit tcp 8096 192.168.1.100" in lim["fix"] and "network:jellyfin:8096/tcp" not in f, lim and lim["fix"])
check("preview: docker-proxy isn't affected", lim and "not affected" in lim["preview"][1])
newt = inspect("newt", "fosrl/newt", mode="host")
x = find(suggest([newt] + home()), "Newt (Pangolin)")
check("Newt: a tunnel agent for Pangolin", x and x["role"] == "tunnel")
f, r = checkup([newt] + home(), [svc("tunnel", "Newt", [], [], "container", "newt")],
               used={"8096/tcp": {"192.168.1.100": (35, 1, 50)}})
check("Newt on the host network: 127.0.0.1", "loopback:jellyfin:8096/tcp" in f)

scenario("two reverse proxies (one on another machine, Traefik in a container with the Docker socket)",
         "the outside one needs the port: a limit that keeps both, never removing the port; Traefik is public with "
         "the Docker socket: high, use a socket proxy")
trf = inspect("traefik", "traefik:v3.1", {"proxy": "172.40.0.3"}, [(443, 443, "tcp", "0.0.0.0")], sock=True)
x = find(suggest([trf] + home()), "Traefik")
check("Traefik suggested, sure", x and x["role"] == "proxy" and x["sure"] == "sure")
f, r = checkup([trf] + home(), [EDGE, svc("proxy", "Traefik", ["192.168.1.100"], [443], "container", "traefik")],
               used={"8096/tcp": {"192.168.1.20": (35, 1, 70), "172.40.0.3": (35, 1, 90)}})
lim = f.get("limit:jellyfin:8096/tcp", {})
check("limit keeps the outside proxy and Traefik's network", "limit tcp 8096 172.40.0.0/16,192.168.1.20" in lim.get("fix", ""),
      lim.get("fix"))
check("the port isn't removed", "network:jellyfin:8096/tcp" not in f)
check("Traefik with the Docker socket is high, with a socket proxy fix",
      f.get("sock:traefik", {}).get("sev") == "high" and "socket proxy" in f["sock:traefik"]["fix"])
f, r = checkup(home(), [EDGE, svc("proxy", "B", ["192.168.1.22"], [443])],
               used={"8096/tcp": {"192.168.1.20": (35, 1, 70), "192.168.1.22": (35, 1, 70)}})
check("two proxies elsewhere: both kept", "limit tcp 8096 192.168.1.20,192.168.1.22" in f.get("limit:jellyfin:8096/tcp", {}).get("fix", ""))

scenario("plain nginx web server",
         "a web server that only serves files: shown, but not suggested as a reverse proxy")
site = write(T + "/site/index.html", "<h1>hi</h1>")
web = inspect("homepage", "nginx:1.27-alpine", {"front": "172.41.0.9"}, [(8088, 80, "tcp", "0.0.0.0")],
              mounts=[(site, "/usr/share/nginx/html")])
x = find(suggest([web]), "nginx")
check("nothing mounted over its settings: the image's default, a web server", x and x["what"] == "web server" and x["info"],
      str(x))
d = write(T + "/static/conf.d/site.conf", "server {\n  listen 80;\n  root /usr/share/nginx/html;\n  location / { try_files $uri =404; }\n}\n")
web2 = inspect("static", "nginx:latest", {"front": "172.41.0.8"}, [(8089, 80, "tcp", "0.0.0.0")], mounts=[(d, "/etc/nginx/conf.d")])
x = find(suggest([web2]), "nginx")
check("its own settings, files only: a web server, not a proxy", x and x["what"] == "web server" and x["role"] == "other")
x = find(suggest([inspect("custom", "someone/nginx:1", {"front": "172.41.0.5"})]), "nginx")
check("an nginx image that isn't the official one, no settings mounted: unsure", x and x["sure"] == "unsure" and not x["info"])
x = find(suggest([], procs={"nginx": [("0.0.0.0", 80, "tcp")]}, web=host_web({"nginx": "# configuration file /etc/nginx/sites-enabled/default:\nserver { listen 80 default_server; root /var/www/html; index index.html; }\n"})), "nginx")
check("nginx on this server serving files: a web server", x and x["what"] == "web server" and x["info"])

scenario("nginx as a web UI only (OpenMediaVault's own nginx, here on port 99)",
         "the web UI of a program on this server, not a reverse proxy: shown, nothing to add")
OMV = """# configuration file /etc/nginx/nginx.conf:
http { include /etc/nginx/sites-enabled/*; }
# configuration file /etc/nginx/sites-enabled/openmediavault-webgui:
server {
    server_name openmediavault-webgui;
    root /var/www/openmediavault;
    listen *:99 default_server;
    location ~ ^/rpc.php { fastcgi_pass unix:/run/php/php8.2-fpm-openmediavault-webgui.sock; include fastcgi.conf; }
    include /etc/nginx/openmediavault-webgui.d/*.conf;
}
"""
x = find(suggest(home(), procs={"nginx": [("0.0.0.0", 99, "tcp"), ("::", 99, "tcp")]}, web=host_web({"nginx": OMV})), "nginx")
check("OMV's nginx is a web UI front-end, not a reverse proxy", x and x["what"] == "web UI front-end" and x["info"]
      and x["role"] != "proxy", str(x))
check("it's named", x and "OpenMediaVault's web UI" in x["found"] and "99" in x["found"])
x = find(suggest(home(), procs={"nginx": [("0.0.0.0", 443, "tcp")]}, web=host_web({"nginx": OMV + "server { listen 443; location / { proxy_pass http://127.0.0.1:8096; } }\n"})), "nginx")
check("nginx on this server passing requests to a published port: a reverse proxy, sure",
      x and x["role"] == "proxy" and x["sure"] == "sure" and "jellyfin (port 8096 on this server)" in x["found"], str(x))
x = find(suggest(home(), procs={"nginx": [("0.0.0.0", 80, "tcp")]}, web=host_web({})), "nginx")
check("settings can't be read: unsure, and says why", x and x["sure"] == "unsure" and "couldn't read" in x["found"])
x = find(suggest([], procs={"nginx": [("0.0.0.0", 80, "tcp")]}, web=host_web({"nginx": "upstream apps { server 192.168.1.50:3000; }\nserver { location / { proxy_pass http://apps; } }"})), "nginx")
check("an upstream on another machine: a reverse proxy", x and x["role"] == "proxy" and "192.168.1.50:3000" in x["found"])
x = find(suggest([], procs={"nginx": [("0.0.0.0", 80, "tcp")]}, web=host_web({"nginx": "server { location / { proxy_pass $forward_scheme://$server:$port; } }"})), "nginx")
check("addresses worked out per request (like NPM): likely a reverse proxy", x and x["role"] == "proxy" and x["sure"] == "likely")

scenario("Caddy and Apache: read from their own settings",
         "reverse_proxy / ProxyPass: a reverse proxy; file_server / DocumentRoot: a web server; php_fastcgi: a web UI")
for name, text, what in [("proxy", "example.com {\n  reverse_proxy app:3000\n}\n", "reverse proxy"),
                         ("files", ":80 {\n  root * /srv\n  file_server\n}\n", "web server"),
                         ("php", "cloud.example.com {\n  root * /var/www\n  php_fastcgi 127.0.0.1:9000\n}\n", "web UI front-end"),
                         ("block", "a.example.com {\n  reverse_proxy {\n    to 192.168.1.60:8080 192.168.1.61:8080\n  }\n}\n", "reverse proxy")]:
    d = write(f"{T}/caddy-{name}/Caddyfile", text)
    c_ = inspect(f"caddy-{name}", "caddy:2", {"front": "172.41.0.7"}, [(8443, 443, "tcp", "0.0.0.0")],
                 mounts=[(d + "/Caddyfile", "/etc/caddy/Caddyfile")])
    x = find(suggest([c_]), "Caddy")
    check(f"Caddyfile with {name}: {what}", x and (x["what"] == what or (what == "reverse proxy" and x["role"] == "proxy")),
          str(x))
c_ = inspect("caddy-gone", "caddy:2", {"front": "172.41.0.6"}, mounts=[(T + "/missing/Caddyfile", "/etc/caddy/Caddyfile")])
x = find(suggest([c_]), "Caddy")
check("Caddy whose mounted settings can't be read: unsure", x and x["sure"] == "unsure")
for text, what in [('<VirtualHost *:80>\n  ProxyPass "/" "http://192.168.1.70:8080/"\n</VirtualHost>', "reverse proxy"),
                   ("<VirtualHost *:80>\n  DocumentRoot /var/www/html\n</VirtualHost>", "web server")]:
    x = find(suggest([], procs={"apache2": [("0.0.0.0", 80, "tcp")]}, web=host_web({"apache": text})), "Apache")
    check(f"Apache: {what}", x and (x["role"] == "proxy" if what == "reverse proxy" else x["what"] == what), str(x))
d = write(T + "/hostetc/nginx/sites-enabled/app", "server { location / { proxy_pass http://192.168.1.80:8000; } }\n")
m["WEB_CONF_ON_HOST"]["nginx"] = (d,)
check("reads the settings files themselves when `nginx -T` can't run",
      "192.168.1.80" in m["read_web_config"]("nginx") and "configuration file" in m["read_web_config"]("nginx"))

scenario("DNS server on an unusual port (AdGuard Home publishing 5353 for its port 53)",
         "suggest it with port 5353, not 53; while public apps may only use DNS on port 53, say they can't reach it")
dns_c = inspect("adguard", "adguard/adguardhome:latest", {"dns": "172.51.0.2"},
                [(5353, 53, "udp", "0.0.0.0"), (5353, 53, "tcp", "0.0.0.0"), (3000, 3000, "tcp", "0.0.0.0")])
x = find(suggest([dns_c]), "AdGuard Home")
check("suggested with the port that maps to DNS", x and x["ports"] == [5353], str(x))
DNS = [svc("dns", "Home DNS", ["192.168.1.100"], [5353], "container", "adguard")]
st = dict(loaded=True, dnsused={("192.168.1.1", "udp", 53): (NOW, 10), ("192.168.1.100", "udp", 5353): (NOW, 3)})
f, r = checkup(home() + [dns_c], DNS, st=st)
check("says public apps can't reach it on 5353", "dns-port:192.168.1.100:5353" in f)
check("offers the listed servers, watching the rest", "watch the rest" in f["dns-lan"]["fix"] and "192.168.1.100:5353" in f["dns-lan"]["fix"])
check("names the router among the DNS servers in use", "192.168.1.1 (router) port 53" in f["dns-lan"]["what"])
check("warns about one in use that isn't listed", "192.168.1.1" in f["dns-lan"]["fix"])
f, r = checkup(home() + [dns_c], DNS, st=st, extra="set dns 192.168.1.100:5353\nset dns-mode watch\n",
               dnsoff=[dict(t=NOW - 100, dst="192.168.1.1", app="seerr", a="dnsoff")])
check("listed servers, watching: lookups elsewhere are listed", "dns-off" in f and "192.168.1.1" in f["dns-off"]["what"])
check("never assumes port 53 for a listed server", "dns-port:192.168.1.100:5353" not in f and "dns-stale" not in f)

scenario("no reverse proxy",
         "until it's answered: ask in Settings, Reverse proxy; once 'none': no question and no proxy advice")
f, r = checkup(home(), used=used)
check("not answered: says so, and where to answer", "proxy-unknown" in f and "Settings, Reverse proxy" in f["proxy-unknown"]["fix"])
check("no proxy advice is made up", not any(k.startswith(("limit:", "loopback:", "network:")) for k in f))
f, r = checkup(home(), s=dict(proxy_answer="none"), used=used)
check("'none': no question left, still no proxy advice", "proxy-unknown" not in f and
      not any(k.startswith(("limit:", "loopback:", "network:")) for k in f))

# ------------------------------------------------------------------------------------------- the safety rules
scenario("the first 30 days", "no advice that takes access away; one note: gathering data, N days left")
f, r = checkup(home(), [EDGE], used=used, days=10)
g = f.get("gathering")
check("one 'gathering data' note with the days left", g and "20 days left" in g["title"] and g["sev"] == "info", g and g["title"])
check("no limit, 127.0.0.1 or network advice yet", not any(k.startswith(("limit:", "loopback:", "network:")) for k in f))
check("not 'unused' yet", not any(k.startswith("unused:") for k in f))
check("the database is still pointed out, without a change yet",
      "still finding out" in f["db:postgres:5432/tcp"]["fix"] and "limit tcp" not in f["db:postgres:5432/tcp"]["fix"])
f, r = checkup(home(), [EDGE], used=used, days=10, st=dict(loaded=False, dnsused={}))
check("not watching: says the firewall must be on to gather data", "isn't watching" in f["gathering"]["what"])

scenario("an app reaching another app's published port through an allow rule",
         "the limit keeps that app's whole network, and says which allow rule it's for")
f, r = checkup(home(), [EDGE], used=used, extra="allow seerr 192.168.1.100 8096 tcp  # seerr uses jellyfin\n")
lim = f.get("limit:jellyfin:8096/tcp", {})
check("the allowed app's network is kept", "172.31.0.0/16" in lim.get("fix", "") and "rule 1" in lim.get("fix", ""), lim.get("fix"))

scenario("a container on this server using a published port (it shows with its own address)",
         "count it as a user: keep its network in the limit")
u2 = dict(used, **{"8096/tcp": {"192.168.1.20": (38, 1, 500), "172.32.0.2": (20, 1, 40)}})
lim = checkup(home(), [EDGE], used=u2)[0].get("limit:jellyfin:8096/tcp", {})
check("radarr's network (media) is kept", "limit tcp 8096 172.32.0.0/16,192.168.1.20" in lim.get("fix", ""), lim.get("fix"))
check("and named", "172.32.0.2 (radarr)" in lim.get("fix", ""))

scenario("an app reached straight from the internet",
         "say so (the router forwards the port); never suggest a limit that would cut those users off")
f, r = checkup(home(), [EDGE], used={"8096/tcp": {"192.168.1.20": (38, 1, 5), "45.33.12.9": (3, 2, 4)}})
check("internet users found", "internet:jellyfin:8096/tcp" in f and "45.33.12.9" in f["internet:jellyfin:8096/tcp"]["what"])
check("no limit suggested for that port", "limit:jellyfin:8096/tcp" not in f)
game = inspect("mc", "itzg/minecraft-server", {"game": "172.44.0.2"}, [(25565, 25565, "tcp", "0.0.0.0")])
f, r = checkup(home() + [game], [EDGE], used={"25565/tcp": {"77.88.1.2": (10, 1, 30)}})
check("a game server reached from the internet is only low", f.get("internet:mc:25565/tcp", {}).get("sev") == "low")

scenario("apps with their own TV and phone apps (Plex, Jellyfin...)",
         "warn before limiting even if no TV was seen; discovery ports never look 'unused'")
plex = inspect("plex", "plexinc/pms-docker", {"jellyfin": "172.30.0.5"},
               [(32400, 32400, "tcp", "0.0.0.0"), (32410, 32410, "udp", "0.0.0.0"), (1900, 1900, "udp", "0.0.0.0")])
f, r = checkup([plex], [EDGE], used={"32400/tcp": {"192.168.1.20": (38, 1, 50)}})
check("Plex: warned, with the home range to add", "Plex apps on TVs" in f.get("limit:plex:32400/tcp", {}).get("fix", "")
      and "192.168.1.0/24" in f["limit:plex:32400/tcp"]["fix"])
check("discovery ports (32410, 1900) aren't called unused", "unused:plex:32410/udp" not in f and "unused:plex:1900/udp" not in f)

scenario("the installed firewall script", "only suggest commands and config lines it has; otherwise: update first")
f, r = checkup(home(), [EDGE], used=used, script=OLD_FEAT)
check("an old script without limit lines: update first, no limit line",
      "Update it first" in f["limit:jellyfin:8096/tcp"]["fix"] and "limit tcp" not in f["limit:jellyfin:8096/tcp"]["fix"])
f, r = checkup(home(), [EDGE], used=used, script=None)
check("not installed: install first", "isn't installed" in f["limit:jellyfin:8096/tcp"]["fix"])
check("the current script has limit lines and reload", "limit" in FEAT["kinds"] and "reload" in FEAT["commands"])

scenario("limit lines already in the config", "what they blocked in the last 30 days, and lines for ports nothing publishes")
f, r = checkup(home(), [EDGE], used=used, extra="limit tcp 8096 192.168.1.20\nlimit tcp 9999 192.168.1.20\n",
               hits=[dict(t=NOW - 600, a="limit", src="192.168.1.30", p="tcp", port=8096, n=3)])
check("what a limit blocked is listed", "192.168.1.30" in f.get("limit-hits:tcp:8096", {}).get("what", ""))
check("a limit for a port nothing publishes", "limit-stale:tcp:9999" in f)

scenario("IPv6: off, link-local only, global",
         "off: no IPv6 warnings; link-local only: low, home devices can still reach it; global: as before. Each says which")
f, r = checkup(home(), ipv6="off")
check("off: no IPv6 warning", not any(k.startswith("ipv6:") for k in f))
f, r = checkup(home(), ipv6="local")
x = f.get("ipv6:jellyfin:8096/tcp")
check("link-local only: low, and says why", x and x["sev"] == "low" and "link-local" in x["what"] and "home network can" in x["why"])
check("says the firewall and limits are IPv4 only", x and "only cover IPv4" in x["why"])
f, r = checkup(home(), ipv6="global")
x = f.get("ipv6:jellyfin:8096/tcp")
check("global address: medium for a public app, names the address", x and x["sev"] == "medium" and "2001:db8::5" in x["what"])
check("not when IPv6 is used on purpose", "ipv6:jellyfin:8096/tcp" not in checkup(home(), ipv6="global", s=dict(ipv6="yes"))[0])
for name, files, want in [("missing file (IPv6 not in the kernel)", {}, "off"),
                          ("switched off", {"proc/sys/net/ipv6/conf/all/disable_ipv6": "1\n"}, "off"),
                          ("link-local only", {"proc/sys/net/ipv6/conf/all/disable_ipv6": "0\n", "proc/net/if_inet6":
                           "fe800000000000000000000000000001 02 40 20 80 eth0\n00000000000000000000000000000001 01 80 10 80 lo\n"}, "local"),
                          ("Docker's own addresses don't count", {"proc/sys/net/ipv6/conf/all/disable_ipv6": "0\n", "proc/net/if_inet6":
                           "fe800000000000000000000000000001 02 40 20 80 eth0\n20010db8000000000000000000000002 05 40 00 00 docker0\n"}, "local"),
                          ("global", {"proc/sys/net/ipv6/conf/all/disable_ipv6": "0\n", "proc/net/if_inet6":
                           "2a0104f8000000000000000000000005 02 40 00 00 eth0\nfe800000000000000000000000000001 02 40 20 80 eth0\n"}, "global")]:
    root = tempfile.mkdtemp()
    for p_, t_ in files.items():
        write(f"{root}/{p_}", t_)
    check(f"IPv6 detected: {name}", m["ipv6_state"](root)["state"] == want, str(m["ipv6_state"](root)))

# ------------------------------------------------------------------------------------------- more setups
scenario("a container with its own address in the home network (macvlan)",
         "the firewall can't see it; low for a known DNS server, medium otherwise")
ph = inspect("pihole", "pihole/pihole:latest", {"lan_mac": "192.168.1.53"})
f, r = checkup(home() + [ph], [svc("dns", "Pi-hole", ["192.168.1.53"], [53], "container", "pihole")])
check("macvlan found, low for a known service", f.get("macvlan:pihole", {}).get("sev") == "low")
check("a macvlan network isn't 'shared'", "shared:lan_mac" not in f)
check("Pi-hole on the host network: suggested as DNS, host network only low",
      find(suggest([inspect("pihole", "pihole/pihole", mode="host")], procs={"pihole-FTL": [("0.0.0.0", 53, "udp")]}),
           "Pi-hole")["ports"] == [53])

scenario("a VPN client (Gluetun) with a download client using its network",
         "a VPN, not a proxy: no proxy advice from it; the download client counts as being where Gluetun is")
glu = inspect("gluetun", "qmcgaw/gluetun", {"seerr": "172.31.0.9"}, cid="a" * 64)
qb = inspect("qbittorrent", "linuxserver/qbittorrent", mode="container:" + "a" * 64)
x = find(suggest([glu, qb]), "Gluetun")
check("Gluetun suggested as a VPN", x and x["role"] == "vpn")
n = m["normalize_containers"]([glu, qb])
check("the download client shares Gluetun's network", n[1]["shares"] == "gluetun")
f, r = checkup(home() + [glu, qb], [svc("vpn", "Gluetun", [], [], "container", "gluetun")], used=used)
check("a VPN isn't treated as a reverse proxy", "proxy-unknown" in f and not any(k.startswith(("limit:", "network:")) for k in f))
write(T + "/services", "tunnel | Gluetun | | | container:gluetun\ntunnel | cloudflared | | | container:cf\n")
back = m["load_services"](T + "/services")
check("a 1.3 'tunnel' entry for a VPN reads as VPN; real tunnels stay", [b["role"] for b in back] == ["vpn", "tunnel"])

scenario("a Docker socket proxy with its port published", "high: never publish it")
sp = inspect("socketproxy", "tecnativa/docker-socket-proxy", {"sockp": "172.52.0.2"}, [(2375, 2375, "tcp", "0.0.0.0")])
check("published on every address: high", checkup(home() + [sp])[0].get("sockproxy:socketproxy:2375", {}).get("sev") == "high")
sp = inspect("socketproxy", "tecnativa/docker-socket-proxy", {"sockp": "172.52.0.2"}, [(2375, 2375, "tcp", "127.0.0.1")])
check("published on 127.0.0.1 only: nothing", "sockproxy:socketproxy:2375" not in checkup(home() + [sp])[0])

scenario("a database published on 127.0.0.1", "nothing to say: only this server can use it")
db = inspect("pg2", "postgres:16", {"docs": "172.33.0.9"}, [(5433, 5432, "tcp", "127.0.0.1")])
check("no finding", not any(k.startswith("db:pg2") for k in checkup(home() + [db])[0]))

scenario("a database used by another machine after 30 days", "a limit that keeps that machine, with a preview")
f, r = checkup(home(), used={"5432/tcp": {"192.168.1.40": (35, 2, 9), "172.33.0.2": (35, 1, 99)}})
x = f["db:postgres:5432/tcp"]
check("limit keeps the machine and paperless's network", "limit tcp 5432 172.33.0.0/16,192.168.1.40" in x["fix"], x["fix"])
check("with a preview", x["preview"] and x["preview"][0].endswith("nothing."))
f, r = checkup(home(), used={"5432/tcp": {"172.33.0.2": (35, 1, 99)}})
check("only a private container: use the shared network and remove the port", "postgres:5432" in f["db:postgres:5432/tcp"]["fix"])

scenario("DNS servers this server uses",
         "the default gateway is most likely the router; a DNS program answering only on loopback isn't your network's")
sug = suggest([], dns=[("192.168.1.1", "/etc/resolv.conf")], procs={"dnsmasq": [("127.0.0.1", 53, "udp"), ("192.168.122.1", 53, "udp")]})
x = next((y for y in sug if y["addrs"] == ["192.168.1.1"]), None)
check("the gateway: named Router, says why", x and x["name"] == "Router" and "router" in x["found"])
x = next((y for y in suggest([], dns=[("9.9.9.9", "/etc/resolv.conf")]) if y["addrs"] == ["9.9.9.9"]), None)
check("an internet DNS server: shown, nothing to add", x and x["info"])
x = find(sug, "dnsmasq")
check("dnsmasq only on loopback and a VM bridge: shown, nothing to add", x and x["info"] and "not your home network" in x["found"])
x = find(suggest([], procs={"dnsmasq": [("0.0.0.0", 53, "udp"), ("0.0.0.0", 67, "udp")]}), "dnsmasq")
check("dnsmasq for the whole network: suggested on port 53 only", x and not x["info"] and x["ports"] == [53])
mon = [svc("monitoring", "Uptime Kuma", ["192.168.1.40"], [3001])]
check("monitoring that's already listed isn't guessed to be a proxy",
      not any(y["addrs"] == ["192.168.1.40"] for y in suggest(home(), have=mon, used={"8096/tcp": {"192.168.1.40": (30, 1, 9)},
                                                                                  "5055/tcp": {"192.168.1.40": (30, 1, 9)}})))

# ------------------------------------------------------------------------------------------- always
print("##### always")
f, r = checkup(home() + [inspect("adminui", "example/admin-ui", {"seerr": "172.31.0.7"}, [(9000, 9000, "tcp", "0.0.0.0")],
                                 privileged=True, sock=True), inspect("agent", "example/agent", mode="host")],
               [EDGE], used=used)
check("public + privileged is high", f.get("priv:adminui", {}).get("sev") == "high")
check("public + docker socket is high", f.get("sock:adminui", {}).get("sev") == "high")
check("host network container found, medium when unknown", f.get("hostnet:agent", {}).get("sev") == "medium")
check("public and private apps sharing a network found", "shared:media" in f)
check("public reaching private gets an allow rule, not container:port",
      "allow rule" in f["shared:media"]["fix"] and "radarr:7878" not in f["shared:media"]["fix"])
check("unused port after 30 days says 'looks unused'", "looks unused" in f.get("unused:backupd:8200/tcp", {}).get("title", ""))
check("never says 'safe to close' as advice", "is safe to close" not in json.dumps(r["findings"]))
check("compose file is named", "/srv/postgres/compose.yaml, service postgres" in f["db:postgres:5432/tcp"]["fix"])
check("every finding has what, why, severity and a change",
      all(x["what"] and x["why"] and x["fix"] and x["sev"] in m["SEVERITY"] for x in r["findings"]))
json.dump({"hostnet:agent": NOW}, open(T + "/checkup-fine.json", "w"))
check("acknowledged findings are marked", checkup(home() + [inspect("agent", "example/agent", mode="host")])[0]["hostnet:agent"]["fine"])
os.remove(T + "/checkup-fine.json")
check("the known service's name is shown next to its address",
      any("192.168.1.20 (Edge proxy)" in s_["who"] for p in r["ports"] for s_ in p["srcs"]))
everything = json.dumps([m["normalize_containers"]([PROXY_C, web, dns_c, glu, qb, trf] + home())])
check("environment variables and other labels are never kept", "SECRET" not in everything)
n = m["normalize_containers"]([trf])[0]
check("compose file, ports and the Docker socket are read", n["compose"]["files"] == "/srv/traefik/compose.yaml" and
      [(p["hport"], p["hip"]) for p in n["ports"]] == [(443, "0.0.0.0")] and n["sock"])
x = find(suggest([], procs={"cloudflared": [("127.0.0.1", 20241, "tcp")]}), "Cloudflare Tunnel (cloudflared)")
check("a program on the host is suggested with its real port", x and x["ports"] == [20241])
check("a DNS server public apps really use, on its real port",
      any(y["addrs"] == ["192.168.1.7"] and y["ports"] == [5300] for y in suggest([], dnsused={("192.168.1.7", "udp", 5300): (NOW, 1)})))
m["save_services"]([svc("dns", "Home DNS", ["192.168.1.5"], [5353]), svc("proxy", "Edge | one", ["192.168.1.20", "192.168.1.21"], [443, 8443], "container", "proxy"),
                    svc("vpn", "WireGuard", ["192.168.1.100"], [51820], "container", "wg")], T + "/services")
back = m["load_services"](T + "/services")
check("known services save and load", back[0]["ports"] == [5353] and back[1]["addrs"] == ["192.168.1.20", "192.168.1.21"]
      and back[1]["container"] == "proxy" and back[2]["role"] == "vpn", str(back))
srcs = [p["src"] for p in m["PRODUCTS"]]
check("every product fact has a source link", all(s_.startswith("https://") for s_ in srcs) and
      all(x[3].startswith("https://") for x in m["DIRECT_CLIENTS"]) and all(x[2].startswith("https://") for x in m["WEB_IMAGES"]))

print("##### every command in the advice exists in the firewall script")
used_cmds = {c for t in FIXES for c in re.findall(r"public-firewall (\w+)", t)}
check(f"commands used: {', '.join(sorted(used_cmds))}", used_cmds and used_cmds <= FEAT["commands"], str(used_cmds - FEAT["commands"]))
kinds = {w.split()[0] for w in LIMITS}
check(f"config lines used: {', '.join(sorted(kinds))} ({len(LIMITS)} different)", kinds <= FEAT["kinds"])
if os.environ.get("CHECKUP_LIMITS"):
    open(os.environ["CHECKUP_LIMITS"], "w").write("\n".join(sorted(LIMITS)) + "\n")

print(f"\ncheckup: passed {PASS}, failed {FAIL}")
sys.exit(1 if FAIL else 0)
