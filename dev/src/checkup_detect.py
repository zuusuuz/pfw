# ================================================================ known services and the checkup
# Read only: the checkup looks at Docker, the firewall, what the logger saw and, to tell a reverse proxy from a
# web server, the settings files of nginx, Caddy, Apache and lighttpd. It says what to change and changes nothing.
# It never edits compose files, and never reads environment variables or labels other than Compose's own three
# (which file, which service, which project). From web server settings it only takes where requests are sent.

ROLES = OrderedDict([("proxy", "reverse proxy"), ("tunnel", "tunnel"), ("vpn", "VPN"), ("dns", "DNS server"),
                     ("monitoring", "monitoring"), ("other", "other")])
ROLE_HELP = ("reverse proxy: passes web requests on to your apps (Nginx Proxy Manager, Traefik, Caddy...).\n"
             "tunnel: brings requests in from outside without opening ports (Cloudflare Tunnel, Newt...).\n"
             "VPN: Gluetun, WireGuard, Tailscale... It doesn't pass requests on to your apps.\n"
             "DNS server, monitoring, or other.")
WHERE = OrderedDict([("other", "another machine"), ("container", "this server, in a container"),
                     ("host", "this server, not in a container")])
COMPOSE_LABELS = ("com.docker.compose.project.config_files", "com.docker.compose.service",
                  "com.docker.compose.project")
SURE_TEXT = {"sure": "sure", "likely": "likely", "unsure": "unsure, check it"}
GH = "https://github.com/"


def _prod(rx, role, name, what, src, sure="sure", note=""):
    return dict(rx=rx, role=role, name=name, what=what, src=src, sure=sure, note=note)


# What an image is, from its name. Only ever a suggestion: the person confirms or corrects it. Each entry
# says where the fact comes from (src). Order matters: the first match wins.
PRODUCTS = [
    # reverse proxies: passing requests on to apps is what they're for
    _prod(r"nginx-proxy-manager", "proxy", "Nginx Proxy Manager", "reverse proxy",
          GH + "NginxProxyManager/nginx-proxy-manager"),
    _prod(r"npmplus", "proxy", "NPMplus", "reverse proxy", GH + "ZoeyVid/NPMplus",
          note="Its own compose.yaml runs it on the host's network (network_mode: host)."),
    _prod(r"caddy-docker-proxy", "proxy", "Caddy (caddy-docker-proxy)", "reverse proxy set up from Docker labels",
          GH + "lucaslorentz/caddy-docker-proxy"),
    _prod(r"(^|/)traefik(:|@|$)", "proxy", "Traefik", "reverse proxy", GH + "traefik/traefik"),
    _prod(r"linuxserver/swag|(^|/)swag(:|@|$)", "proxy", "SWAG", "reverse proxy (nginx with ready-made app settings)",
          GH + "linuxserver/docker-swag"),
    _prod(r"nginx-?proxy/nginx-proxy|jwilder/nginx-proxy|(^|/)nginx-proxy(:|@|$)", "proxy", "nginx-proxy",
          "reverse proxy set up from Docker settings", GH + "nginx-proxy/nginx-proxy"),
    _prod(r"(^|/)haproxy(:|@|$)|haproxytech/haproxy", "proxy", "HAProxy", "reverse proxy and load balancer",
          GH + "haproxy/haproxy"),
    _prod(r"zoraxy", "proxy", "Zoraxy", "reverse proxy", GH + "tobychui/zoraxy"),
    _prod(r"fosrl/pangolin", "proxy", "Pangolin", "reverse proxy that reaches home through tunnels (Newt)",
          GH + "fosrl/pangolin", note="It usually runs on a rented server, with Newt at home."),
    _prod(r"fosrl/gerbil", "tunnel", "Gerbil (Pangolin)", "the tunnel end of Pangolin", GH + "fosrl/gerbil"),
    _prod(r"fosrl/newt", "tunnel", "Newt (Pangolin)", "tunnel agent: passes requests from Pangolin on to apps",
          GH + "fosrl/newt"),
    _prod(r"bunkerity/bunkerweb(:|@|$)|bunkerity/bunkerweb-all-in-one", "proxy", "BunkerWeb",
          "reverse proxy with a web application firewall", GH + "bunkerity/bunkerweb"),
    _prod(r"azukaar/cosmos", "proxy", "Cosmos", "reverse proxy and app manager", GH + "azukaar/Cosmos-Server"),
    _prod(r"envoyproxy/envoy", "proxy", "Envoy", "proxy", GH + "envoyproxy/envoy"),
    _prod(r"uozi/nginx-ui|0xjacky/nginx-ui", "proxy", "nginx-ui", "nginx with a web UI, usually a reverse proxy",
          GH + "0xJacky/nginx-ui", sure="likely"),
    # tunnels: requests come in through a connection the agent opens itself, no open port needed
    _prod(r"cloudflared", "tunnel", "Cloudflare Tunnel (cloudflared)",
          "tunnel agent: passes requests from Cloudflare on to apps", GH + "cloudflare/cloudflared"),
    _prod(r"frpc(:|@|$)", "tunnel", "frp client", "tunnel agent", GH + "fatedier/frp"),
    _prod(r"frps(:|@|$)", "tunnel", "frp server", "tunnel server", GH + "fatedier/frp"),
    _prod(r"rathole", "tunnel", "rathole", "tunnel", GH + "rapiz1/rathole"),
    _prod(r"(^|/)ngrok(/ngrok)?(:|@|$)", "tunnel", "ngrok", "tunnel agent", "https://hub.docker.com/r/ngrok/ngrok"),
    _prod(r"openziti/zrok", "tunnel", "zrok", "tunnel agent", GH + "openziti/zrok"),
    _prod(r"playit", "tunnel", "playit.gg", "tunnel agent (mostly for game servers)", GH + "playit-cloud/playit-agent"),
    # VPNs: a way in for your own devices, or a way out for other containers. Neither passes requests to apps.
    _prod(r"gluetun", "vpn", "Gluetun", "VPN client: other containers send their internet traffic through it",
          GH + "qdm12/gluetun", note="Containers using it run with network_mode: service:gluetun."),
    _prod(r"wg-easy", "vpn", "WireGuard (wg-easy)", "VPN server: lets your own devices in from outside",
          GH + "wg-easy/wg-easy"),
    _prod(r"(^|/)(docker-)?wireguard(:|@|$)", "vpn", "WireGuard", "VPN", GH + "linuxserver/docker-wireguard"),
    _prod(r"headscale", "vpn", "Headscale", "VPN control server (for Tailscale clients)", GH + "juanfont/headscale"),
    _prod(r"(^|/)tailscale(:|@|$)", "vpn", "Tailscale", "VPN", GH + "tailscale/tailscale",
          note="If you share apps with Tailscale Serve or Funnel, it also passes requests on: list it as a tunnel."),
    _prod(r"netbird", "vpn", "NetBird", "VPN", GH + "netbirdio/netbird"),
    _prod(r"zerotier", "vpn", "ZeroTier", "VPN", GH + "zerotier/ZeroTierOne"),
    _prod(r"openvpn", "vpn", "OpenVPN", "VPN", GH + "kylemanna/docker-openvpn"),
    # DNS servers
    _prod(r"adguardhome", "dns", "AdGuard Home", "DNS server", GH + "AdguardTeam/AdGuardHome"),
    _prod(r"pihole", "dns", "Pi-hole", "DNS server", GH + "pi-hole/docker-pi-hole"),
    _prod(r"technitium", "dns", "Technitium DNS", "DNS server", GH + "TechnitiumSoftware/DnsServer"),
    _prod(r"(^|/)unbound(:|@|$)", "dns", "Unbound", "DNS server", GH + "MatthewVance/unbound-docker"),
    _prod(r"(^|/)coredns(:|@|$)", "dns", "CoreDNS", "DNS server", GH + "coredns/coredns"),
    _prod(r"bind9", "dns", "BIND", "DNS server", GH + "isc-projects/bind9"),
    _prod(r"(^|/)blocky(:|@|$)", "dns", "Blocky", "DNS server", GH + "0xERR0R/blocky"),
    _prod(r"dnsmasq", "dns", "dnsmasq", "DNS server", GH + "jpillora/docker-dnsmasq"),
    _prod(r"pdns-recursor|powerdns", "dns", "PowerDNS", "DNS server", GH + "PowerDNS/pdns"),
    _prod(r"dnscrypt-proxy", "dns", "dnscrypt-proxy", "DNS forwarder", GH + "DNSCrypt/dnscrypt-proxy"),
    # monitoring: it connects to your apps to see if they're up
    _prod(r"uptime-kuma", "monitoring", "Uptime Kuma", "monitoring", GH + "louislam/uptime-kuma"),
    _prod(r"(^|/)gatus(:|@|$)", "monitoring", "Gatus", "monitoring", GH + "TwiN/gatus"),
    _prod(r"beszel", "monitoring", "Beszel", "monitoring", GH + "henrygd/beszel",
          note="Its agent's compose file uses the host's network."),
    _prod(r"netdata", "monitoring", "Netdata", "monitoring", GH + "netdata/netdata"),
    _prod(r"(^|/)prometheus(:|@|$)", "monitoring", "Prometheus", "monitoring", GH + "prometheus/prometheus"),
    _prod(r"node-exporter", "monitoring", "node exporter", "monitoring", GH + "prometheus/node_exporter"),
    _prod(r"(^|/)glances(:|@|$)", "monitoring", "Glances", "monitoring", GH + "nicolargo/glances"),
    _prod(r"zabbix", "monitoring", "Zabbix", "monitoring", GH + "zabbix/zabbix-docker"),
    _prod(r"healthchecks", "monitoring", "Healthchecks", "monitoring", GH + "healthchecks/healthchecks"),
    _prod(r"cadvisor", "monitoring", "cAdvisor", "monitoring", GH + "google/cadvisor"),
]
PRODUCT_BY_NAME = {p["name"]: p for p in PRODUCTS}

# These can be a reverse proxy, a plain web server or the front of one app. pfw reads their settings to tell.
WEB_IMAGES = [  # (image, kind, source)
    (r"(^|/)(nginx|nginx-unprivileged|openresty)(:|@|$)|linuxserver/nginx|bitnami/nginx", "nginx", GH + "nginx/nginx"),
    (r"(^|/)caddy(:|@|$)", "caddy", GH + "caddyserver/caddy"),
    (r"(^|/)httpd(:|@|$)|(^|/)apache2?(:|@|$)", "apache", GH + "docker-library/httpd"),
    (r"lighttpd", "lighttpd", "https://redmine.lighttpd.net/projects/lighttpd/wiki"),
]
WEB_NAME = {"nginx": "nginx", "caddy": "Caddy", "apache": "Apache", "lighttpd": "lighttpd"}
# the official images, whose own settings only serve files (nginx: /usr/share/nginx/html, Caddy: /usr/share/caddy,
# Apache: htdocs): https://hub.docker.com/_/nginx https://hub.docker.com/_/caddy https://hub.docker.com/_/httpd
OFFICIAL_WEB = r"^((docker\.io/)?(library/)?(nginx|caddy|httpd)|(docker\.io/)?nginxinc/nginx-unprivileged)(:|@|$)"
# where each one keeps its settings, inside its container (the official images) and on a Debian server
WEB_CONF_IN_CONTAINER = {"nginx": ("/etc/nginx", "/config/nginx", "/usr/local/openresty/nginx/conf"),
                         "caddy": ("/etc/caddy", "/config/caddy"),  # Caddyfile: /etc/caddy/Caddyfile
                         "apache": ("/usr/local/apache2/conf", "/etc/apache2", "/etc/httpd"),
                         "lighttpd": ("/etc/lighttpd",)}
WEB_CONF_ON_HOST = {"nginx": ("/etc/nginx/nginx.conf", "/etc/nginx/conf.d", "/etc/nginx/sites-enabled"),
                    # https://caddyserver.com/docs/install#debian-ubuntu-raspbian: the package uses this file
                    "caddy": ("/etc/caddy/Caddyfile",),
                    "apache": ("/etc/apache2/sites-enabled", "/etc/apache2/conf-enabled", "/etc/httpd/conf/httpd.conf",
                               "/etc/httpd/conf.d"),
                    "lighttpd": ("/etc/lighttpd/lighttpd.conf", "/etc/lighttpd/conf-enabled")}
KNOWN_SITES = {  # web server sites that are the web UI of something on this server
    # OpenMediaVault's own nginx site: fastcgi to its PHP backend, files from /var/www/openmediavault
    # https://github.com/openmediavault/openmediavault/blob/master/deb/openmediavault/srv/salt/omv/deploy/nginx/files/site-webgui.j2
    "openmediavault-webgui": "OpenMediaVault's web UI",
}
# programs running on the server itself, by the name ss shows (15 characters at most)
PROCESSES = {
    "nginx": "web:nginx", "caddy": "web:caddy", "apache2": "web:apache", "httpd": "web:apache",
    "lighttpd": "web:lighttpd", "traefik": "Traefik", "haproxy": "HAProxy", "envoy": "Envoy", "zoraxy": "Zoraxy",
    "cloudflared": "Cloudflare Tunnel (cloudflared)", "newt": "Newt (Pangolin)", "frpc": "frp client",
    "frps": "frp server", "rathole": "rathole", "ngrok": "ngrok", "zrok": "zrok", "playit": "playit.gg",
    "tailscaled": "Tailscale", "headscale": "Headscale", "netbird": "NetBird", "zerotier-one": "ZeroTier",
    "openvpn": "OpenVPN", "unbound": "Unbound", "named": "BIND", "dnsmasq": "dnsmasq", "pihole-FTL": "Pi-hole",
    "AdGuardHome": "AdGuard Home", "coredns": "CoreDNS", "blocky": "Blocky", "pdns_recursor": "PowerDNS",
    "pdns_server": "PowerDNS", "dnscrypt-proxy": "dnscrypt-proxy", "netdata": "Netdata", "prometheus": "Prometheus",
    "node_exporter": "node exporter", "beszel-agent": "Beszel", "glances": "Glances", "zabbix_agentd": "Zabbix",
    "zabbix_agent2": "Zabbix",
}
# Apps whose own players and phone apps usually connect straight to the server's port, not through a proxy.
DIRECT_CLIENTS = [  # (image, name, who connects directly, source)
    (r"plex", "Plex", "Plex apps on TVs, phones and consoles connect straight to port 32400",
     GH + "plexinc/pms-docker"),
    (r"jellyfin", "Jellyfin", "Jellyfin apps on TVs and phones connect straight to it, and find it on UDP 7359",
     GH + "jellyfin/jellyfin"),
    (r"emby", "Emby", "Emby apps on TVs and phones connect straight to it", GH + "MediaBrowser/Emby.Releases"),
    (r"navidrome", "Navidrome", "music apps (Subsonic apps) connect straight to it", GH + "navidrome/navidrome"),
    (r"audiobookshelf", "Audiobookshelf", "its phone app connects straight to it", GH + "advplyr/audiobookshelf"),
    (r"home-?assistant", "Home Assistant", "its phone app and smart home devices connect straight to it",
     GH + "home-assistant/core"),
    (r"immich", "Immich", "its phone app uploads photos straight to it", GH + "immich-app/immich"),
    (r"nextcloud", "Nextcloud", "desktop and phone sync apps connect straight to it", GH + "nextcloud/docker"),
    (r"vaultwarden|bitwarden", "Vaultwarden", "browser add-ons and phone apps connect straight to it",
     GH + "dani-garcia/vaultwarden"),
    (r"syncthing", "Syncthing", "your other Syncthing devices connect straight to it", GH + "syncthing/syncthing"),
    (r"minecraft|valheim|factorio|terraria|7daystodie|palworld|satisfactory|enshrouded|(^|/)ark", "a game server",
     "players connect straight to it", GH + "itzg/docker-minecraft-server"),
    (r"mosquitto|emqx|(^|/)mqtt", "an MQTT broker", "smart home devices connect straight to it",
     GH + "eclipse-mosquitto/mosquitto"),
    (r"frigate", "Frigate", "cameras and video viewers use its streaming ports directly",
     GH + "blakeblackshear/frigate"),
    (r"komga|kavita|calibre-web", "a book or comic server", "reader apps connect straight to it",
     GH + "gotson/komga"),
    (r"photoprism", "PhotoPrism", "phone apps upload straight to it", GH + "photoprism/photoprism"),
]
# UDP ports used to find servers by broadcast. pfw doesn't see broadcasts, so "nothing used it" means nothing.
DISCOVERY_PORTS = {1900: "SSDP/DLNA discovery", 5353: "mDNS (Bonjour)", 7359: "Jellyfin and Emby discovery",
                   32410: "Plex discovery (GDM)", 32412: "Plex discovery (GDM)", 32413: "Plex discovery (GDM)",
                   32414: "Plex discovery (GDM)", 21027: "Syncthing discovery", 10001: "UniFi discovery"}
# pms-docker README (ports 1900, 32410-32414/udp); Syncthing docs (21027/udp); Jellyfin networking docs (7359/udp)
# "Never expose this container's port to a public network": https://github.com/Tecnativa/docker-socket-proxy
SOCKET_PROXY = r"docker-socket-proxy|socket-proxy|dockerproxy"
DB_IMAGES = (r"(^|/)(postgres|postgis|timescale|mysql|mariadb|mongo|redis|valkey|keydb|elasticsearch|opensearch|"
             r"influxdb|couchdb|memcached|mssql|clickhouse|cassandra|neo4j)")
VPN_NAMES = r"gluetun|wireguard|wg-easy|tailscale|headscale|netbird|zerotier|openvpn"
SEVERITY = OrderedDict([("high", 0), ("medium", 1), ("low", 2), ("info", 3)])
WATCH_DAYS = 30  # no advice that takes access away from a published port before this


def load_services(path=None):
    """role | name | addresses | ports | where   (where: other, host, or container:NAME)"""
    out = []
    for line in read_file(path or SERVICES).splitlines():
        line = line.split("#")[0]
        w = [x.strip() for x in line.split("|")]
        if len(w) < 5 or w[0] not in ROLES:
            continue
        role = w[0]
        if role == "tunnel" and re.search(VPN_NAMES, w[1], re.I):
            role = "vpn"  # 1.3 had one role for both; a VPN doesn't pass requests on to apps
        out.append(dict(role=role, name=w[1], addrs=[a for a in w[2].replace(",", " ").split() if a],
                        ports=[int(p) for p in w[3].replace(",", " ").split() if p.isdigit()],
                        where=w[4].split(":", 1)[0] if w[4] else "other",
                        container=w[4].split(":", 1)[1] if w[4].startswith("container:") else ""))
    return out


def save_services(svcs, path=None):
    o = ["# Things your containers depend on. pfw (Settings, Known services) manages this file.",
         "# role | name | addresses | ports | where",
         "# role: " + ", ".join(ROLES) + ".  where: other (another machine), host (this server, not in a",
         "# container) or container:NAME (this server, in that container)"]
    for x in svcs:
        where = f"container:{x['container']}" if x["where"] == "container" else x["where"]
        o.append(" | ".join([x["role"], x["name"].replace("|", "/"), ", ".join(x["addrs"]),
                             ", ".join(str(p) for p in x["ports"]), where]))
    write_file(path or SERVICES, "\n".join(o) + "\n")


def normalize_containers(data):
    """docker inspect output -> what the checkup needs. Never keeps environment variables or other labels."""
    out = []
    for c in data:
        hc, ns, cfg = c.get("HostConfig") or {}, c.get("NetworkSettings") or {}, c.get("Config") or {}
        labels = cfg.get("Labels") or {}
        ports = []
        for k, binds in (ns.get("Ports") or {}).items():
            cport, _, proto = k.partition("/")
            for b in binds or []:
                if b and str(b.get("HostPort", "")).isdigit():
                    ports.append(dict(cport=int(cport), proto=proto or "tcp", hip=b.get("HostIp", ""),
                                      hport=int(b["HostPort"])))
        mounts = [(m.get("Source", ""), m.get("Destination", "")) for m in c.get("Mounts") or [] if m.get("Source")]
        binds = [b.split(":")[0] for b in hc.get("Binds") or []]
        out.append(dict(
            id=c.get("Id", ""), name=c.get("Name", "?").lstrip("/"), image=cfg.get("Image", ""),
            running=(c.get("State") or {}).get("Running", False), pid=(c.get("State") or {}).get("Pid", 0),
            mode=hc.get("NetworkMode", ""), privileged=bool(hc.get("Privileged")),
            sock=any("docker.sock" in m[0] or "docker.sock" in m[1] for m in mounts) or
            any("docker.sock" in b for b in binds),
            mounts=mounts,
            nets={n: (v or {}).get("IPAddress", "") for n, v in (ns.get("Networks") or {}).items()},
            ports=ports, shares="",
            compose=dict(files=labels.get(COMPOSE_LABELS[0], ""), service=labels.get(COMPOSE_LABELS[1], ""),
                         project=labels.get(COMPOSE_LABELS[2], ""))))
    # network_mode: container:X (Compose: service:X) shares X's network: X's ports and rules are its too
    for c in out:
        if c["mode"].startswith("container:"):
            t = c["mode"].split(":", 1)[1]
            x = next((y for y in out if y["id"] == t or y["id"].startswith(t) or y["name"] == t), None)
            c["shares"] = x["name"] if x else t
    return out


def running_containers():
    rc, out, _ = run("docker", "ps", "-q")
    ids = out.split()
    if rc or not ids:
        return []
    rc, out, _ = run("docker", "inspect", *ids)
    try:
        return [c for c in normalize_containers(json.loads(out or "[]")) if c["running"]]
    except ValueError:
        return []


def host_dns_servers():
    """the DNS servers this server and Docker use, from their own settings"""
    out = []
    for f in ("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"):
        for line in read_file(f).splitlines():
            w = line.split()
            if len(w) >= 2 and w[0] == "nameserver" and not w[1].startswith("127.") and ":" not in w[1]:
                out.append((w[1], f))
        if out:
            break
    try:
        for a in json.loads(read_file("/etc/docker/daemon.json", "{}")).get("dns", []):
            out.append((a, "/etc/docker/daemon.json"))
    except ValueError:
        pass
    seen, res = set(), []
    for a, f in out:
        if a not in seen:
            seen.add(a)
            res.append((a, f))
    return res


def parse_ss(out):
    """ss -Htulnp -> {program: [(address, port, proto)]}"""
    res = {}
    for line in out.splitlines():
        w, m = line.split(), re.search(r'users:\(\("([^"]+)"', line)
        if len(w) < 5 or not m:
            continue
        a, _, port = w[4].rpartition(":")
        if port.isdigit():
            res.setdefault(m[1], []).append((a.strip("[]").split("%")[0], int(port), w[0]))
    return res


def host_processes():
    return parse_ss(run("ss", "-Htulnp")[1])


def ipv6_state(root=""):
    """off, local (link-local or ULA addresses only: your home network can reach them, the internet can't),
    or global. Interfaces of Docker itself don't count."""
    v = read_file(root + "/proc/sys/net/ipv6/conf/all/disable_ipv6").strip()
    if v != "0":  # missing file: the kernel has IPv6 switched off (ipv6.disable=1)
        return dict(state="off", addrs=[], text="switched off")
    found = {"global": [], "local": []}
    for line in read_file(root + "/proc/net/if_inet6").splitlines():
        w = line.split()
        if len(w) < 6 or w[5] == "lo" or w[5].startswith(("docker", "br-", "veth")):
            continue
        try:
            a = ipaddress.IPv6Address(int(w[0], 16))
        except ValueError:
            continue
        g = a.is_global
        found["global" if g else "local"].append(f"{a} ({w[5]})")
    if found["global"]:
        return dict(state="global", addrs=found["global"], text="on, with a global address: " + found["global"][0])
    if found["local"]:
        kind = "link-local" if all(x.startswith("fe80") for x in found["local"]) else "link-local or home-only (ULA)"
        return dict(state="local", addrs=found["local"], text=f"on, {kind} addresses only")
    return dict(state="off", addrs=[], text="on, but no addresses")


def script_features(path=None):
    """what the installed firewall script understands: its commands and the kinds of config lines"""
    text = read_file(path or FW)
    if not text:
        return None
    blocks = re.findall(r'\ncase "\$1" in\n(.*?)\nesac', text, re.S)
    cmds = set()
    for line in (blocks[-1] if blocks else "").splitlines():
        m = re.match(r"\s{0,4}([a-z|]+)\)", line)
        if m:
            cmds |= set(m[1].split("|"))
    kinds = set(re.findall(r'\[ "\$kind" = (\w+) \]', text))
    m = re.search(r"^VERSION=(\S+)", text, re.M)
    return dict(commands=cmds, kinds=kinds, version=m[1] if m else "?")


