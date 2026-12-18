# pfw

**A terminal app that keeps your internet-facing Docker apps away from your home network, and from each other.**

> [!NOTE]
> This project, including this README, was written with Claude Opus 5.5.

Docker containers can reach a lot more than you'd think. An app you expose to the internet (a media server, a request page, a photo share) can, by default, connect to your router, your NAS, other containers' published ports and every other device at home. If someone breaks into that one app, everything it can reach is next.

**pfw** closes those paths, and lets you see and manage everything from one terminal window:

```mermaid
flowchart LR
    app["Public app<br/>(on its own Docker network)"]
    app -->|allowed| inet(["Internet"])
    app -->|allowed| dns(["DNS lookups"])
    app -->|allowed| same(["Containers on<br/>the same network"])
    app -->|"allowed, only if you<br/>add an allow rule"| rule(["A specific address<br/>and port at home"])
    app -. blocked .-x home(["Everything else at home:<br/>router, NAS, admin pages,<br/>this server's other ports,<br/>other apps' published ports"])
```

- You choose which Docker networks are **public apps**. Each one can still reach the internet, other containers on its own network, and DNS. Everything else on your home network is blocked unless you add an **allow rule** for it.
- **Live** shows what's being blocked and allowed as it happens. **Flagged** keeps the attempts worth a closer look.
- **Test** proves it works by making real connections from inside your containers.
- **Checkup** finds weak spots in your Docker setup, such as public and private apps sharing a network or a database port that's published, and tells you exactly what to change.
- Every change undoes itself after 60 seconds unless you keep it, so you can't lock yourself out.

![The Apps tab: each public app with the addresses it may reach](docs/screenshots/apps.png)

<sub>Screenshots are from a real server. Addresses, paths and device names are blurred.</sub>

Under the hood it's a small nftables firewall (a script called `public-firewall`, which pfw installs and manages for you) plus a background logger. pfw itself is a single Python 3 file with no dependencies. It's made for Debian and OpenMediaVault, and should work on any Debian-based server running Docker.

```mermaid
flowchart TB
    you(["You"]) --> pfw["pfw<br/>(terminal app)"]
    pfw -->|writes| conf[("/etc/public-firewall.conf")]
    pfw -->|runs| script["public-firewall<br/>(script)"]
    script -->|reads| conf
    script -->|loads rules into| nft["nftables<br/>(Linux kernel)"]
    nft -->|events| logger["pfw-logger<br/>(background service)"]
    logger -->|history| logs[("/var/log/pfw<br/>or /run/pfw")]
    logs --> pfw
    timer["systemd timer<br/>(every 5 minutes)"] -->|follows Docker changes| script
```

## Contents

- [Install](#install) and [first steps](#first-steps)
- [The screen](#the-screen) and [keys](#keys)
- [Each app has its own mode](#each-app-has-its-own-mode) · [The 60 second safety net](#the-60-second-safety-net)
- [Connection details](#connection-details) · [Test: prove it works](#test-prove-it-works) · [Checkup: find network problems](#checkup-find-network-problems)
- [Known services](#known-services) · [DNS for public apps](#dns-for-public-apps) · [Sensitive addresses](#sensitive-addresses-what-to-put-there)
- [What to type in the boxes](#what-to-type-in-the-boxes) · [Logging](#logging) · [Files it creates](#files-it-creates)
- [The firewall script](#the-firewall-script) · [Limits](#limits) · [Development](#development)

## Install

1. Download it to your home folder, on the server:
   ```bash
   cd ~
   git clone https://github.com/zuusuuz/pfw.git
   cd pfw
   ```
2. Start it as root:
   ```bash
   sudo python3 pfw
   ```
3. The first screen checks your system and lists **every change** before it makes any. Fill in the two boxes (below), then choose **Install**.

| Box | What to type | Example |
|---|---|---|
| **Home network** | Filled in for you. Your home range: the network address, a slash and the size. For several, put commas between them | `192.168.1.0/24` or `192.168.1.0/24, 10.10.0.0/16` |
| **Sensitive addresses** | Optional. Machines that would give an app a way further in ([see below](#sensitive-addresses-what-to-put-there)). **IP addresses only**: no `https://`, no names, no `:port` (every port on that machine is covered). For several, put commas between them | `192.168.1.10` or `192.168.1.10, 192.168.1.1, 192.168.1.5` |

4. Optional: tell pfw what your containers depend on (reverse proxy, tunnel, DNS servers and so on). It suggests what it can find, and you check each one. See [Known services](#known-services).

pfw installs itself as `/usr/local/sbin/pfw`, so from then on just run `sudo pfw` from anywhere. You only need the cloned folder again to update.

**What you need:** a Debian-based server with Docker, systemd and Python 3 (tested on 3.11 and 3.13). pfw also uses `nft` (nftables), `ip` (iproute2) and `nsenter` (util-linux, only for the Test tab). The first screen tells you if any are missing and the `apt install` line to fix it.

### First steps

pfw starts in **WATCH** mode with no apps, so nothing is blocked yet. From there:

```mermaid
flowchart LR
    A["1. Add an app<br/>Apps tab, press a"] --> B["2. Watch it<br/>Live and Flagged show<br/>what it tries to reach"]
    B --> C["3. Allow what it needs<br/>press a on a line<br/>in Live or Flagged"]
    C --> D["4. Block<br/>press b"]
    D --> E["5. Prove it<br/>Test tab, press t"]
    E -.->|something missing?| C
```

1. On the **Apps** tab, press `a` and pick a container that faces the internet. pfw finds its Docker networks for you.
2. Leave it in watch mode for a while. **Live** and **Flagged** show what it tries to reach at home.
3. Add allow rules for what it really needs: press `a` on a line in Live or Flagged.
4. Press `b` to block.
5. Run the **Test** tab to prove it works.

### Updating

```bash
cd ~/pfw
git pull
sudo python3 pfw
```

pfw sees that the installed copy is older and offers **Update** (or **Upgrade**, when the firewall script changed too). Your apps, rules, settings and mode are kept, and the old pfw is saved as `/var/lib/pfw/pfw-<version>.bak`.

**To go back to the version you had**, run the saved copy and choose **Update** again. The number in the name is the version you had, for example:

```bash
sudo python3 /var/lib/pfw/pfw-1.4.1.bak
```

**If an older public-firewall script is already installed**, the first screen offers **Upgrade** (it keeps your apps, rules and mode, and saves a copy of the old script and config in `/var/lib/pfw/`) or **Uninstall it**.

## The screen

```
┌─ pfw · public firewall ────────────────────────────────────┐┌─ Controls ──────────┐
│  1 Apps  2 Live  3 Flagged  4 Test  5 Checkup  6 Settings  ││  █▀▀▄ █   ▄▀▀▄ ...  │  <- mode in big letters
│────────────────────────────────────────────────────────────││      blocking       │
│ APP              MODE   CONTAINERS              BLOCKED    ││  Keep this change?  │  <- only after a change
│ ▸ seerr          block  seerr                        12    ││  Undoing in 42s     │
│     └ may reach 192.168.1.10 port 7878/tcp  Radarr         ││ Actions             │
│ ▸ plex           watch  plex                               ││   a  Add app        │
│── Details ─────────────────────────────────────────────────││   n  Add allow rule │
│ Network seerr · bridge br-1a2b... · containers ...         ││   ...               │
└────────────────────────────────────────────────────────────┘└─────────────────────┘
```

| Tab | What it shows |
|---|---|
| **1 Apps** | Your public apps, each with the addresses it may reach. The bottom box shows the details and warnings for the selected line |
| **2 Live** | What is being blocked and allowed right now. Noise is hidden until you press `h` |
| **3 Flagged** | Everything worth a look, kept in history. `!!` at the top means the app tried to reach the server itself, the router or a sensitive address |
| **4 Test** | Proves the firewall works by making real connections from inside your apps (below) |
| **5 Checkup** | Read only. Finds network problems in your Docker setup and says exactly what to change (below) |
| **6 Settings** | Home network, DNS for public apps, reverse proxy, known services, IPv6 warnings, logging, history size, the test's internet address, address names, Markdown export, uninstall |

<details>
<summary>Screenshots of the other tabs</summary>

**2 Live**, what's being blocked and allowed right now:

![The Live tab](docs/screenshots/live.png)

**3 Flagged**, with nothing worth a look:

![The Flagged tab](docs/screenshots/flagged.png)

**6 Settings**:

![The Settings tab](docs/screenshots/settings.png)

</details>

## Keys

| Key | Does |
|---|---|
| `Tab` / `Shift+Tab` | Move between the main box, the side panel and the tabs |
| `↑ ↓ PgUp PgDn` | Choose a line. `Enter` opens it |
| `1 2 3 4 5 6` | Switch tabs |
| `w` `b` `o` | Watch, Block, Off (Off asks first) |
| `y` / `u` | Keep / undo the last change |
| `a` `n` `e` `m` `d` | Apps tab: add app, add allow rule, edit, cycle block/watch/paused, remove |
| `Enter` on Live or Flagged | Connection details (below) |
| `a` on Live or Flagged | Turn that line into an allow rule |
| `x` on Flagged | Dismiss it. It comes back if it happens again |
| `Enter` `v` `x` `s` `r` `k` on Checkup | All the details, switch view (findings, published ports, DNS), acknowledge, show acknowledged, check again, known services |
| `t` on Test | Run the test. `t` or `Esc` again cancels it. `f` hides or shows the checks that passed |
| `?` | Help. `q` quits |

**Text boxes** work like a normal editor: `← →`, `Home` `End`, `Ctrl+← →` by word, `Backspace` and `Delete` anywhere in the text, `Ctrl+W` deletes a word, `Ctrl+U` / `Ctrl+K` delete to the start or end.

## Each app has its own mode

| Mode | Means |
|---|---|
| **block** | Its rules are enforced |
| **watch** | Writes down what it would block and lets it through. New apps start here |
| **paused** | Stays in the list but isn't checked |

The big word in the side panel is the mode of the whole firewall, and it wins over each app's own mode. In **WATCH**, every app only watches, whatever its own mode says. In **OFF**, nothing is checked.

## The 60 second safety net

Every change undoes itself after 60 seconds unless you press `y` to keep it. The undo runs as its own systemd timer, so it still happens if pfw crashes or your SSH connection drops. From a shell, use `pfw keep` or `pfw rollback`.

```mermaid
sequenceDiagram
    participant You
    participant pfw
    participant Timer as systemd timer
    You->>pfw: make a change (say, press b)
    pfw->>Timer: save the old rules, start a 60 s countdown
    pfw->>You: "Keep this change? Undoing in 60s"
    alt you press y (or run pfw keep)
        pfw->>Timer: cancel the countdown, keep the change
    else you press u (or run pfw rollback)
        pfw->>pfw: put the old rules back now
    else you do nothing, pfw crashes, or SSH drops
        Timer->>Timer: 60 s pass, put the old rules back
    end
```

## Connection details

Press `Enter` on any line in Live or Flagged:

```
┌─ Connection details ──────────────────────────────────────────┐
│ Result      ALLOWED by one of your allow rules                │
│ Why         An allow rule lets this app reach this address    │
│             and port, so the connection went through.         │
│ Seen        2 times in the live list, first 14:43, last 14:44 │
│                                                               │
│ App         plex  (mode: block)                               │
│ Containers  plex                                              │
│ From        172.18.0.4  (plex)                                │
│ To          192.168.1.120  (HDHomeRun)                        │
│ Port        5004/udp                                          │
│ Rule        allow plex 192.168.1.120 port any/any # HDHomeRun │
│             used 41 times since the rules were last loaded    │
│                                   [ Edit the rule ] [ Close ] │
└───────────────────────────────────────────────────────────────┘
```

| Result | Means | Button |
|---|---|---|
| ALLOWED by one of your allow rules | Shows the rule and how often it's used | Edit the rule |
| ALLOWED: internet / DNS lookup | Always allowed for public apps | |
| BLOCKED | Nothing allows it. Says if it's flagged or a sensitive address | Allow this |
| WOULD BE BLOCKED (let through) | The app or firewall is in watch mode | Allow this |
| BLOCKED: late reply | A packet for a connection that had already closed. Harmless | |

The port line also names the usual service, such as `443/tcp (usually https)`.

## Test: prove it works

The **4 Test** tab (or `pfw test` in a shell) doesn't read the rules. It connects from inside every container on every public app network, the way an attacker in that container would, and sees what gets through.

```mermaid
flowchart LR
    srv["This server<br/>first checks that<br/>each target answers"] -->|"nsenter into each<br/>container's network"| c["Container in a<br/>public app network"]
    c -->|should connect| i(["Internet<br/>(1.1.1.1:443)"])
    c -->|should connect| a(["Each address and<br/>port it's allowed"])
    c -. should be blocked .-x s(["Sensitive addresses"])
    c -. should be blocked .-x o(["This server's<br/>other ports"])
```

It also checks whether any container is on a Docker network that pfw doesn't cover.

| It checks | How |
|---|---|
| The internet works | Connects to the **Internet test address** in Settings (`1.1.1.1:443` to start) |
| Sensitive addresses are blocked | They have no port, so pfw first finds one that answers from this server (443, 80, 22, 8080 and other common ones), then tries it from the container |
| This server's own ports are blocked | Every port this server listens on or publishes, except the ones that app is allowed and 53 |
| Every allow rule works | Connects to each allowed address and port. For a range or `any`, one port that answers |
| No back doors | Lists any container that is also on a Docker network that isn't in pfw, or is paused |

The rules it follows:
- **Nothing is installed in your containers.** It uses this server's own `nsenter` and Python. It only connects and closes; nothing is sent.
- **Everything comes from your config.** Apps, networks, rules and sensitive addresses. No fixed lists.
- **A target that doesn't answer from this server is NOT TESTED, never OK.** A blocked connection to a machine that's switched off proves nothing.
- **Port 53 is never used**, because DNS is allowed on purpose.
- **The test's own attempts don't fill up Flagged.** They show in Live as `TEST block` / `TEST allow`, and are left out of Flagged. A real attempt made while the test runs still shows.

What it looks like after a run:

![The Test tab: ALL GOOD in block mode](docs/screenshots/test-all-good.png)

In **watch** mode the same test reports PROBLEMS on purpose, because the apps really can reach your home network. That's how you know the test itself works:

![The Test tab: PROBLEMS in watch mode](docs/screenshots/test-watch.png)

| Result | Means | `pfw test` exit code |
|---|---|---|
| **ALL GOOD** | Every check ran and passed | `0` |
| **PROBLEMS** | Something got through that shouldn't, something allowed didn't work, or a container has a way around pfw. Each one says what to do | `1` |
| **NOT FULLY TESTED** | No problems, but some checks couldn't run (a target didn't answer, a container was stopped, a UDP rule or a range). Each one says why | `2` |

From a shell: `pfw test` prints the same thing, and `pfw test -v` lists every check that passed. `Ctrl+C` cancels after the current container (exit code `130`); a cancelled test keeps the last full result. A script can use the exit code, for example `pfw test >/dev/null || echo "firewall test failed"`.

## Checkup: find network problems

The **5 Checkup** tab (or `pfw checkup` in a shell) looks at the running containers (`docker inspect`), the firewall, and who has been using the published ports, and lists what's worth changing. It's read only: it never edits compose files, and never shows environment variables, secrets, or labels other than Compose's own (which file, which service).

![The Checkup tab: findings, most serious first, with details below](docs/screenshots/checkup.png)

Every finding has its own sections: **what** it is, **why it matters**, **what to do** (the exact change, and which compose file and service to edit), and for a suggested limit, **what this would have blocked**. `Enter` opens all of it on a page you can scroll. `x` acknowledges a finding and hides it (`s` shows the acknowledged ones). `v` switches to the **published ports** view (who used each one, first and last time, with the known service's name next to its address) and the **DNS** view.

![The Checkup published ports view: who has used each published port](docs/screenshots/checkup-ports.png)

| It checks | Details |
|---|---|
| Published database ports | And who uses them, to suggest the right fix |
| Published ports that look unused | Only after 30 days of watching, and it says "looks unused", never "safe to close". Discovery ports (like Plex's and Jellyfin's) are left out: pfw can't see the broadcasts they use |
| Ports reached straight from the internet | Your router forwards them. pfw never suggests a limit that would cut those users off |
| Public and private apps on one network | They reach each other directly, so the firewall can't step in |
| Host-network and macvlan containers | The firewall can't see or limit them at all |
| Public apps that are privileged, or can reach the Docker socket | Someone who breaks in owns the server |
| A Docker socket proxy whose port is published | Anything that reaches it can control Docker |
| Ports published on IPv6 too | Only when IPv6 is on. It says which case it found: switched off (nothing to say), link-local addresses only (low: home devices can still reach them) or a global address. The firewall and limit lines cover IPv4 only |
| Your limit lines | What they blocked in the last 30 days, and lines for ports nothing publishes any more |
| DNS | Which DNS servers public apps really use, and whether they're limited to the listed ones |

### Advice that takes access away from a port is careful

Closing a published port, or limiting who may use it, can cut off something you forgot about: a TV, a phone app, a weekly backup, another container. So:

- **Nothing like that before 30 days of watching.** Until then there's one note, "Port advice: gathering data, N days left", and no change.
- **A suggested limit keeps every source seen using the port** in that time: the proxy, other machines, and containers on this server (their whole Docker network). Apps your allow rules let reach that port keep their network too. pfw lists what it kept, so you can take out what shouldn't be there.
- **What this would have blocked**: each suggestion shows every source seen, and whether it would have been kept, blocked or not affected (this server itself, and connections through docker-proxy, which limit lines don't touch).
- **Apps with their own TV and phone apps** (Plex, Jellyfin, Emby, Navidrome, Audiobookshelf, Home Assistant, Immich, Nextcloud, Vaultwarden, Syncthing, game servers and others) get a warning even if none were seen yet, with your home range to add if you need it.
- **Only commands your installed firewall script has.** If it's too old for `limit` lines, the advice says to update first.

### Where your reverse proxy runs changes the advice

Tell pfw in **Settings, Reverse proxy** (or Known services):

| Reverse proxy (or tunnel agent) | Advice for an app's published port, after 30 days |
|---|---|
| On another machine | It needs the port, so pfw never says to close it. It suggests a limit that keeps the proxy and everything else seen using the port (`limit tcp 8080 192.168.1.10,192.168.1.31`) |
| In a container on this server | If only the proxy used the port, it may not need publishing: give the proxy a separate network with each app. Otherwise, a limit as above |
| On this server, on the host network or not in a container | If only this server used the port: publish it on 127.0.0.1 only (`127.0.0.1:8080:8080`). Otherwise, a limit as above |
| None, or not answered | No proxy advice. While it's not answered, it asks |

A tunnel agent (like cloudflared or Newt) counts as a reverse proxy: pfw works out which of the three it is from where it runs. A VPN (Gluetun, WireGuard, Tailscale) doesn't pass requests on to apps, so it doesn't count. Several proxies at once are fine.

**Who used a port** is written down by the firewall before Docker rewrites the address, so the real source is kept. When the source can't be seen (a connection that came through this server's docker-proxy, or over IPv6), it says "unknown". Each source is written down at most once an hour, and only while the firewall is on.

## Known services

**Settings, Known services** lists what your containers depend on. The first-run setup asks too.

| Field | What to type | Example |
|---|---|---|
| Role | reverse proxy, tunnel, VPN, DNS server, monitoring, other | |
| Name | Any name, shown next to its address | `Reverse proxy` |
| Addresses | IP addresses only. For several, put commas between them | `192.168.1.10` or `192.168.1.10, 192.168.1.11` |
| Ports | The ports it really uses. For several, put commas between them. pfw never assumes a port: DNS isn't always on 53 | `53` or `80, 443` |
| Where | another machine, this server in a container (then the container's name), or this server not in a container | |

**Find suggestions** looks at container images, programs running on the server, the DNS servers the server and Docker use, the DNS servers public apps really sent lookups to, and who uses the published ports. Each suggestion says how sure pfw is (**sure**, **likely** or **unsure**) and opens filled in, for you to check before it's saved. Nothing is assumed.

| What it finds | How |
|---|---|
| Reverse proxies, tunnels, VPNs, DNS servers, monitoring | From the image or program name: Nginx Proxy Manager, NPMplus, Traefik, Caddy, SWAG, nginx-proxy, HAProxy, Zoraxy, Pangolin and Newt, BunkerWeb, Cosmos, cloudflared, frp, Gluetun, WireGuard, Tailscale, AdGuard Home, Pi-hole, Technitium, Unbound, Uptime Kuma, Beszel and more. The source says where each fact comes from |
| nginx, Caddy, Apache, lighttpd | These can be three things, so pfw reads their settings (`nginx -T` on the server, or the files mounted into the container): **reverse proxy** when they pass requests on to other machines, containers or published ports; **web UI front-end** when they only serve a program on this server (like OpenMediaVault's own web UI); **web server** when they only serve files. The last two are shown, but not offered. Settings it can't read: **unsure** |
| A reverse proxy on another machine | pfw can't see it, but one address using the published ports of several apps looks like one: suggested as **unsure** (**likely** when its name says proxy) |
| Your router's DNS | The default gateway listed as a DNS server. DNS servers on the internet, and DNS programs that only answer this server (on 127.0.0.1), are shown but not offered |

**Settings, Reverse proxy** shows what's listed (or **none**, or **not answered**), and can be changed any time: add one, change it, or choose none.

## DNS for public apps

Public apps may always look up names. By default that's port 53 on any address at home. **Settings, DNS for public apps** can tighten it to only the DNS servers in Known services, on their own ports, so nothing else at home answering on port 53 is reachable. Their admin pages stay blocked either way.

```mermaid
stateDiagram-v2
    direction LR
    any: Any home address, port 53 (default)
    watch: Listed servers, watch the rest
    only: Listed servers only
    any --> watch: you list your DNS servers
    watch --> only: a week with no lookups to unlisted servers
```

In the middle step, lookups to other DNS servers still work, but they show in Live as `OTHER DNS` and in Checkup, so you can spot anything you forgot to list. Checkup tells you when a week has passed with nothing new, and you choose when to switch.

The dialog first shows which DNS servers public apps really used in the last 30 days, and warns about any that aren't listed, so names don't break.

## Sensitive addresses: what to put there

Public apps are already blocked from **everything** at home. The sensitive list doesn't block anything extra. It does two things:

- pfw **refuses to allow** these addresses unless you confirm a red warning.
- Any attempt to reach them goes to the **top of Flagged with `!!`**.

DNS lookups (port 53) to any address in your home network always work, sensitive or not, so your apps keep resolving names.

| Machine | Add it? | Why |
|---|---|---|
| Reverse proxy (Nginx Proxy Manager, Traefik, Caddy...) | **Yes** | It often trusts this server's address, so letting an app reach it can open every private site behind it |
| Router (OPNsense, pfSense...) | **Yes** | pfw already knows it's your router and flags it with `!!`, but on the list a mistaken allow rule gets the loud red warning instead of a small one |
| DNS server (AdGuard Home, Pi-hole) | **Yes** | Its DNS keeps working. What the list guards is its admin page, which can change where every device's traffic goes |
| Proxmox, NAS admin pages, Home Assistant | Your choice | Add anything that controls other machines |

## What to type in the boxes

| Box | Format | Examples |
|---|---|---|
| Any address | IP only, no `https://`, no names, no `:port` | `192.168.1.20` |
| Several addresses | Commas between them | `192.168.1.20, 192.168.1.21` |
| A range | Network address, slash, size | `192.168.1.0/24` |
| Port (allow rules) | One, several with commas, a range with a dash, or `any` | `8096` · `80, 443` · `8000-8100` · `any` |
| Numbers (Settings) | Whole numbers, no units | `5`, not `5MB` |
| Notes and names | Any text without `#` | `Radarr` |
| Choices `‹ value ›` | Press `←` or `→` to change | |
| Tick boxes `[x]` | Press `space` | |

Every box shows its own help right under it, with a gap before the next box. Here is the allow rule dialog:

![Editing an allow rule: each box has its own help and examples under it](docs/screenshots/edit-allow-rule.png)

If something is in the wrong format, pfw says what's wrong and puts the cursor back in that box so you can fix it. `?` has the same list as the table above.

## Logging

A small service, `pfw-logger`, listens to the firewall and keeps history even when pfw is closed. Change it in **6 Settings**:

| Setting | Default | |
|---|---|---|
| Keep history | `disk` | `disk`: `/var/log/pfw`, survives reboots. `ram`: `/run/pfw/history`, no disk writes, gone after a reboot. `off`: none |
| File size | 5 MB | Then a new file starts |
| Old files kept | 3 | So at most about 20 MB |
| Write to disk every | 60 s | History is collected in memory and written in one go. Higher means fewer writes |
| Log allowed connections | `home` | `none`, `home` (what your allow rules let through) or `all` (also internet and DNS, busy) |

Check that it's running with `systemctl status pfw-logger`.

**If the status shows `Exec format error`:** the file picked up something before its first line on the way to the server (an editor or a Windows copy can add an invisible BOM or a blank line before `#!`). Run `sudo python3 pfw` in the folder you cloned and choose **Update**. That installs a cleaned copy and rewrites the service, which now starts pfw through `python3`, so a stray first line no longer matters.

## Files it creates

| Path | What |
|---|---|
| `/usr/local/sbin/pfw` | This program |
| `/usr/local/sbin/public-firewall` | The firewall script (version 5) |
| `/etc/public-firewall.conf` | Your apps, allow rules, names and firewall settings |
| `/etc/pfw.conf` | Logging settings |
| `/etc/pfw-services.conf` | Known services (reverse proxies, tunnels, VPNs, DNS servers, monitoring) |
| `/var/lib/public-firewall/`, `/var/lib/pfw/` | Mode, loaded rules, the undo copy, dismissed items, the last test result, who used each published port, acknowledged findings, the pfw you updated from |
| `/var/log/pfw/` or `/run/pfw/` | History and the live list |
| `public-firewall.service`, `public-firewall-sync.timer`, `pfw-logger.service` | Load the rules at boot, follow Docker changes every 5 minutes, and log |

**Uninstall** (Settings) turns the firewall off and removes all of that. Your three config files are first copied to `/root/pfw-backup-<date>/` unless you tick "delete everything".

## The firewall script

pfw writes everything to `/etc/public-firewall.conf` and loads it with the `public-firewall` script. You never have to touch either, but you can edit the file by hand and run `public-firewall reload`.

| Line | Means |
|---|---|
| `set lan 192.168.1.0/24` | Your home network. For several, put commas between them |
| `app <network> block\|watch\|paused` | A public app: a Docker network, and its mode |
| `allow <network> <address(es)> <port(s)\|range\|any> <tcp\|udp\|any>` | What that app may reach at home. For several addresses or ports, use commas and no spaces (`192.168.1.20,192.168.1.21 80,443`). For a range, use a dash (`8000-8100`) |
| `set dns lan` or `set dns 192.168.1.5:53, 192.168.1.6:5353`, and `set dns-mode watch\|block` | DNS for public apps: port 53 anywhere at home, or only the listed servers on their own ports |
| `limit <tcp\|udp> <port> <address(es)>` | Only those addresses may use a port Docker publishes. Everything else is refused (shown in Live as LIMITED) |
| `set log-allowed none\|home\|all` | What the logger writes down besides blocks |
| `name <address> <text>` | A friendly name for an address in the lists |

| Command | Does |
|---|---|
| `public-firewall watch`, `block`, `off` | Change the mode |
| `public-firewall reload` | Load the config again |
| `public-firewall check` | Check the config without loading it |
| `public-firewall status` | What it blocked, from a plain shell |

## Limits

- IPv4 only. Docker over IPv6, Docker's own nftables mode, rootless Docker and Podman aren't covered. Checkup says whether IPv6 is on, and points out ports Docker also publishes on IPv6.
- Containers on the host's network (`network_mode: host`) or with their own address (macvlan, ipvlan) can't be covered by a Docker-network firewall. Checkup lists them.
- Live shows each connection's original address, from before Docker's port forwarding rewrote it. The kernel normally passes that along. If yours doesn't, pfw works it out from Docker's published ports instead.

## Development

Everything for working on pfw is in `dev/`:

| Path | What |
|---|---|
| `src/` | The source, split into small modules. [dev/README.md](dev/README.md) says which module holds what |
| `build.py` | Joins the modules into the single `pfw` file, in `dist/` |
| `test/test.sh` | The main tests. They build a pretend house out of network namespaces, with pretend containers, so they never touch your real network |
| `test/checkup_test.py` | Runs the Checkup through 25 setups made of fake `docker inspect` output, fake web server settings and fake configs (a proxy in a container, on the host network or on another machine, a tunnel agent, two proxies, nginx as a web server and as a web UI, DNS on an unusual port, no proxy, and more). Each says what the Checkup should report |

There are 283 checks in all, and they pass on Python 3.11 and 3.13. To build and run them (as root):

```bash
cd dev && python3 build.py && cd test && unshare -n bash test.sh
```

## Licence

MIT. See [LICENSE](LICENSE).
