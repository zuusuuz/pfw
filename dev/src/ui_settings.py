# ================================================================ App: the Settings view
class SettingsView:
    """The Settings view and its dialogs. Mixed into App (ui_app.py)."""

    # ---- Settings view
    def settings_rows(self):
        c, s = self.conf.settings, self.pconf
        proxy_val, _ = self.proxy_state()
        ip6 = ipv6_state()
        dns_val = ("any home address" if (c.get("dns", "lan") or "lan") == "lan" else
                   "listed servers (watch the rest)" if c.get("dns-mode", "watch") == "watch" else "listed servers only")
        return [
            ("hdr", "Firewall"),
            ("lan", "Home network", c.get("lan", "(not set!)"),
             "Your home network's address range. Public apps can't reach anything in it, except DNS (port 53) "
             "and what your allow rules let through.\n" + format_text("lan")),
            ("log-allowed", "Log allowed connections", c.get("log-allowed", "home"),
             "Which allowed connections show in Live and the history. none: only blocked ones. home: also what "
             "your allow rules let through. all: also internet and DNS (busy)."),
            ("sensitive", "Sensitive addresses", s.get("sensitive") or "none",
             SENSITIVE_HELP + "\n" + format_text("sensitive")),
            ("names", "Address names", f"{len(self.conf.names)} names",
             "Names shown instead of bare IP addresses, like 192.168.1.5 = AdGuard Home. They don't allow "
             "anything."),
            ("dns", "DNS for public apps", dns_val,
             "Which DNS servers public apps may use. Any home address: port 53 on anything in your home network. "
             "Listed servers: only the DNS servers in Known services, on their own ports (watch the rest first, "
             "then allow nothing else). Admin pages stay blocked either way."),
            ("hdr", "Your setup (for the Checkup tab)"),
            ("proxy", "Reverse proxy", proxy_val,
             "The reverse proxy or tunnel that brings visitors to your apps: on this server, on another machine, "
             "or none. The Checkup tab's advice about published ports depends on it. Press Enter to add one, "
             "change it, or choose none."),
            ("services", "Known services", f"{len(load_services())} listed",
             "What your containers depend on: reverse proxies, tunnels, VPNs, DNS servers, monitoring. Each has "
             "a role, a name, addresses, ports and where it runs."),
            ("ipv6", "IPv6 warnings", ("off" if s.get("ipv6") == "yes" else "on") + f" (this server: {ip6['text']})",
             "on: the Checkup tab points out ports Docker also publishes on IPv6, which the firewall doesn't "
             "cover. off: you use IPv6 on purpose.\nWhat pfw finds on this server: switched off, nothing to warn "
             "about. Link-local addresses only: low (home devices can still reach them). A global address: as "
             "serious as for IPv4."),
            ("hdr", "History"),
            ("log_to", "Keep history", s.get("log_to"), PHELP["log_to"]),
            ("max_mb", "File size (MB)", s.get("max_mb"),
             "A new history file starts when one gets this big.\n" + format_text("max_mb")),
            ("keep", "Old files kept", s.get("keep"),
             "Older files are deleted. At most about size × (old files + 1) is kept, for each of the two "
             "history files.\n" + format_text("keep")),
            ("flush_secs", "Write to disk every (s)", s.get("flush_secs"),
             "History is collected in memory and written out this often. Higher: fewer disk writes, but a crash "
             "or power cut loses up to that much.\n" + format_text("flush_secs")),
            ("live_kb", "Live list size (KB)", s.get("live_kb"),
             "How much the Live tab keeps, in memory only (never written to disk).\n" + format_text("live_kb")),
            ("hdr", "Test"),
            ("test_internet", "Internet test address", s.get("test_internet", "1.1.1.1:443"),
             "What the Test tab connects to, to prove public apps can still reach the internet. pfw checks it "
             "answers from this server first.\n" + format_text("test_internet")),
            ("hdr", "Tools"),
            ("markdown", "Export a status page", "Markdown", "Writes the mode, apps and flagged list as Markdown."),
            ("check", "Check the config", "", "Builds the rules without loading them, to find mistakes."),
            ("uninstall", "Uninstall public-firewall", "", "Turns it off and removes it, keeping a backup of your config."),
        ]

    def draw_settings(self, y, x, h, w):
        rows = self.settings_rows()

        def render(r, w):
            if r[0] == "hdr":
                return [(r[1], A["title"])]
            return [(("  " + r[1]).ljust(30), 0), (str(r[2])[:w - 31], A["bold"])]

        dh = max(6, h - len(rows) - 1)
        self.draw_list(y, x, h - dh, w, rows, self.lists[5], render, can_select=lambda r: r[0] != "hdr")
        hline(self.scr, y + h - dh, x - 1, w + 2, A["cyan"] if self.focus != "side" else 0)
        put(self.scr, y + h - dh, x + 1, " About this setting ", A["title"])
        r = rows[self.lists[5].sel]
        for i, line in enumerate(wrap(r[3] if len(r) > 3 else "", w)[:dh - 1]):
            put(self.scr, y + h - dh + 1 + i, x, line, 0 if line.startswith(("Example", "  ")) else A["dim"], w)

    # ---------------------------------------------------------- settings
    def edit_setting(self):
        rows = self.settings_rows()
        if not rows:
            return
        r = rows[self.lists[5].sel]
        key = r[0]
        if key == "markdown":
            return self.export_markdown()
        if key == "check":
            return self.check_config()
        if key == "uninstall":
            return self.uninstall()
        if key == "names":
            return self.edit_names()
        if key == "services":
            return self.edit_services()
        if key == "dns":
            return self.dns_dialog()
        if key == "proxy":
            return self.reverse_proxy_dialog()
        if key == "ipv6":
            d = Dialog("IPv6 warnings", [
                Field("choice", "IPv6 warnings", "v", "off" if self.pconf.get("ipv6") == "yes" else "on", ["on", "off"],
                      help="Press ← or → to change. Off if you use IPv6 on purpose."),
                Field("label", value=r[3]), Field("button", "Save", "ok"), Field("button", "Cancel", "cancel")], width=80)
            if d.run(self) == "ok":
                self.pconf["ipv6"] = "yes" if d.get("v").value == "off" else "no"
                pconf_save(self.pconf)
                self.chk = None
                self.flash("IPv6 warnings: " + d.get("v").value)
            return
        choices = {"log-allowed": ["none", "home", "all"], "log_to": ["disk", "ram", "off"]}
        if key in choices:
            f = Field("choice", r[1], "v", r[2], choices[key])
        else:
            f = Field("text", r[1], "v", "" if r[2] in ("none", "(not set!)") else r[2],
                      help=format_text(key) if key in FORMATS else "")
        if key in choices:
            f.help = "Press ← or → to change."
        about = r[3].replace("\n" + format_text(key), "") if key in FORMATS else r[3]

        def validate(d):
            v = d.get("v").value
            if key == "lan":
                if not v.strip():
                    return "Enter your home network, like 192.168.1.0/24."
                return addr_list_error(v, private=True)
            if key == "sensitive":
                return addr_list_error(v)
            if key == "test_internet":
                h_, _, p_ = v.strip().rpartition(":")
                try:
                    ok = ipaddress.IPv4Address(h_).is_global and p_.isdigit() and 0 < int(p_) < 65536 and p_ != "53"
                except ValueError:
                    ok = False
                if not ok:
                    return "Use an internet IP address, a colon and a port (not 53). Example: 1.1.1.1:443"
            if key in ("max_mb", "keep", "flush_secs", "live_kb"):
                lo = {"max_mb": 1, "keep": 0, "flush_secs": 1, "live_kb": 16}[key]
                if not v.isdigit() or int(v) < lo:
                    return f"Use a whole number with no units, {lo} or more. Example: {FORMATS[key][1] if isinstance(FORMATS[key][1], str) else FORMATS[key][1][0].split()[0]}"
        d = Dialog(r[1], [Field("label", value=about, attr=A["dim"]), Field("label", value=""), f,
                          Field("button", "Save", "ok"), Field("button", "Cancel", "cancel")],
                   validate=validate, width=84)
        if d.run(self) != "ok":
            return
        v = d.get("v").value
        if key in ("lan", "sensitive"):
            v = ", ".join(v.replace(",", " ").split())
        if key == "test_internet":
            v = v.strip()
        if key in ("lan", "log-allowed"):
            self.conf.settings[key] = v
            self.commit(f"{r[1]} is now {v}", self.conf)
        else:
            self.pconf[key] = v
            pconf_save(self.pconf)
            self.chk = None
            self.reload()
            self.flash(f"{r[1]} is now {v or '(none)'}. The logger picks it up within 30 seconds.")

    def edit_names(self):
        while True:
            rows = [(f"{n['addr']:<18} {n['label']}", i, 0) for i, n in enumerate(self.conf.names)]
            rows.append(("+ Add a name", "add", A["green"]))
            pick = ListDialog("Address names", rows, hint="Enter: edit · Esc: done").run(self)
            if pick is None:
                return
            n = dict(addr="", label="") if pick == "add" else self.conf.names[pick]
            fields = [Field("text", "Address", "addr", n["addr"],
                            help="One IP address: no https://, no names, no :port.\nExample: 192.168.1.5"),
                      Field("text", "Name", "label", n["label"],
                            help="What to show instead of the address. Any text without #.\nExample: AdGuard Home"),
                      Field("button", "Save", "ok")]
            if pick != "add":
                fields.append(Field("button", "Delete", "delete", check=False))
            fields.append(Field("button", "Cancel", "cancel"))

            def validate(d):
                v = d.values()
                e = addr_list_error(v["addr"], single=True, ranges=False) if v["addr"] else \
                    "Enter an IP address, like 192.168.1.5."
                if e:
                    return "Address: " + e
                if not v["label"] or "#" in v["label"]:
                    return "Give it a name (without #)."
            r = Dialog("Address name", fields, validate=validate).run(self)
            if r == "ok":
                n.update(addr=fields[0].value, label=fields[1].value)
                if pick == "add":
                    self.conf.names.append(n)
            elif r == "delete":
                self.conf.names.remove(n)
            else:
                continue
            self.conf.save()
            self.reload()

    def export_markdown(self):
        d = Dialog("Export a status page", [
            Field("label", value="Writes the mode, apps, allow rules and flagged list as a Markdown page. "
                                 "From a script or cron: pfw --markdown /path/page.md", attr=A["dim"]),
            Field("label", value=""),
            Field("text", "Save to", "path", "/root/public-firewall-status.md",
                  help="A full file path on this server, starting with /. The folder must already exist.\n"
                       "Example: /srv/wiki/space/Firewall.md"),
            Field("button", "Save", "ok"), Field("button", "Cancel", "cancel")],
            validate=lambda d: None if d.get("path").value.startswith("/") else "Use a full path, starting with /")
        if d.run(self) == "ok":
            p = d.get("path").value
            try:
                write_file(p, markdown())
                self.flash(f"Saved {p}", A["green"])
            except OSError as e:
                message(self, "Couldn't save", str(e), A["red"])

    def check_config(self):
        rc, out, err = fw("check")
        problems = []
        if self.nets is not None:
            for a in self.conf.apps:
                if a["name"] not in self.nets:
                    problems.append(f"! {a['name']}: Docker has no network with this name.")
        if self.mode != "off" and not self.st["loaded"]:
            problems.append("! The mode is on, but no rules are loaded. Try: public-firewall reload")
        if not self.logger_ok:
            problems.append("! The logger isn't running: systemctl status pfw-logger")
        text = (out + err).strip() + ("\n\n" + "\n".join(problems) if problems else "")
        message(self, "Config looks fine" if rc == 0 and not problems else "Found problems", text,
                A["green"] if rc == 0 and not problems else A["yellow"])


