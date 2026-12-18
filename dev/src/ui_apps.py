# ================================================================ App: the Apps view
class AppsView:
    """The Apps view and everything that changes apps and allow rules. Mixed into App (ui_app.py)."""

    # ---- Apps view
    def apps_rows(self):
        rows, known = [], set()
        for a in self.conf.apps:
            rows.append(("app", a))
            known.add(a["name"])
            for i, r in enumerate(self.conf.allows, 1):
                if r["app"] == a["name"]:
                    rows.append(("allow", r, i))
        for i, r in enumerate(self.conf.allows, 1):
            if r["app"] not in known:
                rows.append(("orphan", r, i))
        return rows

    def app_mode(self, a):
        if self.mode == "off":
            return "off"
        if a["mode"] == "paused":
            return "paused"
        if self.mode == "watch" or a["mode"] == "watch":
            return "watch"
        return "block"

    def app_blocked(self, net):
        br = (self.nets or {}).get(net, {}).get("bridge")
        return sum(n for k, (t, n) in self.st.get("seen", {}).items() if k[0] == br)

    def draw_apps(self, y, x, h, w):
        rows = self.apps_rows()
        dh = 8
        lw = w
        hdr = f"{'APP (Docker network)':<26}{'MODE':<9}{'CONTAINERS':<{max(10, lw - 26 - 9 - 9)}}{'BLOCKED':>9}"

        def render(r, w):
            if r[0] == "app":
                a = r[1]
                m = self.app_mode(a)
                net = (self.nets or {}).get(a["name"])
                conts = ", ".join(net["containers"]) if net else ("missing from Docker!" if self.nets is not None else "?")
                cw = max(10, w - 26 - 9 - 9)
                n = self.app_blocked(a["name"])
                return [((("▸ " if UTF8 else "> ") + a["name"])[:25].ljust(26), A["bold"]),
                        (m.ljust(9), A[MODE_ATTR.get(m, "red")] | A["bold"]),
                        (conts[:cw - 1].ljust(cw), 0 if net else A["red"]),
                        (str(n or "").rjust(9), A["yellow"] if n else 0)]
            rule, idx = r[1], r[2]
            what = rule["note"] or self.cls.what(rule["addr"], rule["proto"], rule["port"])
            hits = self.st.get("allow_hits", {}).get(idx)
            pre = ("    └ " if UTF8 else "    - ") if r[0] == "allow" else f"  ? {rule['app']} "
            dest = f"{rule['addr']}  port {rule['port']}/{rule['proto']}"
            sens = any(self.cls.is_sensitive(x.split("/")[0]) for x in addr_parts(rule["addr"]))
            return [(pre + "may reach ", A["dim"]), (dest.ljust(36), A["red"] | A["bold"] if sens else A["green"]),
                    (what[:max(0, w - len(pre) - 10 - 36 - 12)].ljust(max(0, w - len(pre) - 10 - 36 - 12)), 0),
                    (f"{hits} used".rjust(12) if hits else "", A["dim"])]

        empty = ("No apps yet. Press a to add the first one: pick a container and pfw finds all of its "
                 "Docker networks. New apps start in watch mode, so nothing breaks while you see what they need.")
        self.draw_list(y, x, h - dh, w, rows, self.lists[0], render, hdr, empty=empty)
        hline(self.scr, y + h - dh, x - 1, w + 2, A["cyan"] if self.focus != "side" else 0)
        put(self.scr, y + h - dh, x + 1, " Details ", A["title"])
        if rows:
            self.draw_app_details(y + h - dh + 1, x, dh - 1, w, rows[self.lists[0].sel])

    def draw_app_details(self, y, x, h, w, row):
        lines = []
        if row[0] == "app":
            a = row[1]
            net = (self.nets or {}).get(a["name"])
            m = self.app_mode(a)
            lines.append((f"Network {a['name']}" + (f"  ·  bridge {net['bridge']}  ·  subnet {net['subnet'] or '?'}"
                                                    if net else ""), A["bold"]))
            if a["note"]:
                lines.append((f"Note: {a['note']}", 0))
            lines.append(({"block": "Blocked from your home network, except the addresses listed under it.",
                           "watch": "Watching: anything it tries at home is written down but let through.",
                           "paused": "Paused: kept in the list, but not checked at all.",
                           "off": "The firewall is off, so nothing is checked."}[m], A[MODE_ATTR.get(m, "red")]))
            if net:
                lines.append(("Containers: " + (", ".join(net["containers"]) or "none running"), 0))
                if net["ipv6"]:
                    lines.append(("! This network has IPv6, which public-firewall doesn't cover.", A["yellow"]))
                others = [c for c in self.containers_sharing(a["name"])]
                if others:
                    lines.append(("! These are also on other networks that aren't in the firewall: " + ", ".join(
                        others) + ". That's normal for a reverse proxy; otherwise check it.", A["yellow"]))
            elif self.nets is not None:
                lines.append(("! Docker has no network with this name, so this app isn't protected. "
                              "Edit it if the network was renamed.", A["red"] | A["bold"]))
        else:
            r = row[1]
            what = self.cls.what(r["addr"], r["proto"], r["port"])
            lines.append((f"{r['app']} may reach {r['addr']} on port {r['port']} ({r['proto']})", A["bold"]))
            if what:
                lines.append((f"That is: {what}", 0))
            if r["note"]:
                lines.append((f"Note: {r['note']}", 0))
            hits = self.st.get("allow_hits", {}).get(row[2])
            lines.append((f"Used {hits} times since the rules were last loaded" if hits else "Not used since the rules were last loaded", A["dim"]))
            for lvl, wtxt in self.allow_warnings(r["addr"], r["port"]):
                lines.append((("!! " if lvl == 2 else "! ") + wtxt, A["red"] | A["bold"] if lvl == 2 else A["yellow"]))
            if row[0] == "orphan":
                lines.append(("! There's no app called " + r["app"] + ", so this rule does nothing.", A["yellow"]))
        out = []
        for text, attr in lines:
            out += [(l, attr) for l in wrap(text, w)]
        for i, (text, attr) in enumerate(out[:h]):
            put(self.scr, y + i, x, text, attr, w)

    def containers_sharing(self, netname):
        """containers on this network that are also on networks not in the firewall"""
        if not self.nets or netname not in self.nets:
            return []
        mine = {a["name"] for a in self.conf.apps}
        cmap = containers_of(self.nets)
        return [c for c in self.nets[netname]["containers"]
                if any(n not in mine and self.nets[n]["driver"] == "bridge" for n in cmap.get(c, []))]

    # ---------------------------------------------------------- apps
    def selected_app_row(self):
        rows = self.apps_rows()
        return rows[self.lists[0].sel] if rows else None

    def add_app(self):
        if self.nets is None:
            message(self, "Docker can't be reached", self.nets_err, A["red"])
            return
        mine = {a["name"] for a in self.conf.apps}
        cmap = containers_of(self.nets)
        rows = [("CONTAINERS (pick one to add all of its networks)", None, A["title"])]
        for c in sorted(cmap):
            nets = cmap[c]
            if any(self.nets[n]["driver"] == "host" for n in nets):
                rows.append((f"  {c:<28} host network, can't be covered", None, A["dim"]))
                continue
            done = all(n in mine for n in nets if self.nets[n]["driver"] == "bridge")
            rows.append((f"  {c:<28} {', '.join(nets)}" + ("   (already added)" if done else ""), ("c", c),
                         A["dim"] if done else 0))
        rows.append(("NETWORKS (or pick a network by itself)", None, A["title"]))
        for n in sorted(self.nets):
            d = self.nets[n]
            if d["driver"] != "bridge":
                continue
            rows.append((f"  {n:<28} {len(d['containers'])} containers" + ("   (already added)" if n in mine else ""),
                         ("n", n), A["dim"] if n in mine else 0))
        pick = ListDialog("Add an app: what is public?", rows).run(self)
        if not pick:
            return
        if pick[0] == "c":
            nets = [n for n in cmap[pick[1]] if self.nets[n]["driver"] == "bridge"]
            title = f"Add {pick[1]}"
        else:
            nets, title = [pick[1]], f"Add network {pick[1]}"
        fields = [Field("label", value="Every network the app is on must be added, or it has a way around the "
                                       "firewall. They're all ticked for you.", attr=A["dim"])]
        for n in nets:
            if n in mine:
                fields.append(Field("label", value=f"[x] {n}  (already added)", attr=A["dim"]))
            else:
                fields.append(Field("check", f"{n}  ({', '.join(self.nets[n]['containers'])})", key="net:" + n,
                                    value=True))
        fields += [Field("label", value=""),
                   Field("choice", "Start in", "mode", "watch", ["watch", "block"],
                         help="Press ← or → to change.\nwatch: lets everything through and writes down what would "
                              "be blocked. Safe for a new app.\nblock: enforces it straight away."),
                   Field("text", "Note", "note", pick[1] if pick[0] == "c" else "",
                         help="Optional. Any text to remind you what this is, without #.\n"
                              "Example: Jellyfin for friends"),
                   Field("label", key="warn", value="", attr=A["yellow"]),
                   Field("button", "Add", "ok"), Field("button", "Cancel", "cancel")]

        def change(d):
            chosen = [k[4:] for k, v in d.values().items() if k.startswith("net:") and v]
            warn = []
            for n in chosen:
                others = [c for c in self.nets[n]["containers"] if c != (pick[1] if pick[0] == "c" else None)]
                if others:
                    warn.append(f"! Also on {n}: {', '.join(others)}. They can talk to the public app freely. "
                                f"If any of them is private, move it to its own network first.")
            if d.get("mode").value == "watch":
                warn.append("Watch lets everything through and writes down what would be blocked. "
                            "Switch it to block (key m) once the lists look right.")
            d.get("warn").text = "\n".join(warn)

        def validate(d):
            if not any(v for k, v in d.values().items() if k.startswith("net:")):
                return "Tick at least one network."
        d = Dialog(title, fields, width=80, validate=validate, on_change=change)
        change(d)
        if d.run(self) != "ok":
            return
        v = d.values()
        added = []
        for k, on in v.items():
            if k.startswith("net:") and on:
                self.conf.apps.append(dict(name=k[4:], mode=v["mode"], note=v["note"]))
                added.append(k[4:])
        if self.mode == "off":
            self.conf.save()
            self.reload()
            message(self, "Added", f"Added {', '.join(added)}. The firewall is off: press w to start watching.")
            return
        self.commit(f"Added {', '.join(added)}", self.conf)

    def edit_selected(self):
        row = self.selected_app_row()
        if not row:
            return
        if row[0] == "app":
            self.edit_app(row[1])
        else:
            self.edit_allow(row[2])

    def edit_app(self, a):
        net = (self.nets or {}).get(a["name"])
        info = (f"Bridge {net['bridge']}, subnet {net['subnet'] or '?'}\nContainers: {', '.join(net['containers']) or 'none'}"
                if net else "Docker has no network with this name right now.")
        fields = [Field("label", value=info, attr=A["dim"]), Field("label", value=""),
                  Field("text", "Network", "name", a["name"],
                        help="The exact Docker network name, as 'docker network ls' shows it: letters, numbers, "
                             "_ . and - only. Only change it if the network was renamed.\n"
                             "Example: immich_default"),
                  Field("choice", "Mode", "mode", a["mode"], ["block", "watch", "paused"],
                        help="Press ← or → to change.\nblock: enforce its rules.\n"
                             "watch: only write down what it would block.\npaused: don't check it at all."),
                  Field("text", "Note", "note", a["note"],
                        help="Optional. Any text without #.\nExample: Jellyfin for friends"),
                  Field("button", "Save", "ok"), Field("button", "Cancel", "cancel")]

        def validate(d):
            n = d.get("name").value
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", n):
                return "A Docker network name uses letters, numbers, _ . and -"
            if n != a["name"] and self.conf.app(n):
                return f"{n} is already in the list."
        d = Dialog(f"Edit {a['name']}", fields, validate=validate)
        if d.run(self) != "ok":
            return
        v = d.values()
        if self.nets is not None and v["name"] not in self.nets and not confirm(
                self, "No such network", f"Docker has no network called {v['name']}. Save it anyway?"):
            return
        old = a["name"]
        a.update(name=v["name"], mode=v["mode"], note=v["note"])
        for r in self.conf.allows:
            if r["app"] == old:
                r["app"] = v["name"]
        self.commit(f"Saved {v['name']}", self.conf)

    def cycle_app_mode(self):
        row = self.selected_app_row()
        if not row or row[0] != "app":
            return
        a = row[1]
        a["mode"] = {"block": "watch", "watch": "paused", "paused": "block"}.get(a["mode"], "watch")
        self.commit(f"{a['name']} is now set to {a['mode']}", self.conf)

    def remove_selected(self):
        row = self.selected_app_row()
        if not row:
            return
        if row[0] == "app":
            a = row[1]
            rules = [r for r in self.conf.allows if r["app"] == a["name"]]
            if not confirm(self, f"Remove {a['name']}?",
                           "It will no longer be checked at all" + (f", and its {len(rules)} allow rules go too."
                                                                     if rules else "."), yes="Remove"):
                return
            self.conf.apps.remove(a)
            for r in rules:
                self.conf.allows.remove(r)
            if not self.conf.apps and self.mode != "off":
                message(self, "That was the last app", "With no apps left there is nothing to check, so the "
                        "firewall will be turned off.")
                snapshot()
                self.conf.save()
                fw("off")
                schedule_undo()
                self.reload()
                return
            self.commit(f"Removed {a['name']}", self.conf)
        else:
            r = row[1]
            if not confirm(self, "Remove this allow rule?", f"{r['app']} may reach {r['addr']} port {r['port']}/"
                                                            f"{r['proto']}", yes="Remove"):
                return
            self.conf.allows.remove(r)
            self.commit("Removed the allow rule", self.conf)

    # ---------------------------------------------------------- allow rules
    def allow_warnings(self, addr, port):
        """(level, text): level 2 is serious. addr may hold several addresses, separated by commas"""
        out = []
        for a in addr_parts(addr):
            try:
                net = ipaddress.IPv4Network(a, strict=False)
            except ValueError:
                continue
            if any(net.overlaps(s) for s in self.cls.sensitive):
                out.append((2, f"{a} is on your sensitive list. An app that can reach it may get to everything "
                               "behind it. Only allow this if you're sure."))
            if net.prefixlen < 32:
                out.append((1, f"{a} is a range of {net.num_addresses} addresses, not one device."))
            gw = self.host.get("gateway")
            if gw and ipaddress.IPv4Address(gw) in net:
                out.append((1, f"{a} is your router." if net.prefixlen == 32 else f"{a} includes your router."))
            if port == "any" and any(ipaddress.IPv4Address(h) in net for h in self.host["addrs"]):
                out.append((1, "Every port on this server, including your private apps. Pick the ports you need "
                               "if you can."))
            if not net.is_private:
                out.append((1, f"{a} is an internet address. The internet is already allowed."))
        return out

    def allow_dialog(self, title, r):
        apps = [a["name"] for a in self.conf.apps]
        if r["app"] not in apps:
            apps.append(r["app"])
        here = f" ({self.host['addr']})" if self.host.get("addr") else ""
        addr_help = ("IP addresses only: no https://, no names, no :port. For an app on this server, use "
                     f"this server's address{here}. Single devices are safer than ranges.\n"
                     "Examples:\n  one       192.168.1.20\n  several   192.168.1.20, 192.168.1.21\n"
                     "  range     192.168.1.0/24")
        fields = [Field("choice", "App", "app", r["app"], apps,
                        help="Press ← or → to pick which app this rule is for."),
                  Field("text", "Address", "addr", r["addr"], help=addr_help),
                  Field("text", "Port", "port", r["port"],
                        help="The port on that address.\nExamples:\n  one          8096\n"
                             "  several      80, 443\n  range        8000-8100\n  every port   any"),
                  Field("choice", "Protocol", "proto", r["proto"] if r["proto"] in ("any", "tcp", "udp") else "any",
                        ["any", "tcp", "udp"],
                        help="Press ← or → to change.\ntcp: web pages and most apps.\n"
                             "udp: streaming, voice, discovery.\nany: both."),
                  Field("text", "Note", "note", r["note"],
                        help="Optional. Any text without #.\nExample: Radarr"),
                  Field("label", key="warn", value="", attr=A["yellow"]),
                  Field("button", "Save", "ok"), Field("button", "Cancel", "cancel")]

        def change(d):
            v = d.values()
            what = self.cls.what(v["addr"], v["proto"], v["port"])
            d.get("addr").help = (f"That address is: {what}\n" if what else "") + addr_help
            w = self.allow_warnings(v["addr"], v["port"])
            d.get("warn").text = "\n".join(("!! " if l == 2 else "! ") + t for l, t in w)
            d.get("warn").attr = A["red"] | A["bold"] if any(l == 2 for l, _ in w) else A["yellow"]

        def validate(d):
            v = d.values()
            if not v["addr"]:
                return "Address: enter an IP address, like 192.168.1.20."
            e = addr_list_error(v["addr"])
            if e:
                return "Address: " + e
            if any(ipaddress.IPv4Network(x, strict=False).prefixlen == 0 for x in addr_parts(v["addr"])):
                return "That would allow everything. Use watch mode for the app instead."
            if not port_ok(v["port"].replace(" ", "")):
                return ("Port: use numbers from 1 to 65535. One (8096), several with commas (80, 443), a range "
                        "with a dash (8000-8100), or the word any. No :, no letters.")
            if re.search(r"[#\n]", v["note"]):
                return "The note can't contain #."
        d = Dialog(title, fields, width=84, validate=validate, on_change=change)
        change(d)
        if d.run(self) != "ok":
            return None
        v = d.values()
        if any(l == 2 for l, _ in self.allow_warnings(v["addr"], v["port"])):
            if not confirm(self, "!! Are you sure?", f"{v['addr']} is on your sensitive list. Apps that can reach "
                           "it can often use it to get to everything else at home. Allowing it is usually a mistake.",
                           yes="Allow it anyway", no="Don't allow", attr=A["red"]):
                return None
        nets = [ipaddress.IPv4Network(x, strict=False) for x in addr_parts(v["addr"])]
        v["addr"] = ",".join(str(n.network_address) if n.prefixlen == 32 else str(n) for n in nets)
        v["port"] = v["port"].replace(" ", "")
        return v

    def add_allow(self, prefill=None):
        if not self.conf.apps:
            message(self, "No apps yet", "Add an app first.")
            return
        row = self.selected_app_row()
        app = row[1]["app"] if row and row[0] != "app" else (row[1]["name"] if row else self.conf.apps[0]["name"])
        r = dict(app=app, addr="", port="", proto="tcp", note="")
        if prefill:
            r.update(prefill)
        v = self.allow_dialog("Add an allow rule", r)
        if v:
            self.conf.allows.append(v)
            self.commit(f"{v['app']} may now reach {v['addr']} port {v['port']}", self.conf)

    def edit_allow(self, idx):
        r = self.conf.allows[idx - 1]
        v = self.allow_dialog("Edit the allow rule", dict(r))
        if v:
            r.update(v)
            self.commit("Saved the allow rule", self.conf)


