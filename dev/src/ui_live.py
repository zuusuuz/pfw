# ================================================================ App: the Live and Flagged views
class LiveView:
    """The Live and Flagged views, and the connection-details panel. Mixed into App (ui_app.py)."""

    # ---- Live view
    def live_visible(self):
        f = self.live_filter
        out = []
        for e in self.live_rows:
            a, c = e.get("a"), e.get("c")
            if self.hide_noise and c in ("noise", "late"):
                continue
            if f == 1 and a not in ("block", "watch", "late"):
                continue
            if f == 2 and a not in ("allow", "net", "dns"):
                continue
            if f == 3 and c != "flag":
                continue
            out.append(e)
        return out

    def draw_live(self, y, x, h, w):
        rows = self.live_visible()
        st = []
        if not self.logger_ok:
            st.append(("The logger isn't running, so nothing new will show. Check: systemctl status pfw-logger",
                       A["red"] | A["bold"]))
        if self.live_paused:
            st.append((f"Paused. {len(self.live_held)} new lines waiting. Press space to resume.", A["pending"]))
        for i, (t, a) in enumerate(st):
            put(self.scr, y + i, x, t, a, w)
        y, h = y + len(st), h - len(st)
        ww = max(10, w - 10 - 13 - 16 - 23 - 6)
        hdr = f"{'TIME':<10}{'ACTION':<13}{'APP':<16}{'WANTED':<23}{'WHAT THAT IS':<{ww}}{'COUNT':>6}"

        def render(e, w):
            label, col = ACTION.get(e.get("a"), (e.get("a", "?"), "dim"))
            attr = A[col] if col != "dim" else A["dim"]
            if e.get("c") == "noise":
                attr, label = A["dim"], label.lower()
            elif e.get("c") == "test":
                attr, label = A["dim"], "TEST " + label.split()[-1].lower()
            dest = f"{e.get('dst')}:{e.get('port')}/{e.get('p')}" if e.get("port") else e.get("dst", "")
            what = self.cls.what(e.get("dst", ""), e.get("p"), e.get("port"))
            if e.get("a") == "allow" and e.get("r"):
                rr = self.conf.allows[e["r"] - 1] if e["r"] <= len(self.conf.allows) else None
                what = (rr["note"] if rr and rr["note"] else what) or f"allow rule {e['r']}"
            flag = e.get("hi") and e.get("c") == "flag"
            return [(fmt_time(e.get("t"), True).ljust(10), A["dim"]), (label.ljust(13), attr | A["bold"]),
                    (str(e.get("app"))[:15].ljust(16), 0), (dest[:22].ljust(23), A["red"] | A["bold"] if flag else 0),
                    (what[:ww - 1].ljust(ww), 0), (str(e.get("n", 1)).rjust(6), A["dim"])]

        empty = ("Nothing yet. New connections that are blocked, or allowed by a rule, show up here as they "
                 "happen. Background noise (devices looking for each other) is hidden: press h to show it.")
        self.draw_list(y, x, h, w, rows, self.lists[1], render, hdr, empty=empty)

    # ---- Flagged view
    def draw_flagged(self, y, x, h, w):
        if not self.flag_time:
            self.load_flagged()
        s = self.pconf
        where = {"disk": f"on disk in {DISKLOG}", "ram": f"in RAM ({RAMLOG}), until the next reboot",
                 "off": "nowhere (history is off), so only what the firewall itself remembers"}[
            s.get("log_to", "disk") if s.get("log_to") in ("disk", "ram", "off") else "disk"]
        put(self.scr, y, x, f"Things public apps tried to reach at home. History is kept {where}.", A["dim"], w)
        ww = max(10, w - 2 - 14 - 23 - 13 - 13 - 6)
        hdr = f"  {'APP':<14}{'WANTED':<23}{'WHAT THAT IS':<{ww}}{'FIRST':<13}{'LAST':<13}{'TRIES':>6}"

        def render(a, w):
            dest = f"{a['dst']}:{a['port']}/{a['p']}"
            mark = ("!!" if a["hi"] else "  ")
            base = A["dim"] if a["dismissed"] else 0
            return [(mark, A["alarm"] if a["hi"] else 0), (str(a["app"])[:13].ljust(14), base),
                    (dest[:22].ljust(23), (A["red"] | A["bold"]) if a["hi"] else base),
                    ((a["what"] or "?")[:ww - 1].ljust(ww), base),
                    (fmt_time(a["f"], compact=True).ljust(13), A["dim"]),
                    (fmt_time(a["t"], compact=True).ljust(13), base), (str(a["n"]).rjust(6), base)]

        self.draw_list(y + 2, x, h - 2, w, self.flag_rows, self.lists[2], render, hdr,
                       empty="Nothing flagged. That's good news.")

    # ---------------------------------------------------------- live and flagged
    def toggle_pause(self):
        self.live_paused = not self.live_paused
        if not self.live_paused:
            for e in self.live_held:
                self.live_rows.appendleft(e)
            self.live_held = []

    def cycle_filter(self):
        self.live_filter = (self.live_filter + 1) % 4

    def toggle_noise(self):
        self.hide_noise = not self.hide_noise

    def clear_live(self):
        self.live_rows.clear()
        self.live_held = []

    def allow_event(self, app, dst, port, proto):
        if not self.conf.app(app):
            message(self, "Not an app", f"{app} isn't in your app list.")
            return
        self.add_allow(dict(app=app, addr=dst, port=str(port or "any"), proto=proto if proto in ("tcp", "udp") else "any",
                            note=self.cls.what(dst, proto, port)))

    def service_name(self, port, proto):
        try:
            return socket.getservbyport(int(port), proto if proto in ("tcp", "udp") else "tcp")
        except (OSError, ValueError, OverflowError):
            return ""

    def container_at(self, ip):
        for n in (self.nets or {}).values():
            for c, cip in n.get("ips", {}).items():
                if cip == ip:
                    return c
        return ""

    def details(self, e, from_flagged=False):
        """a panel explaining one connection, with what you can do about it"""
        a, app, dst, port, proto = e.get("a"), e.get("app"), e.get("dst", ""), e.get("port"), e.get("p", "")
        rule = None
        if a == "allow" and e.get("r") and e["r"] <= len(self.conf.allows):
            rule = self.conf.allows[e["r"] - 1]
        what = self.cls.what(dst, proto, port)
        svc = self.service_name(port, proto) if port else ""
        appmode = self.conf.app(app)
        result, why, rattr = {
            "allow": ("ALLOWED by one of your allow rules", "An allow rule lets this app reach this address "
                      "and port, so the connection went through.", A["green"]),
            "net": ("ALLOWED: internet", "Public apps may always reach the internet. Nothing at home was involved.",
                    A["blue"]),
            "dns": ("ALLOWED: DNS lookup", "Public apps may always look up names (port 53) on your home network.",
                    A["blue"]),
            "block": ("BLOCKED", "Nothing allows this app to reach that address and port, so it was refused.",
                      A["red"] | A["bold"]),
            "watch": ("WOULD BE BLOCKED (let through)", "Nothing allows this, but the app"
                      + (" is" if appmode and appmode["mode"] == "watch" else "s are")
                      + " in watch mode, so it was written down and let through. In block mode it would be "
                      "refused.", A["yellow"] | A["bold"]),
            "late": ("BLOCKED: late reply", "A packet for a connection that had already closed. It's harmless "
                     "and there's nothing to allow.", A["dim"]),
        }.get(a, (a or "?", "", 0))
        if e.get("c") == "noise":
            why += " It's background noise: the app looking for devices on the network, which is normal."
        src_c = self.container_at(e.get("src", ""))
        net = (self.nets or {}).get(app, {})
        rows = [("Result", result, rattr), ("Why", why, 0)]
        if from_flagged:
            rows.append(("Seen", f"{e.get('n', 1)} times, first {fmt_time(e.get('f'))}, last {fmt_time(e.get('t'))}",
                         0))
        else:
            same = [x for x in self.live_rows if (x.get("a"), x.get("app"), x.get("dst"), x.get("p"), x.get("port"))
                    == (a, app, dst, proto, port)]
            n = sum(x.get("n", 1) for x in same) or e.get("n", 1)
            first = min((x.get("f", x.get("t")) for x in same), default=e.get("t"))
            last = max((x.get("t") for x in same), default=e.get("t"))
            rows.append(("Seen", f"{n} times in the live list, first {fmt_time(first, True)}, last "
                                 f"{fmt_time(last, True)}", 0))
        rows += [("", "", 0),
                 ("App", f"{app}" + (f"  (mode: {appmode['mode']})" if appmode else "  (not in your app list)"), 0),
                 ("Containers", ", ".join(net.get("containers", [])) or "?", A["dim"])]
        if e.get("src"):
            rows.append(("From", e["src"] + (f"  ({src_c})" if src_c else ""), 0))
        rows += [("To", dst + (f"  ({what})" if what else ""), A["red"] | A["bold"] if self.cls.high(dst)
                  and a in ("block", "watch") else 0)]
        if port:
            rows.append(("Port", f"{port}/{proto}" + (f"  (usually {svc})" if svc else ""), 0))
        elif proto:
            rows.append(("Protocol", proto, 0))
        if rule:
            hits = self.st.get("allow_hits", {}).get(e["r"])
            rows.append(("Rule", f"allow {rule['app']} {rule['addr']} port {rule['port']}/{rule['proto']}"
                                 + (f"  # {rule['note']}" if rule["note"] else ""), A["green"]))
            rows.append(("", f"used {hits} times since the rules were last loaded" if hits is not None else "", A["dim"]))
        if a in ("block", "watch"):
            if self.cls.is_sensitive(dst):
                rows.append(("Warning", "This address is on your sensitive list. Think twice before allowing it.",
                             A["red"] | A["bold"]))
            elif e.get("c") == "flag":
                rows.append(("Flagged", "Yes, it's in the Flagged list" + (" with !!" if self.cls.high(dst) else ""),
                             A["yellow"]))
        kw = 12
        fields = []
        for k, v, attr in rows:
            fields.append(Field("label", value=f"{k:<{kw}}{v}" if k or v else "", attr=attr))
        # line up wrapped text under the value, not under the key
        for f in fields:
            parts = wrap(f.text[kw:], 72 - kw) if len(f.text) > kw else [f.text]
            f.text = "\n".join((f.text[:kw] if i == 0 else " " * kw) + p for i, p in enumerate(parts))
        fields.append(Field("label", value=""))
        if a in ("block", "watch") and appmode:
            fields.append(Field("button", "Allow this", "allow"))
        if rule:
            fields.append(Field("button", "Edit the rule", "edit"))
        fields.append(Field("button", "Close", "cancel"))
        d = Dialog("Connection details", fields, width=80)
        d.focus = len(fields) - 1
        r = d.run(self)
        if r == "allow":
            self.allow_event(app, dst, port, proto)
        elif r == "edit":
            self.edit_allow(e["r"])

    def live_selected(self):
        rows = self.live_visible()
        return rows[min(self.lists[1].sel, len(rows) - 1)] if rows else None

    def details_from_live(self):
        e = self.live_selected()
        if e:
            self.details(e)

    def allow_from_live(self):
        e = self.live_selected()
        if not e:
            return
        if e.get("a") == "late":
            message(self, "Nothing to allow", "That was a late reply to a connection that had already closed. "
                    "It's harmless.")
            return
        if e.get("a") not in ("block", "watch"):
            message(self, "Connection was allowed", "This connection was already allowed, so there's nothing to "
                    "add. Press Enter on it to see why.")
            return
        self.allow_event(e.get("app"), e.get("dst"), e.get("port"), e.get("p"))

    def details_from_flagged(self):
        if self.flag_rows:
            self.details(self.flag_rows[min(self.lists[2].sel, len(self.flag_rows) - 1)], from_flagged=True)

    def allow_from_flagged(self):
        if self.flag_rows:
            a = self.flag_rows[min(self.lists[2].sel, len(self.flag_rows) - 1)]
            self.allow_event(a["app"], a["dst"], a["port"], a["p"])

    def dismiss(self):
        if not self.flag_rows:
            return
        a = self.flag_rows[min(self.lists[2].sel, len(self.flag_rows) - 1)]
        d = load_dismissed()
        if a["dismissed"]:
            d.pop(a["key"], None)
        else:
            d[a["key"]] = a["t"]
        save_dismissed(d)
        self.load_flagged()
        self.flash("Dismissed. It comes back if it happens again." if not a["dismissed"] else "Brought back.")

    def toggle_dismissed(self):
        self.show_dismissed = not self.show_dismissed
        self.load_flagged()

    def clear_flagged(self):
        if confirm(self, "Clear all history?", "This empties the flagged list, the history files and the "
                   "firewall's own list. It can't be undone.", yes="Clear it", attr=A["red"]):
            clear_history()
            self.live_rows.clear()
            self.reload()
            self.load_flagged()
            self.flash("History cleared.")


