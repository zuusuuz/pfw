# ================================================================ App: the Checkup view and Known services
class CheckupView:
    """The Checkup view (read only) and the Known services dialogs. Mixed into App (ui_app.py)."""

    # ---- Checkup view (read only)
    def chk_start(self):
        if self.chk_thread:
            return

        def work():
            try:
                self.chk, self.chk_err = run_checkup(), ""
            except Exception as e:  # keep the app alive and say what happened
                self.chk_err = f"The checkup crashed: {type(e).__name__}: {e}"
        self.chk_thread = threading.Thread(target=work, daemon=True)
        self.chk_thread.start()

    def chk_rows(self):
        if not self.chk:
            return []
        if self.chk_view == 1:
            return self.chk["ports"]
        if self.chk_view == 2:
            return self.chk["dns"]
        return [f for f in self.chk["findings"] if self.chk_show_fine or not f["fine"]]

    def chk_cycle(self):
        self.chk_view = (self.chk_view + 1) % 3
        self.lists[4].sel = 0

    def chk_toggle_fine(self):
        self.chk_show_fine = not self.chk_show_fine

    def chk_fine(self):
        rows = self.chk_rows()
        if self.chk_view or not rows:
            return
        f = rows[min(self.lists[4].sel, len(rows) - 1)]
        fine = load_fine()
        if f["id"] in fine:
            del fine[f["id"]]
            f["fine"] = False
            self.flash("No longer acknowledged.")
        else:
            fine[f["id"]] = time.time()
            f["fine"] = True
            self.flash("Acknowledged and hidden. Press s to show acknowledged ones.")
        write_file(CHECKUP_FINE, json.dumps(fine))

    def draw_checkup(self, y, x, h, w):
        if self.chk is None and not self.chk_thread and not self.chk_err:
            self.chk_start()
        if self.chk_err:
            put(self.scr, y, x, self.chk_err, A["red"], w)
            return
        if self.chk is None:
            put(self.scr, y, x, "Looking at Docker and the firewall...", A["cyan"], w)
            return
        c = self.chk
        if not c["watching"]:
            watch = "Not watching published ports right now: the firewall is off or has no apps."
        elif c["since"]:
            d = int(c["days"])
            watch = (f"Watching who uses published ports since {fmt_time(c['since'], compact=True)} ({d} days)." +
                     (f" Ports aren't called unused before {WATCH_DAYS} days." if d < WATCH_DAYS else ""))
        else:
            watch = "Watching who uses published ports from now on."
        fl = [f for f in c["findings"] if not f["fine"]]
        counts = {k: sum(1 for f in fl if f["sev"] == k) for k in SEVERITY}
        summ = " · ".join(f"{n} {k}" for k, n in counts.items() if n) or "nothing found"
        put(self.scr, y, x, f" {['FINDINGS', 'PUBLISHED PORTS', 'DNS'][self.chk_view]} ", A["sel"] | A["bold"])
        put(self.scr, y, x + 20, summ + ("   (checking again...)" if self.chk_thread else ""), A["bold"], w - 20)
        for i, line in enumerate(wrap(watch + " Read only: nothing here changes anything.", w)[:2]):
            put(self.scr, y + 1 + i, x, line, A["dim"], w)
        rows = self.chk_rows()
        dh = max(8, (h - 3) // 2)
        st = self.lists[4]
        if self.chk_view == 0:
            hdr = f"{'':8}FINDING"

            def render(f, w):
                lbl, col = SEV_ATTR[f["sev"]]
                base = A["dim"] if f["fine"] else 0
                return [(("ACK" if f["fine"] else lbl).ljust(8), A["dim"] if f["fine"] else A[col] | A["bold"]
                         if col != "dim" else A["dim"]), (f["title"][:w - 8], base)]
            empty = ("Nothing to point out." + (" Press s to show acknowledged ones." if c["findings"] else ""))
        elif self.chk_view == 1:
            hdr = f"{'PORT':<12}{'CONTAINER':<22}{'USED BY':<{max(10, w - 34)}}"

            def render(p, w):
                who = ", ".join(x["who"] for x in p["srcs"][:3]) + (f" +{len(p['srcs']) - 3}" if len(p["srcs"]) > 3
                                                                   else "")
                return [(f"{p['port']}/{p['proto']}".ljust(12), A["bold"]),
                        (p["container"][:21].ljust(22), A["yellow"] if p["public"] else 0),
                        ((who or "nothing seen yet")[:w - 34], 0 if who else A["dim"])]
            empty = "Docker publishes no ports."
        else:
            hdr = f"{'DNS SERVER':<24}{'NAME':<24}{'LISTED':<9}USED BY PUBLIC APPS"

            def render(d, w):
                return [(f"{d['addr']}:{d['port']}".ljust(24), A["bold"]), ((d["name"] or "?")[:23].ljust(24), 0),
                        (("yes" if d["listed"] else "no").ljust(9), A["green"] if d["listed"] else A["yellow"]),
                        ("yes" if d["used"] else "not seen", 0 if d["used"] else A["dim"])]
            empty = "No DNS servers listed or seen yet."
        self.draw_list(y + 4, x, h - 4 - dh, w, rows, st, render, hdr, empty=empty)
        hline(self.scr, y + h - dh, x - 1, w + 2, A["cyan"] if self.focus != "side" else 0)
        put(self.scr, y + h - dh, x + 1, " Details ", A["title"])
        lines = self.chk_detail_lines(rows[min(st.sel, len(rows) - 1)] if rows else None)
        out = []
        for text, attr in lines:
            out += [(None, attr)] if text is None else [(l, attr) for l in wrap(text, w)]
        cut = len(out) > dh - 1
        for i, (text, attr) in enumerate(out[:dh - 1 - cut]):
            if text is None:
                hline(self.scr, y + h - dh + 1 + i, x, w, A["dim"])
            else:
                put(self.scr, y + h - dh + 1 + i, x, text, attr, w)
        if cut:
            put(self.scr, y + h - 1, x, "... more: press Enter to see all of it", A["cyan"], w)

    def chk_detail_lines(self, r):
        """the details of one Checkup row, as (text, attr); None: a line between two sections"""
        c, L = self.chk, []

        def section(name, text, attr=0):
            L.extend([("", 0), (None, 0), (name.upper(), A["title"])])
            L.extend((part, attr) for part in text.split("\n"))

        if self.chk_view == 2:
            mode = {"lan": "any address in your home network, port 53"}.get(c["dns_set"], c["dns_set"])
            L.append((f"Public apps may use DNS on: {mode}" + ("" if c["dns_set"] == "lan" else
                      f" ({'watching the rest' if c['dns_mode'] == 'watch' else 'nothing else'})"), A["bold"]))
            if r:
                section("This DNS server", f"{r['addr']} port {r['port']}" + (f" ({r['name']})" if r["name"] else "") +
                        "\nListed in Known services: " + ("yes" if r["listed"] else "no") +
                        "\nUsed by public apps in the last 30 days: " + ("yes" if r["used"] else "not seen"))
            section("Change it", "Settings, DNS for public apps. List DNS servers in Settings, Known services, with "
                    "the port they really answer on.", A["dim"])
            return L
        if not r:
            return L
        if self.chk_view == 0:
            lbl, col = SEV_ATTR[r["sev"]]
            L.append((r["title"], A["bold"]))
            L.append((f"How serious: {lbl.lower()}" + (" (acknowledged)" if r["fine"] else ""),
                      A[col] if col != "dim" else A["dim"]))
            if r["where"]:
                L.append((f"Where: {r['where']}", A["dim"]))
            section("What", r["what"])
            section("Why it matters", r["why"], A["dim"])
            section("What to do", r["fix"], A["bright"])
            if r.get("preview"):
                section("What this would have blocked", "\n".join(r["preview"]))
            return L
        L.append((f"{r['container']} publishes {r['port']}/{r['proto']} (container port {r['cport']})" +
                  (f" on {r['hip']}" if r["hip"] not in ("", "0.0.0.0") else "") +
                  (", a public app" if r["public"] else ""), A["bold"]))
        section("Seen using it", "\n".join(f"  {x['who']}: first {fmt_time(x['first'], compact=True)}, last "
                                         f"{fmt_time(x['last'], compact=True)}, {x['n']} times" for x in r["srcs"])
                or "  Nothing seen using it yet.")
        if r["srcs"]:
            L.append(("Each source is written down at most once an hour, so 'times' means separate visits, not "
                      "connections.", A["dim"]))
        return L

    def chk_details(self):
        rows = self.chk_rows()
        if not self.chk or (not rows and self.chk_view != 2):
            return
        r = rows[min(self.lists[4].sel, len(rows) - 1)] if rows else None
        title = r["title"] if self.chk_view == 0 else "Published port" if self.chk_view == 1 else "DNS"
        TextView(title[:70], self.chk_detail_lines(r), width=min(110, self.scr.getmaxyx()[1] - 4)).run(self)

    # ---- Known services
    def service_dialog(self, x, title="Known service"):
        conts = sorted(c["name"] for c in running_containers())
        role_labels = list(ROLES.values())
        where_labels = list(WHERE.values())
        fields = [
            Field("choice", "Role", "role", ROLES.get(x.get("role"), role_labels[0]), role_labels, help=ROLE_HELP),
            Field("text", "Name", "name", x.get("name", ""),
                  help="Any name, shown next to its address in the lists. No | or #.\nExample: Reverse proxy"),
            Field("text", "Addresses", "addrs", ", ".join(x.get("addrs", [])),
                  help="IP addresses only, no names or ports. Several: commas between them. For something on this "
                       f"server, this server's address ({self.host.get('addr') or '?'}).\n"
                       "Examples:\n  one       192.168.1.10\n  several   192.168.1.10, 192.168.1.11"),
            Field("text", "Ports", "ports", ", ".join(str(p) for p in x.get("ports", [])),
                  help="The ports it really uses, as numbers. Several: commas between them. Check them: DNS isn't "
                       "always on 53, and admin pages can be on any port. A tunnel, VPN or monitoring agent may "
                       "have none.\nExamples:\n  one       53\n  several   80, 443"),
            Field("choice", "Where", "where", WHERE.get(x.get("where"), where_labels[0]), where_labels,
                  help="Another machine, or this server: in a container (any network, the host's too), or as a "
                       "normal program."),
            Field("text", "Container", "container", x.get("container", ""),
                  help="Only for 'this server, in a container': its name.\nRunning now: " +
                       (", ".join(conts[:30]) or "none") + (" ..." if len(conts) > 30 else "")),
            Field("button", "Save", "ok")]
        if x.get("_existing"):
            fields.append(Field("button", "Delete", "delete", check=False))
        fields.append(Field("button", "Cancel", "cancel"))

        def change(d):
            d.get("container").enabled = d.get("where").value == WHERE["container"]

        def validate(d):
            v = d.values()
            if not v["name"] or "|" in v["name"] or "#" in v["name"]:
                return "Name: give it a name, without | or #."
            if not v["addrs"]:
                return "Addresses: enter at least one IP address, like 192.168.1.10."
            e = addr_list_error(v["addrs"], ranges=False)
            if e:
                return "Addresses: " + e
            ports = v["ports"].replace(",", " ").split()
            if any(not p.isdigit() or not 0 < int(p) < 65536 for p in ports):
                return "Ports: whole numbers from 1 to 65535, commas between them. Example: 80, 443"
            role = list(ROLES)[role_labels.index(v["role"])]
            if not ports and role in ("proxy", "dns"):
                return f"Ports: a {ROLES[role]} needs at least one port. Enter the one it really uses."
            if v["where"] == WHERE["container"]:
                if not v["container"]:
                    return "Container: enter the container's name."
                if conts and v["container"] not in conts:
                    return f"Container: no running container is called {v['container']}."

        d = Dialog(title, fields, validate=validate, on_change=change, width=84)
        change(d)
        r = d.run(self)
        if r != "ok":
            return r
        v = d.values()
        where = list(WHERE)[where_labels.index(v["where"])]
        x.update(role=list(ROLES)[role_labels.index(v["role"])], name=v["name"],
                 addrs=v["addrs"].replace(",", " ").split(), ports=[int(p) for p in v["ports"].replace(",", " ").split()],
                 where=where, container=v["container"] if where == "container" else "")
        return "ok"

    def save_services_and_dns(self, svcs):
        save_services(svcs)
        cur = (self.conf.settings.get("dns") or "lan").strip()
        if cur != "lan":
            new = dns_list_from_services(svcs)
            if new and new != cur:
                self.conf.settings["dns"] = new
                self.commit(f"DNS for public apps now allows {new}", self.conf)
        self.chk = None

    def edit_services(self):
        while True:
            svcs = load_services()
            rows = [(f"{ROLES[x['role']]:<15} {x['name']:<22} {', '.join(x['addrs'])}" +
                     (f" port {', '.join(map(str, x['ports']))}" if x["ports"] else "") +
                     (f"  (container {x['container']})" if x["where"] == "container" else
                      "  (this server)" if x["where"] == "host" else ""), i, 0) for i, x in enumerate(svcs)]
            rows.append(("+ Add one", "add", A["green"]))
            rows.append(("? Find suggestions on this server", "find", A["cyan"]))
            pick = ListDialog("Known services: what your containers depend on", rows,
                              width=min(110, self.scr.getmaxyx()[1] - 4),
                              hint="Enter: edit · Esc: done").run(self)
            if pick is None:
                return
            if pick == "find":
                self.suggest_services_dialog()
                continue
            x = dict(role="proxy", where="other") if pick == "add" else dict(svcs[pick], _existing=True)
            r = self.service_dialog(x)
            if r == "ok":
                x.pop("_existing", None)
                if pick == "add":
                    svcs.append(x)
                else:
                    svcs[pick] = x
            elif r == "delete":
                svcs.pop(pick)
            else:
                continue
            self.save_services_and_dns(svcs)

    def suggest_services_dialog(self):
        self.flash("Looking around...")
        conts = running_containers()
        sug = suggest_services(conts, self.host, host_processes(), host_dns_servers(), dns_used(),
                               load_services(), self.conf.label,
                               load_pubseen() if os.path.exists(PUBSEEN) else None)
        info = [x for x in sug if x.get("info")]
        sug = [x for x in sug if not x.get("info")]
        W = min(110, self.scr.getmaxyx()[1] - 4)

        def found(x):
            # where it was found goes underneath, on as many lines as it needs
            return [("      " + line, None, A["dim"]) for line in wrap("found: " + x["found"], W - 12)] + [("", None, 0)]

        while sug:
            rows = []
            for i, x in enumerate(sug):
                where = ", ".join(x["addrs"]) + (" port " + ", ".join(map(str, x["ports"])) if x["ports"] else "")
                rows.append((f"{ROLES[x['role']]:<14} {x['name'][:24]:<25} {where[:W - 62]:<{max(8, W - 62)}} "
                             f"{SURE_TEXT[x['sure']]}", i, 0))
                rows += found(x)
            if info:
                rows.append(("Also found, but nothing to add:", None, A["title"]))
                for x in info:
                    rows.append((f"{x['what']:<20} {x['name']}", None, 0))
                    rows += found(x)
            pick = ListDialog("Suggestions: check each one before saving (the last column: how sure pfw is)", rows,
                              width=W, hint="Enter: check and save · Esc: done").run(self)
            if pick is None:
                return
            x = dict(sug[pick])
            if self.service_dialog(x, "Check this suggestion") == "ok":
                svcs = load_services()
                svcs.append({k: x[k] for k in ("role", "name", "addrs", "ports", "where", "container")})
                self.save_services_and_dns(svcs)
                sug.pop(pick)
        message(self, "Suggestions", "Nothing more to suggest." + (
            "\n\nAlso found, but nothing to add:\n" + "\n".join(f"• {x['name']}: {x['what']}" for x in info)
            if info else "") + "\n\nSomething on another machine that pfw hasn't seen yet has to be added by "
            "hand: + Add one.")

    def services_setup(self):
        """first run: what do the containers depend on?"""
        if not confirm(self, "Known services", "One more step, optional: tell pfw what your containers depend on, "
                       "like a reverse proxy, a tunnel, a VPN, DNS servers or monitoring. The Checkup tab uses it to "
                       "give advice that fits your setup.\n\npfw suggests what it can find, and you check each one. "
                       "You can do this later in Settings, Known services.", yes="Set it up", no="Later",
                       default_no=False):
            return
        self.suggest_services_dialog()
        if not any(x["role"] in ("proxy", "tunnel") for x in load_services()):
            self.reverse_proxy_dialog()
        self.edit_services()

    def proxy_state(self):
        """what Settings shows for Reverse proxy: the listed ones, none, or not answered"""
        px = [x for x in load_services() if x["role"] in ("proxy", "tunnel")]
        if px:
            return ", ".join(f"{x['name']} ({self.svc_where(x)})" for x in px[:2]) + (
                f" +{len(px) - 2} more" if len(px) > 2 else ""), px
        return ("none" if self.pconf.get("proxy_answer") == "none" else "not answered"), px

    def svc_where(self, x):
        return {"other": "another machine" + (f", {', '.join(x['addrs'])}" if x["addrs"] else ""),
                "host": "this server"}.get(x["where"], f"container {x['container']}")

    def reverse_proxy_dialog(self):
        val, px = self.proxy_state()
        now = ("Listed now:\n" + "\n".join(f"  {ROLES[x['role']]}: {x['name']}, {self.svc_where(x)}" for x in px)
               if px else f"Now: {val}.")
        fields = [Field("label", value=now), Field("label", value=""),
                  Field("label", value="A reverse proxy or tunnel brings visitors to your apps. Where it runs changes "
                                       "the Checkup tab's advice: one on another machine needs your apps' published "
                                       "ports, so pfw never suggests closing them.", attr=A["dim"]),
                  Field("button", "Add one", "add")]
        if px:
            fields.append(Field("button", "Change", "edit"))
        fields += [Field("button", "None", "none"), Field("button", "Cancel", "cancel")]
        r = Dialog("Reverse proxy", fields, width=80).run(self)
        svcs = load_services()
        if r == "add":
            x = dict(role="proxy", where="other")
            if self.service_dialog(x, "Add a reverse proxy or tunnel") == "ok":
                svcs.append({k: x[k] for k in ("role", "name", "addrs", "ports", "where", "container")})
                self.save_services_and_dns(svcs)
                self.pconf["proxy_answer"] = ""
                pconf_save(self.pconf)
                self.flash(f"Reverse proxy: {x['name']} added.")
        elif r == "edit":
            idx = [i for i, x in enumerate(svcs) if x["role"] in ("proxy", "tunnel")]
            pick = idx[0] if len(idx) == 1 else ListDialog("Which one?", [
                (f"{ROLES[svcs[i]['role']]:<14} {svcs[i]['name']}, {self.svc_where(svcs[i])}", i, 0) for i in idx]
            ).run(self)
            if pick is None:
                return
            x = dict(svcs[pick], _existing=True)
            r2 = self.service_dialog(x, "Change the reverse proxy")
            if r2 == "ok":
                x.pop("_existing", None)
                svcs[pick] = x
            elif r2 == "delete":
                svcs.pop(pick)
            else:
                return
            self.save_services_and_dns(svcs)
        elif r == "none":
            if px:
                if not confirm(self, "Reverse proxy: none", "Remove " + ", ".join(x["name"] for x in px) +
                               " from Known services?", yes="Remove", no="Keep"):
                    return
                self.save_services_and_dns([x for x in svcs if x["role"] not in ("proxy", "tunnel")])
            self.pconf["proxy_answer"] = "none"
            pconf_save(self.pconf)
            self.chk = None
            self.flash("Reverse proxy: none.")

    def dns_dialog(self):
        svcs = load_services()
        listed = dns_list_from_services(svcs)
        used = sorted({(ip, int(p)) for (ip, pr, p) in dns_used()})
        cur = (self.conf.settings.get("dns") or "lan").strip()
        mode = self.conf.settings.get("dns-mode", "watch")
        opts = ["any home address (port 53)", "listed servers (watch the rest)", "listed servers only"]
        now_ = opts[0] if cur == "lan" else opts[1] if mode == "watch" else opts[2]
        names = {a: x["name"] for x in svcs for a in x["addrs"]}
        ltxt = ", ".join(f"{a}:{p}" for a, p in (y.rsplit(":", 1) for y in listed.split(", ") if y)) or "none yet"
        utxt = ", ".join(f"{ip}:{p}" + (f" ({names[ip]})" if ip in names else "") for ip, p in used) or \
            "none seen yet (they show up once public apps look up names)"
        unl = [f"{ip}:{p}" for ip, p in used if f"{ip}:{p}" not in listed.split(", ") and
               not is_public_ip(ip)]
        f = Field("choice", "Public apps may use", "v", now_, opts,
                  help="Watch the rest: lookups to other servers still work, but are written down (Live shows "
                       "OTHER DNS, the Checkup tab lists them). Choose 'listed servers only' once none show up for "
                       "a week.")
        fields = [Field("label", value=f"DNS servers public apps really used (last 30 days): {utxt}\n\n"
                                        f"Listed in Known services: {ltxt}" +
                                        (f"\n\n! In use but not listed: {', '.join(unl)}. Add them first, or "
                                         "those lookups stop working with 'listed servers only'." if unl else "")),
                  Field("label", value=""), f, Field("button", "Save", "ok"), Field("button", "Cancel", "cancel")]

        def validate(d):
            if d.get("v").value != opts[0] and not listed:
                return ("No DNS servers are listed. Add them first in Settings, Known services (role DNS server), "
                        "with the port they really answer on.")
        d = Dialog("DNS for public apps", fields, validate=validate, width=86)
        if d.run(self) != "ok":
            return
        v = d.get("v").value
        if v == opts[0]:
            self.conf.settings["dns"] = "lan"
            self.conf.settings.pop("dns-mode", None)
        else:
            self.conf.settings["dns"] = listed
            self.conf.settings["dns-mode"] = "watch" if v == opts[1] else "block"
            if v == opts[1] and (cur == "lan" or mode != "watch"):
                write_file(STATE + "/dns-since", str(time.time()))
        self.chk = None
        self.commit(f"DNS for public apps: {v}", self.conf)


