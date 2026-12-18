# ================================================================ App: the main window
class App(AppsView, LiveView, TestView, CheckupView, SettingsView):
    """The main window: data, drawing, keys and the 60 second undo. Each view's code is in its own
    mixin (ui_apps.py, ui_live.py, ui_test.py, ui_checkup.py, ui_settings.py)."""

    def __init__(self, scr):
        self.scr = scr
        self.view, self.focus, self.side_sel = 0, "main", 0
        self.lists = [ListState() for _ in VIEWS]
        self.cursor = None
        self.msg, self.msg_attr, self.msg_until = "", 0, 0
        self.live = LiveTail()
        self.live_rows = deque(maxlen=3000)
        self.live_held = []
        self.live_paused, self.live_filter, self.hide_noise = False, 0, True
        self.flag_rows, self.flag_time, self.show_dismissed = [], 0, False
        self.t_fast = self.t_slow = 0
        self.logger_ok = True
        self.test_res, self.test_thread, self.test_progress, self.test_problems_only = last_test(), None, "", False
        self.test_cancel = threading.Event()
        self.chk, self.chk_thread, self.chk_view, self.chk_show_fine, self.chk_err = None, None, 0, False, ""
        self.reload()

    # ---------------------------------------------------------- data
    def reload(self):
        self.conf, self.pconf = FwConf.load(), pconf_load()
        self.nets, self.nets_err = docker_networks()
        self.host = host_info()
        self.ports = published_ports()
        self.cls = Classifier(self.conf, self.pconf, self.host, self.ports)
        self.mode = fw_mode()
        self.st = nft_state()
        self.logger_ok = logger_running()
        self.flag_time = 0
        self.t_fast = self.t_slow = time.time()

    def tick(self):
        now = time.time()
        if self.chk_thread and not self.chk_thread.is_alive():
            self.chk_thread = None
        if self.test_thread and not self.test_thread.is_alive():
            self.test_thread = None
            if self.test_cancel.is_set():
                self.flash("Test cancelled. The last full result is still shown.", A["yellow"], 8)
                return
            self.test_res = last_test()
            self.lists[3].sel = 0
            r = (self.test_res or {}).get("result", "?")
            self.flash(f"Test finished: {r}", A[RESULT_ATTR.get(r, "yellow")] | A["bold"], 10)
            self.flag_time = 0
        new = self.live.read()
        for e in new:  # oldest first, so the newest ends up on top
            if self.live_paused:
                self.live_held.append(e)
            else:
                self.live_rows.appendleft(e)
        if now - self.t_fast > 3:
            self.t_fast = now
            self.mode = fw_mode()
            self.st = nft_state()
        if now - self.t_slow > 30:
            self.t_slow = now
            self.nets, self.nets_err = docker_networks()
            self.ports = published_ports()
            self.cls = Classifier(self.conf, self.pconf, self.host, self.ports)
            self.logger_ok = logger_running()
        if self.view == 2 and now - self.flag_time > 15:
            self.load_flagged()

    def load_flagged(self):
        self.flag_time = time.time()
        agg = flagged_summary(self.cls, self.st, self.pconf)
        dis = load_dismissed()
        rows = []
        for k, a in agg.items():
            key = "|".join(str(x) for x in k)
            a["key"] = key
            a["dismissed"] = key in dis and a["t"] <= dis[key]
            if a["dismissed"] and not self.show_dismissed:
                continue
            rows.append(a)
        rows.sort(key=lambda a: (not a["hi"], -a["t"]))
        self.flag_rows = rows

    def flash(self, text, attr=None, secs=6):
        self.msg, self.msg_attr, self.msg_until = text, attr if attr is not None else A["cyan"], time.time() + secs

    # ---------------------------------------------------------- input and output
    def getkey(self):
        try:
            k = self.scr.get_wch()
        except curses.error:
            return None
        if k == curses.KEY_RESIZE:
            return None
        return norm(k)

    def show(self):
        if self.cursor:
            try:
                curses.curs_set(1)
                self.scr.move(*self.cursor)
            except curses.error:
                pass
        else:
            try:
                curses.curs_set(0)
            except curses.error:
                pass
        self.scr.refresh()

    # ---------------------------------------------------------- drawing
    def draw(self):
        scr = self.scr
        scr.erase()
        H, W = scr.getmaxyx()
        if H < 20 or W < 90:
            put(scr, 0, 0, f"Please make the window bigger (at least 90 x 20, now {W} x {H}).", A["yellow"])
            return
        MW = W - SIDE_W
        box(scr, 0, 0, H - 1, MW, "pfw · public firewall", A["cyan"] if self.focus != "side" else 0)
        x = 2
        for i, v in enumerate(VIEWS):
            label = f" {i + 1} {v} "
            attr = A["sel"] | A["bold"] if i == self.view and self.focus == "tabs" else \
                (curses.A_REVERSE | A["bold"] if i == self.view else 0)
            put(scr, 1, x, label, attr)
            x += len(label) + 1
        hline(scr, 2, 1, MW - 2, A["cyan"] if self.focus != "side" else 0)
        area = (3, 2, H - 5, MW - 4)
        [self.draw_apps, self.draw_live, self.draw_flagged, self.draw_test, self.draw_checkup,
         self.draw_settings][self.view](*area)
        self.draw_side(0, MW, H - 1, SIDE_W)
        # status line
        if self.msg and time.time() < self.msg_until:
            put(scr, H - 1, 1, self.msg, self.msg_attr, W - 2)
        else:
            hint = "Tab: move between boxes · ↑↓: choose · Enter: open · keys in the side panel · ?: help · q: quit"
            put(scr, H - 1, 1, hint, A["dim"], W - 2)

    def draw_side(self, y, x, h, w):
        scr = self.scr
        box(scr, y, x, h, w, "Controls", A["cyan"] if self.focus == "side" else 0)
        m = self.mode
        ma = A[MODE_ATTR.get(m, "red")] | A["bold"]
        if UTF8:
            word = m.upper()
            for r in range(3):
                line = " ".join(BIG[c][r] for c in word if c in BIG)
                put(scr, y + 1 + r, x + (w - len(line)) // 2, line, ma)
        else:
            put(scr, y + 2, x + 2, f"MODE: {m.upper()}", ma)
        desc = {"block": "blocking", "watch": "only writing things down", "off": "not protecting anything"}[
            m if m in ("block", "watch") else "off"]
        put(scr, y + 4, x + (w - len(desc)) // 2, desc, A["dim"])
        if m != "off" and not self.conf.apps:
            put(scr, y + 5, x + 2, "add an app to start", A["yellow"])
        elif m != "off" and not self.st["loaded"]:
            put(scr, y + 5, x + 2, "! no rules loaded", A["alarm"])
        yy = y + 6
        left = undo_pending()
        if left is not None:
            for i, line in enumerate([" Keep this change? ", f" Undoing in {left:>2}s ", " y keep · u undo "]):
                put(scr, yy + i, x + 2, line.center(w - 4), A["pending"])
            yy += 4
        if self.test_thread:
            put(scr, yy, x + 2, "Test: running...", A["cyan"] | A["bold"], w - 4)
            yy += 2
        elif self.test_res:
            r = self.test_res["result"]
            put(scr, yy, x + 2, "Test: ", A["dim"])
            put(scr, yy, x + 8, r, A[RESULT_ATTR.get(r, "yellow")] | A["bold"], w - 10)
            put(scr, yy + 1, x + 8, fmt_time(self.test_res["time"], compact=True), A["dim"], w - 10)
            yy += 3
        acts = self.actions()
        self.side_sel = max(0, min(self.side_sel, len(acts) - 1))
        put(scr, yy, x + 2, "Actions", A["bold"])
        yy += 1
        for i, (key, label, _, enabled) in enumerate(acts):
            if yy >= y + h - 1:
                break
            if key is None:
                yy += 1
                continue
            attr = A["sel"] if self.focus == "side" and i == self.side_sel else (0 if enabled else A["dim"])
            put(scr, yy, x + 2, f" {key:>5}  {label}".ljust(w - 4), attr, w - 4)
            yy += 1

    def actions(self):
        """(key, label, function, enabled) for the side panel"""
        v = self.view
        if v == 0:
            r = self.apps_rows()
            row = r[self.lists[0].sel] if r else None
            onapp = bool(row and row[0] == "app")
            a = [("a", "Add app", self.add_app, True),
                 ("n", "Add allow rule", self.add_allow, bool(self.conf.apps)),
                 ("e", "Edit", self.edit_selected, bool(row)),
                 ("m", "Block/watch/pause app", self.cycle_app_mode, onapp),
                 ("d", "Remove", self.remove_selected, bool(row))]
        elif v == 1:
            a = [("Enter", "Details", self.details_from_live, True),
                 ("a", "Allow this", self.allow_from_live, True),
                 ("space", "Resume" if self.live_paused else "Pause", self.toggle_pause, True),
                 ("f", "Show: " + ["everything", "blocked", "allowed", "flagged"][self.live_filter],
                  self.cycle_filter, True),
                 ("h", ("Show" if self.hide_noise else "Hide") + " noise", self.toggle_noise, True),
                 ("c", "Clear the screen", self.clear_live, True)]
        elif v == 2:
            a = [("Enter", "Details", self.details_from_flagged, bool(self.flag_rows)),
                 ("a", "Allow this", self.allow_from_flagged, bool(self.flag_rows)),
                 ("x", "Dismiss", self.dismiss, bool(self.flag_rows)),
                 ("v", ("Hide" if self.show_dismissed else "Show") + " dismissed", self.toggle_dismissed, True),
                 ("r", "Refresh", self.load_flagged, True),
                 ("C", "Clear all history", self.clear_flagged, True)]
        elif v == 4:
            fl = self.chk_rows()
            cur = fl[min(self.lists[4].sel, len(fl) - 1)] if fl and self.chk_view == 0 else None
            a = [("Enter", "Details", self.chk_details, bool(fl) or self.chk_view == 2),
                 ("v", "Show: " + ["findings", "published ports", "DNS"][self.chk_view], self.chk_cycle, True),
                 ("x", "Un-acknowledge" if cur and cur["fine"] else "Acknowledge", self.chk_fine, bool(cur)),
                 ("s", ("Hide" if self.chk_show_fine else "Show") + " acknowledged", self.chk_toggle_fine, True),
                 ("r", "Check again", self.chk_start, not self.chk_thread),
                 ("k", "Known services", self.edit_services, True)]
        elif v == 3:
            a = [("t", "Cancel the test" if self.test_thread else "Run the test",
                  self.cancel_test if self.test_thread else self.start_test, True),
                 ("f", ("Show" if self.test_problems_only else "Hide") + " passed checks",
                  self.toggle_test_filter, True)]
        else:
            a = [("Enter", "Change setting", self.edit_setting, True),
                 ("M", "Export Markdown", self.export_markdown, True),
                 ("k", "Check config", self.check_config, True),
                 ("U", "Uninstall", self.uninstall, True)]
        a += [(None, "", None, False),
              ("w", "Watch mode", lambda: self.set_mode("watch"), self.mode != "watch"),
              ("b", "Block mode", lambda: self.set_mode("block"), self.mode != "block"),
              ("o", "Off", lambda: self.set_mode("off"), self.mode != "off")]
        if undo_pending() is not None:
            a += [("y", "Keep the change", self.keep, True), ("u", "Undo the change", self.undo, True)]
        a += [(None, "", None, False), ("?", "Help", self.help, True), ("q", "Quit", None, True)]
        return a

    def draw_list(self, y, x, h, w, rows, state, render, header=None, can_select=lambda r: True, empty=""):
        if header:
            put(self.scr, y, x, header, A["bold"] | curses.A_UNDERLINE, w)
            y, h = y + 1, h - 1
        state.clamp(rows, can_select)
        state.scroll(h)
        if not rows:
            for i, line in enumerate(wrap(empty, w)):
                put(self.scr, y + 1 + i, x, line, A["dim"], w)
        for j, r in enumerate(rows[state.top:state.top + h]):
            i = state.top + j
            sel = i == state.sel and can_select(r)
            segs = render(r, w)
            if sel:
                put(self.scr, y + j, x, " " * w, A["sel"] if self.focus == "main" else curses.A_REVERSE)
            cx = x
            for text, attr in segs:
                a = (A["sel"] if self.focus == "main" else curses.A_REVERSE) if sel else attr
                put(self.scr, y + j, cx, text, a, x + w - cx)
                cx += len(text)
        if len(rows) > h:
            put(self.scr, y + h - 1, x + w - 12, f" {state.sel + 1}/{len(rows)} ", A["dim"])

    # ---------------------------------------------------------- keys
    def handle(self, k):
        if k == "q":
            return self.quit()
        if k == "TAB":
            self.focus = {"main": "side", "side": "tabs", "tabs": "main"}[self.focus]
            return
        if k == "BTAB":
            self.focus = {"main": "tabs", "tabs": "side", "side": "main"}[self.focus]
            return
        if k in ("1", "2", "3", "4", "5", "6"):
            self.view = int(k) - 1
            return
        if k == "ESC":
            if self.view == 3 and self.test_thread:
                self.cancel_test()
            self.focus = "main"
            return
        if self.focus == "tabs":
            if k in ("LEFT", "RIGHT"):
                self.view = (self.view + (1 if k == "RIGHT" else -1)) % len(VIEWS)
            elif k in ("ENTER", "DOWN"):
                self.focus = "main"
            return
        if self.focus == "side":
            acts = self.actions()
            sel = [i for i, a in enumerate(acts) if a[0] is not None]
            if k in ("UP", "DOWN") and sel:
                pos = sel.index(self.side_sel) if self.side_sel in sel else 0
                self.side_sel = sel[(pos + (1 if k == "DOWN" else -1)) % len(sel)]
                return
            if k == "ENTER":
                key, label, fn, enabled = acts[self.side_sel]
                if key == "q":
                    return self.quit()
                if fn and enabled:
                    fn()
                return
        if self.focus == "main":
            if k in ("UP", "DOWN", "PGUP", "PGDN", "HOME", "END"):
                self.move(k)
                return
            if k == "ENTER" and self.view == 3:
                return  # the details are always shown; t runs the test, so Enter can't start one by accident
            if k == "ENTER":
                if self.view == 0 and self.apps_rows():
                    self.edit_selected()
                else:
                    fn = self.actions()[0][2]
                    fn and fn()
                return
            if k == "DELETE" and self.view == 0:
                self.remove_selected()
                return
            if k == "LEFT" and self.view == 5:
                return
        for key, label, fn, enabled in self.actions():
            if key and (k == key or (key == "space" and k == " ")):
                if key == "q":
                    return self.quit()
                if fn and enabled:
                    fn()
                elif fn:
                    self.flash(f"{label}: not available here", A["yellow"])
                return

    def move(self, k):
        rows = [self.apps_rows, self.live_visible, lambda: self.flag_rows, self.test_rows, self.chk_rows,
                self.settings_rows][self.view]()
        st = self.lists[self.view]
        can = (lambda r: r[0] != "hdr") if self.view == 5 else (lambda r: True)
        H = self.scr.getmaxyx()[0]
        page = max(1, H - 16)
        if k == "UP":
            st.step(rows, -1, can)
        elif k == "DOWN":
            st.step(rows, 1, can)
        elif k == "PGUP":
            st.sel = max(0, st.sel - page)
        elif k == "PGDN":
            st.sel = min(len(rows) - 1, st.sel + page)
        elif k == "HOME":
            st.sel = 0
        elif k == "END":
            st.sel = len(rows) - 1
        st.clamp(rows, can)

    def loop(self):
        while True:
            self.tick()
            self.cursor = None
            self.draw()
            self.show()
            k = self.getkey()
            if k is None:
                continue
            if self.handle(k) == "quit":
                return

    # ---------------------------------------------------------- changes, with the 60 second undo
    def commit(self, what, conf=None, pconf=None, reload_fw=True):
        snapshot()
        if conf is not None:
            conf.save()
        if pconf is not None:
            pconf_save(pconf)
        if reload_fw and fw_mode() != "off":
            rc, out, err = fw("reload")
            if rc:
                rollback()
                self.reload()
                message(self, "That didn't work", "Nothing was changed. public-firewall said:\n\n" +
                        (out + err).strip(), A["red"])
                return False
        schedule_undo()
        self.reload()
        self.flash(f"{what}. Press y to keep it, or u to undo. It undoes itself in {UNDO_SECS} seconds.",
                   A["pending"], 10)
        return True

    def keep(self):
        if keep_change():
            self.flash("Kept.", A["green"])
        else:
            self.flash("Too late, that change was already undone.", A["yellow"])
        self.reload()

    def undo(self):
        ok, out = rollback()
        self.reload()
        self.flash("Undone. Everything is back as it was." if ok else "Undo: " + out, A["green"] if ok else A["red"])

    def set_mode(self, m):
        if m == self.mode:
            return
        if m == "off" and not confirm(self, "Turn the firewall off?",
                                      "Public apps will be able to reach everything at home again, straight away.",
                                      yes="Turn it off", attr=A["red"]):
            return
        if m != "off" and not self.conf.apps:
            message(self, "No apps yet", "Add an app first (press 1, then a).")
            return
        snapshot()
        rc, out, err = fw(m)
        if rc:
            rollback()
            self.reload()
            message(self, "That didn't work", "Nothing was changed. public-firewall said:\n\n" + (out + err).strip(),
                    A["red"])
            return
        schedule_undo()
        self.reload()
        self.flash(f"Now {m.upper()}. Press y to keep it, or u to undo. It undoes itself in {UNDO_SECS} seconds.",
                   A["pending"], 10)

    def quit(self):
        left = undo_pending()
        if left is None:
            return "quit"
        d = Dialog("A change is waiting", [
            Field("label", value=f"Your last change will be undone in {left} seconds unless you keep it."),
            Field("button", "Keep it and quit", "keep"), Field("button", "Quit and let it undo", "quit"),
            Field("button", "Stay", "cancel")])
        r = d.run(self)
        if r == "keep":
            keep_change()
            return "quit"
        if r == "quit":
            return "quit"

    def uninstall(self):
        if uninstall_dialog(self):
            raise SystemExit(0)

    def help(self):
        Dialog("Help", [Field("label", value=HELP), Field("button", "OK", "ok")], width=86).run(self)


