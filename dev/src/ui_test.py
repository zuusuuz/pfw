# ================================================================ App: the Test view
class TestView:
    """The Test view: runs the self-test in the background. Mixed into App (ui_app.py)."""

    # ---- Test view
    def test_rows(self):
        res = self.test_res
        if not res:
            return []
        return [i for i in res["items"] if not (self.test_problems_only and i["status"] == "ok")]

    def draw_test(self, y, x, h, w):
        res = self.test_res
        if self.test_thread:
            put(self.scr, y, x, " TESTING ", A["sel"] | A["bold"])
            put(self.scr, y, x + 11, ("cancelling after this container" if self.test_cancel.is_set() else
                                      self.test_progress) + "...", A["cyan"], w - 11)
            put(self.scr, y + 1, x, "Connecting from inside each public container (a few seconds each). "
                "Press t or Esc to cancel.", A["dim"], w)
            if not res:
                return
            y, h = y + 3, h - 3
        if not res:
            lines = ("Not tested yet. Press t to run the test.\n\n"
                     "The test proves the firewall works by making real connections from inside every container "
                     "on every public app network, without installing anything in them. It checks that each one:\n"
                     "  - can reach the internet\n"
                     "  - can NOT reach your sensitive addresses, or this server's ports it isn't allowed\n"
                     "  - CAN reach everything its allow rules allow\n"
                     "  - isn't also on a Docker network pfw doesn't cover\n\n"
                     "Every target is first checked from this server. If it doesn't answer there, it shows as "
                     "NOT TESTED, never OK. It only connects and closes; nothing is sent. Port 53 (DNS) is never "
                     "used, because DNS is allowed on purpose.\n\nThe same test from a shell or a script: pfw test")
            for i, line in enumerate(wrap(lines, w)[:h]):
                put(self.scr, y + i, x, line, 0 if line.startswith(("Not tested", "The same")) else A["dim"], w)
            return
        r = res["result"]
        big = f"  {r}  "
        put(self.scr, y, x, big, A[RESULT_ATTR.get(r, "yellow")] | A["bold"] | curses.A_REVERSE)
        n = res["counts"]
        put(self.scr, y, x + len(big) + 2, f"{n['problem']} problems · {n['untested']} not tested · {n['ok']} ok",
            A["bold"], w - len(big) - 2)
        put(self.scr, y + 1, x, f"Last run {fmt_time(res['time'])}, firewall mode {res['mode'].upper()}, took "
            f"{res['secs']}s. Press t to run it again.", A["dim"], w)
        rows = self.test_rows()
        if res.get("note") and logger_outdated():
            put(self.scr, y + 2, x, "! " + res["note"], A["yellow"], w)
        dh = 7
        sw = 12

        def render(i, w):
            label, col = STATUS_LABEL[i["status"]]
            t = i["check"]
            if i["target"] and i["target"] not in t:
                t += f"  [{i['target']}]"
            # passed checks: ones that got through as they should are a bit brighter than the blocked ones
            ta = 0 if i["status"] != "ok" else A["bright"] if i["got"] in ("reached", "refused") else A["dim"]
            return [(label.ljust(sw), A[col] | A["bold"]), (t[:w - sw], ta)]

        self.draw_list(y + 3, x, h - 3 - dh, w, rows, self.lists[3], render, f"{'RESULT':<{sw}}CHECK",
                       empty="No problems, and nothing left untested. Press f to show the passed checks.")
        hline(self.scr, y + h - dh, x - 1, w + 2, A["cyan"] if self.focus != "side" else 0)
        put(self.scr, y + h - dh, x + 1, " Details ", A["title"])
        if not rows:
            return
        it = rows[min(self.lists[3].sel, len(rows) - 1)]
        lines = [(it["check"], A["bold"])]
        if it["target"]:
            lines.append((f"Target: {it['target']}" + (f"   Container: {it['container']}" if it["container"] else "")
                          + (f"   Result: {it['got']}" if it["got"] else ""), 0))
        if it["fix"]:
            lines.append((("What to do: " if it["status"] == "problem" else "Why: ") + it["fix"],
                          A["yellow"] if it["status"] == "problem" else A["dim"]))
        elif it["status"] == "ok":
            lines.append(({"reached": "It connected, as it should.", "refused": "It got through (the target "
                           "answered and turned it down), as it should."}.get(it["got"],
                          "It was stopped, as it should be."), A["green"]))
        out = []
        for text, attr in lines:
            out += [(l, attr) for l in wrap(text, w)]
        for i, (text, attr) in enumerate(out[:dh - 1]):
            put(self.scr, y + h - dh + 1 + i, x, text, attr, w)

    def start_test(self):
        if self.test_thread:
            return
        self.test_progress = "starting"
        self.test_cancel = threading.Event()
        cancel = self.test_cancel

        def prog(t):
            self.test_progress = t

        def work():
            try:
                run_selftest(prog, cancel)
            except Exception as e:  # keep the app alive; the result says what happened
                save_test(time.time(), [dict(status="problem", check="The test itself crashed", target="",
                                             container="", app="", got="", fix=f"{type(e).__name__}: {e}")],
                          fw_mode())

        self.test_thread = threading.Thread(target=work, daemon=True)
        self.test_thread.start()
        self.view = 3

    def cancel_test(self):
        if self.test_thread:
            self.test_cancel.set()

    def toggle_test_filter(self):
        self.test_problems_only = not self.test_problems_only


