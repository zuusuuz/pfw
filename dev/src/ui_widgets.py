class LineEdit:
    """A one line text box you can really edit: move the cursor and change the text where it is.

    Left/Right, Home/End (or Ctrl+A/Ctrl+E), Ctrl+Left/Right by word, Backspace, Delete,
    Ctrl+W deletes a word, Ctrl+U deletes to the start, Ctrl+K to the end.
    """

    def __init__(self, text=""):
        self.text, self.pos, self.off = str(text), len(str(text)), 0

    def _word_left(self):
        p = self.pos
        while p > 0 and not self.text[p - 1].isalnum():
            p -= 1
        while p > 0 and self.text[p - 1].isalnum():
            p -= 1
        return p

    def _word_right(self):
        p, n = self.pos, len(self.text)
        while p < n and not self.text[p].isalnum():
            p += 1
        while p < n and self.text[p].isalnum():
            p += 1
        return p

    def key(self, k):
        t, p = self.text, self.pos
        if k in ("LEFT", "\x02"):
            self.pos = max(0, p - 1)
        elif k in ("RIGHT", "\x06"):
            self.pos = min(len(t), p + 1)
        elif k in ("HOME", "\x01"):
            self.pos = 0
        elif k in ("END", "\x05"):
            self.pos = len(t)
        elif k == "CLEFT":
            self.pos = self._word_left()
        elif k == "CRIGHT":
            self.pos = self._word_right()
        elif k == "BACKSPACE":
            if p:
                self.text, self.pos = t[:p - 1] + t[p:], p - 1
        elif k in ("DELETE", "\x04"):
            self.text = t[:p] + t[p + 1:]
        elif k == "\x17":
            q = self._word_left()
            self.text, self.pos = t[:q] + t[p:], q
        elif k == "CDELETE":
            q = self._word_right()
            self.text = t[:p] + t[q:]
        elif k == "\x15":
            self.text, self.pos = t[p:], 0
        elif k == "\x0b":
            self.text = t[:p]
        elif isinstance(k, str) and len(k) == 1 and k.isprintable():
            self.text, self.pos = t[:p] + k + t[p:], p + 1
        else:
            return False
        return True

    def draw(self, win, y, x, w, focused, app):
        w = max(1, w)
        if self.pos < self.off:
            self.off = self.pos
        if self.pos > self.off + w - 1:
            self.off = self.pos - w + 1
        self.off = max(0, min(self.off, max(0, len(self.text) - w + 1)))
        vis = self.text[self.off:self.off + w].ljust(w)
        put(win, y, x, vis, A["field"] if focused else curses.A_UNDERLINE)
        if self.off > 0:
            put(win, y, x, "‹" if UTF8 else "<", A["field"] | curses.A_BOLD)
        if focused:
            app.cursor = (y, x + self.pos - self.off)


class Field:
    """kind: text, choice, check, button, label"""

    def __init__(self, kind, label="", key=None, value="", choices=None, attr=None, enabled=True,
                 check=True, width=None, help=""):
        self.kind, self.label, self.key, self.enabled, self.check = kind, label, key, enabled, check
        self.help = help  # shown under the box, lined up with it, with a gap before the next box
        self.attr, self.width = attr, width
        self.choices = list(choices or [])
        if kind == "text":
            self.ed = LineEdit(value)
        elif kind == "choice":
            self.idx = self.choices.index(value) if value in self.choices else 0
        elif kind == "check":
            self.on = bool(value)
        else:
            self.text = value

    @property
    def focusable(self):
        return self.enabled and self.kind in ("text", "choice", "check", "button")

    @property
    def value(self):
        return {"text": lambda: self.ed.text.strip(), "choice": lambda: self.choices[self.idx],
                "check": lambda: self.on}.get(self.kind, lambda: self.text)()


class Dialog:
    def __init__(self, title, fields, width=70, validate=None, on_change=None, attr=None):
        self.title, self.fields, self.width = title, fields, width
        self.validate, self.on_change, self.attr = validate, on_change, attr
        self.error, self.focus = "", 0
        f = [i for i, x in enumerate(fields) if x.focusable]
        self.focus = f[0] if f else -1

    def get(self, key):
        return next(f for f in self.fields if f.key == key)

    def values(self):
        return {f.key: f.value for f in self.fields if f.key}

    def _move(self, d, kinds=None):
        idx = [i for i, f in enumerate(self.fields) if f.focusable and (kinds is None or f.kind in kinds)]
        if not idx:
            return
        if self.focus not in idx:
            self.focus = idx[0]
            return
        self.focus = idx[(idx.index(self.focus) + d) % len(idx)]

    def layout(self, H, W):
        w = min(self.width, W - 4)
        inner = w - 4
        lw = max([len(f.label) for f in self.fields if f.kind in ("text", "choice")] + [0]) + 2
        rows = []  # (field index, lines)
        for i, f in enumerate(self.fields):
            if f.kind == "button":
                continue
            if f.kind == "label":
                for line in wrap(f.text, inner):
                    rows.append((i, line))
            else:
                rows.append((i, None))
                if f.help:
                    hx = lw if f.kind in ("text", "choice") else 4
                    for line in wrap(f.help, inner - hx):
                        rows.append((i, ("help", line, hx)))
                    rows.append((-1, ""))  # a gap before the next box
        btns = [i for i, f in enumerate(self.fields) if f.kind == "button"]
        err = wrap(self.error, inner) if self.error else []
        h = min(H - 2, len(rows) + len(err) + (2 if btns else 0) + 2)
        return w, inner, lw, rows, btns, err, h

    def draw(self, app):
        scr = app.scr
        H, W = scr.getmaxyx()
        w, inner, lw, rows, btns, err, h = self.layout(H, W)
        y0, x0 = max(0, (H - h) // 2), max(0, (W - w) // 2)
        clear_area(scr, y0, x0, h, w)
        box(scr, y0, x0, h, w, self.title, self.attr or A["cyan"])
        # keep the focused field in view
        avail = h - 2 - len(err) - (2 if btns else 0)
        if self.focus >= 0 and self.fields[self.focus].kind == "button":
            fr = len(rows) - 1  # on the buttons: show the end of the text, just above them
        else:
            fr = next((n for n, (i, _) in enumerate(rows) if i == self.focus), 0)
        top = max(0, min(fr - avail // 2, len(rows) - avail)) if len(rows) > avail else 0
        if top > 0:
            put(scr, y0, x0 + w - 22, " ▲ more above " if UTF8 else " ^ more above ", A["dim"])
        if top + avail < len(rows):
            put(scr, y0 + h - 1, x0 + 2, " ▼ more below: ↓ or Tab " if UTF8 else " v more below: Down or Tab ",
                A["dim"])
        y = y0 + 1
        for i, line in rows[top:top + avail]:
            if i == -1:
                y += 1
                continue
            f, foc = self.fields[i], i == self.focus
            x = x0 + 2
            if isinstance(line, tuple):  # help under a box
                _, text, hx = line
                ex = text.startswith("  ") or text.startswith(("Examples:", "Example:", "That address is:"))
                put(scr, y, x + hx, text, (0 if ex else A["dim"]) | (A["bold"] if ex and foc else 0), inner - hx)
            elif f.kind == "label":
                put(scr, y, x, line, f.attr if f.attr is not None else 0, inner)
            elif f.kind == "text":
                put(scr, y, x, f.label, A["bold"] if foc else 0)
                ew = min(inner - lw, f.width or inner)
                f.ed.draw(scr, y, x + lw, ew, foc, app)
            elif f.kind == "choice":
                put(scr, y, x, f.label, A["bold"] if foc else 0)
                c = f.choices[f.idx]
                txt = f"‹ {c} ›" if UTF8 else f"< {c} >"
                put(scr, y, x + lw, txt, A["field"] if foc else curses.A_UNDERLINE)
                if foc:
                    put(scr, y, x + lw + len(txt) + 1, "←/→ to change", A["dim"])
            elif f.kind == "check":
                mark = "[x]" if f.on else "[ ]"
                put(scr, y, x, f"{mark} {f.label}", (A["field"] if foc else 0) if f.enabled else A["dim"], inner)
            y += 1
        for line in err:
            put(scr, y, x0 + 2, line, A["red"] | A["bold"], inner)
            y += 1
        if btns:
            y = y0 + h - 2
            labels = [f"[ {self.fields[i].label} ]" for i in btns]
            x = x0 + w - 2 - sum(len(l) + 1 for l in labels)
            for i, l in zip(btns, labels):
                put(scr, y, x, l, A["sel"] | A["bold"] if i == self.focus else A["bold"])
                x += len(l) + 1

    def run(self, app):
        while True:
            app.cursor = None
            app.draw()
            self.draw(app)
            app.show()
            k = app.getkey()
            if k is None:
                continue
            f = self.fields[self.focus] if self.focus >= 0 else None
            if k == "ESC":
                return None
            if f and f.kind == "button" and k == "DOWN":
                continue
            if k == "TAB" or k == "DOWN":
                self._move(1)
            elif k == "BTAB" or (k == "UP"):
                self._move(-1)
            elif f and f.kind == "button" and k in ("LEFT", "RIGHT"):
                btns = [i for i, x in enumerate(self.fields) if x.kind == "button"]
                p = btns.index(self.focus) + (-1 if k == "LEFT" else 1)
                self.focus = btns[max(0, min(len(btns) - 1, p))]  # no wrapping round to a different button
            elif f and f.kind == "text" and k != "ENTER":
                if f.ed.key(k) and self.on_change:
                    self.on_change(self)
            elif f and f.kind == "choice" and k in ("LEFT", "RIGHT", " "):
                f.idx = (f.idx + (-1 if k == "LEFT" else 1)) % len(f.choices)
                if self.on_change:
                    self.on_change(self)
            elif f and f.kind == "check" and k in (" ", "ENTER"):
                f.on = not f.on
                if self.on_change:
                    self.on_change(self)
            elif k == "ENTER" and f and f.kind != "button":
                self._move(1)
                if self.fields[self.focus].kind == "button":  # Enter in the last box saves
                    f = self.fields[self.focus]
                    if f.key == "cancel":
                        return None
                    if f.check and self.validate:
                        self.error = self.validate(self) or ""
                        if self.error:
                            self._move(-1)  # stay in the box, so the mistake can be fixed straight away
                            continue
                    return f.key
            elif k == "ENTER" and f and f.kind == "button":
                if f.key == "cancel":
                    return None
                if f.check and self.validate:
                    self.error = self.validate(self) or ""
                    if self.error:
                        continue
                return f.key


def message(app, title, text, attr=None, button="OK"):
    Dialog(title, [Field("label", value=text), Field("button", button, "ok")], attr=attr).run(app)


def confirm(app, title, text, yes="Yes", no="No", attr=None, default_no=True):
    d = Dialog(title, [Field("label", value=text), Field("button", yes, "yes"), Field("button", no, "cancel")],
               attr=attr)
    if default_no:
        d.focus = len(d.fields) - 1
    return d.run(app) == "yes"


class ListDialog:
    """A list to pick from, with a search box at the top. Type to search, arrows to move, Enter to pick."""

    def __init__(self, title, rows, width=76, hint=""):
        self.title, self.rows, self.width, self.hint = title, rows, width, hint  # rows: (text, value, attr)
        self.search, self.sel, self.top = LineEdit(""), 0, 0

    def visible(self):
        q = self.search.text.lower()
        if not q:
            return self.rows
        # a line that belongs to the row above it (value None, not a heading) follows that row
        out, keep = [], False
        for r in self.rows:
            if r[1] is not None:
                keep = q in r[0].lower()
            if keep or q in r[0].lower() or (r[1] is None and r[2] == A["title"]):
                out.append(r)
        return out

    def run(self, app):
        while True:
            app.cursor = None
            app.draw()
            scr = app.scr
            H, W = scr.getmaxyx()
            w, h = min(self.width, W - 4), min(H - 2, max(10, len(self.rows) + 6))
            y0, x0 = (H - h) // 2, (W - w) // 2
            clear_area(scr, y0, x0, h, w)
            box(scr, y0, x0, h, w, self.title, A["cyan"])
            put(scr, y0 + 1, x0 + 2, "Search:", A["bold"])
            self.search.draw(scr, y0 + 1, x0 + 10, w - 12, True, app)
            rows = self.visible()
            pick = [i for i, r in enumerate(rows) if r[1] is not None]
            if pick and self.sel not in pick:
                self.sel = pick[0]
            n = h - 5
            if self.sel < self.top:
                self.top = self.sel
            if self.sel >= self.top + n:
                self.top = self.sel - n + 1
            for j, r in enumerate(rows[self.top:self.top + n]):
                i = self.top + j
                attr = A["sel"] if i == self.sel and r[1] is not None else (r[2] or 0)
                put(scr, y0 + 3 + j, x0 + 2, r[0].ljust(w - 4), attr, w - 4)
            if not rows:
                put(scr, y0 + 3, x0 + 2, "Nothing matches.", A["dim"])
            put(scr, y0 + h - 1, x0 + 2, f" {self.hint or '↑↓ move · Enter pick · Esc cancel'} ", A["dim"], w - 4)
            app.show()
            k = app.getkey()
            if k is None:
                continue
            if k == "ESC":
                return None
            if k in ("UP", "DOWN", "PGUP", "PGDN") and pick:
                d = {"UP": -1, "DOWN": 1, "PGUP": -n, "PGDN": n}[k]
                pos = pick.index(self.sel) if self.sel in pick else 0
                self.sel = pick[max(0, min(len(pick) - 1, pos + d))]
            elif k == "ENTER":
                if pick and 0 <= self.sel < len(rows):
                    return rows[self.sel][1]
            elif k == "TAB":
                continue
            else:
                self.search.key(k)
                self.sel, self.top = 0, 0


class TextView:
    """A page of text to read, that scrolls: arrows, PgUp/PgDn, Home/End. Esc, Enter or q closes it.
    lines: (text, attr). Text None draws a line across: the break between two sections."""

    def __init__(self, title, lines, width=100):
        self.title, self.lines, self.width, self.top = title, lines, width, 0

    def run(self, app):
        while True:
            app.cursor = None
            app.draw()
            scr = app.scr
            H, W = scr.getmaxyx()
            w = min(self.width, W - 4)
            inner = w - 4
            out = []
            for text, attr in self.lines:
                out += [(None, attr)] if text is None else [(l, attr) for l in wrap(text, inner)]
            h = min(H - 2, len(out) + 3)
            n = h - 3
            self.top = max(0, min(self.top, len(out) - n))
            y0, x0 = (H - h) // 2, (W - w) // 2
            clear_area(scr, y0, x0, h, w)
            box(scr, y0, x0, h, w, self.title, A["cyan"])
            for j, (text, attr) in enumerate(out[self.top:self.top + n]):
                if text is None:
                    hline(scr, y0 + 1 + j, x0 + 2, inner, A["dim"])
                else:
                    put(scr, y0 + 1 + j, x0 + 2, text, attr, inner)
            hint = ("↑↓ PgUp PgDn: scroll · " if len(out) > n else "") + "Esc: close"
            if self.top + n < len(out):
                hint = ("▼ more below · " if UTF8 else "v more below · ") + hint
            put(scr, y0 + h - 1, x0 + 2, f" {hint} ", A["dim"], inner)
            app.show()
            k = app.getkey()
            if k is None:
                continue
            if k in ("ESC", "ENTER", "q", "LEFT"):
                return
            d = {"UP": -1, "DOWN": 1, "PGUP": -(n - 1), "PGDN": n - 1, "HOME": -len(out), "END": len(out)}.get(k)
            if d:
                self.top = max(0, min(len(out) - n, self.top + d))


class ListState:
    def __init__(self):
        self.sel, self.top = 0, 0

    def clamp(self, rows, can_select=lambda r: True):
        if not rows:
            self.sel = 0
            return
        self.sel = max(0, min(self.sel, len(rows) - 1))
        if not can_select(rows[self.sel]):
            self.step(rows, 1, can_select) or self.step(rows, -1, can_select)

    def step(self, rows, d, can_select=lambda r: True):
        i = self.sel + d
        while 0 <= i < len(rows):
            if can_select(rows[i]):
                self.sel = i
                return True
            i += 1 if d > 0 else -1
        return False

    def scroll(self, n):
        if self.sel < self.top:
            self.top = self.sel
        if self.sel >= self.top + n:
            self.top = self.sel - n + 1
        self.top = max(0, self.top)


class LiveTail:
    """follows the live list the logger writes"""

    def __init__(self, path=LIVE):
        self.path, self.f, self.ino, self.buf = path, None, None, ""

    def read(self):
        try:
            st = os.stat(self.path)
        except OSError:
            self.f = None
            return []
        if self.f is None or st.st_ino != self.ino or st.st_size < self.f.tell():
            first = self.f is None
            if self.f:
                self.f.close()
            self.f, self.ino, self.buf = open(self.path), st.st_ino, ""
            if first and st.st_size > 65536:
                self.f.seek(st.st_size - 65536)
                self.f.readline()
        data = self.buf + self.f.read()
        lines = data.split("\n")
        self.buf = lines.pop()
        out = []
        for line in lines:
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
        return out


def logger_running():
    if has_systemd():
        return run("systemctl", "is-active", "--quiet", "pfw-logger.service")[0] == 0
    try:
        return time.time() - os.path.getmtime(LIVE) < 600
    except OSError:
        return False


SENSITIVE_HELP = (
    "What it does: everything at home is already blocked for public apps. This list adds a louder "
    "warning: pfw refuses to allow these addresses unless you confirm, and marks any attempt to reach "
    "them with !! at the top of Flagged. DNS lookups (port 53) to them still work, so a DNS server "
    "can go on the list.\n"
    "What to add: machines that would give an app a way further in, like a reverse proxy (it often "
    "trusts this server), your router, your DNS server's admin page (AdGuard Home, Pi-hole), a "
    "hypervisor (Proxmox) or a NAS admin page. It's optional, and you can change it later.")

FORMATS = {  # setting -> (what to type, examples)
    "lan": ("Your home network as a range: the network address, a slash and the size. Not this server's "
            "own address. Several ranges: commas between them.",
            ["one       192.168.1.0/24", "several   192.168.1.0/24, 10.10.0.0/16"]),
    "sensitive": ("IP addresses only: no https://, no names, no :port (every port is covered). Several: commas "
                  "between them. Leave it empty for none.",
                  ["one       192.168.1.10", "several   192.168.1.10, 192.168.1.1, 192.168.1.5"]),
    "max_mb": ("Megabytes, as a whole number with no units, 1 or more.", "5"),
    "keep": ("A whole number, 0 or more. 0 keeps only the current file.", "3"),
    "flush_secs": ("Seconds, as a whole number, 1 or more.", ["60", "300   for even fewer writes"]),
    "live_kb": ("Kilobytes, as a whole number, 16 or more.", "512"),
    "test_internet": ("An internet IP address, a colon and a TCP port that is open on it. Not a name, "
                      "not port 53.", ["1.1.1.1:443", "9.9.9.9:443"]),
}


def format_text(key):
    f, ex = FORMATS[key]
    if isinstance(ex, str):
        return f"{f}\nExample: {ex}"
    return f + "\nExamples:\n" + "\n".join("  " + e for e in ex)


VIEWS = ["Apps", "Live", "Flagged", "Test", "Checkup", "Settings"]
SEV_ATTR = {"high": ("HIGH", "red"), "medium": ("MEDIUM", "yellow"), "low": ("LOW", "cyan"), "info": ("INFO", "dim")}
RESULT_ATTR = {"ALL GOOD": "green", "PROBLEMS": "alarm", "NOT FULLY TESTED": "yellow"}
STATUS_LABEL = {"problem": ("PROBLEM", "red"), "untested": ("NOT TESTED", "yellow"), "ok": ("OK", "green")}
SIDE_W = 30


