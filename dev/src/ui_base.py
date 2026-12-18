
# ================================================================ the terminal app

UTF8 = False
A = {}  # colour attributes by name

SPECIAL = {
    curses.KEY_UP: "UP", curses.KEY_DOWN: "DOWN", curses.KEY_LEFT: "LEFT", curses.KEY_RIGHT: "RIGHT",
    curses.KEY_HOME: "HOME", curses.KEY_END: "END", curses.KEY_PPAGE: "PGUP", curses.KEY_NPAGE: "PGDN",
    curses.KEY_BACKSPACE: "BACKSPACE", curses.KEY_DC: "DELETE", curses.KEY_ENTER: "ENTER",
    curses.KEY_BTAB: "BTAB", curses.KEY_IC: "INSERT",
}
NAMED = {"kLFT5": "CLEFT", "kRIT5": "CRIGHT", "kLFT3": "CLEFT", "kRIT3": "CRIGHT",
         "kDC5": "CDELETE", "kHOM5": "HOME", "kEND5": "END"}


def norm(k):
    """turns a key from get_wch into a name like 'UP', or the character typed"""
    if isinstance(k, int):
        if k in SPECIAL:
            return SPECIAL[k]
        try:
            name = curses.keyname(k).decode()
        except (ValueError, curses.error):
            return None
        return NAMED.get(name, name)
    return {"\n": "ENTER", "\r": "ENTER", "\t": "TAB", "\x1b": "ESC", "\x7f": "BACKSPACE",
            "\x08": "BACKSPACE"}.get(k, k)


def init_colors():
    if not curses.has_colors():  # black and white terminal: use bold and reverse instead
        for n in ("green", "yellow", "cyan", "blue", "magenta"):
            A[n] = 0
        A["red"] = curses.A_BOLD
        A.update(sel=curses.A_REVERSE, field=curses.A_REVERSE, alarm=curses.A_REVERSE | curses.A_BOLD,
                 pending=curses.A_REVERSE, dim=curses.A_DIM, bold=curses.A_BOLD, title=curses.A_BOLD, bright=0)
        return
    curses.start_color()
    try:
        curses.use_default_colors()
        bg = -1
    except curses.error:
        bg = curses.COLOR_BLACK
    pairs = dict(green=curses.COLOR_GREEN, yellow=curses.COLOR_YELLOW, red=curses.COLOR_RED,
                 cyan=curses.COLOR_CYAN, blue=curses.COLOR_BLUE, magenta=curses.COLOR_MAGENTA)
    for i, (n, c) in enumerate(pairs.items(), 1):
        curses.init_pair(i, c, bg)
        A[n] = curses.color_pair(i)
    curses.init_pair(10, curses.COLOR_BLACK, curses.COLOR_CYAN)
    curses.init_pair(11, curses.COLOR_BLACK, curses.COLOR_WHITE)
    curses.init_pair(12, curses.COLOR_WHITE, curses.COLOR_RED)
    curses.init_pair(13, curses.COLOR_BLACK, curses.COLOR_YELLOW)
    A["sel"] = curses.color_pair(10)
    A["field"] = curses.color_pair(11)
    A["alarm"] = curses.color_pair(12) | curses.A_BOLD
    A["pending"] = curses.color_pair(13) | curses.A_BOLD
    A["dim"] = curses.A_DIM
    A["bold"] = curses.A_BOLD
    # light grey: between dim and the normal (often white) text
    if curses.COLORS >= 256:
        curses.init_pair(14, 250, bg)
        A["bright"] = curses.color_pair(14)
    else:
        A["bright"] = 0
    A["title"] = A["cyan"] | curses.A_BOLD


MODE_ATTR = {"block": "green", "watch": "yellow", "off": "red", "paused": "magenta"}
ACTION = {"block": ("BLOCK", "red"), "watch": ("WOULD BLOCK", "yellow"), "late": ("LATE", "dim"),
          "allow": ("ALLOW", "green"), "net": ("INTERNET", "blue"), "dns": ("DNS", "blue"),
          "dnsoff": ("OTHER DNS", "yellow"), "limit": ("LIMITED", "magenta")}

BIG = {
    "W": ["█ ▄ █", "█ █ █", " ▀ ▀ "], "A": ["▄▀▀▄", "█▀▀█", "▀  ▀"], "T": ["▀█▀", " █ ", " ▀ "],
    "C": ["▄▀▀", "█  ", " ▀▀"], "H": ["█  █", "█▀▀█", "▀  ▀"], "B": ["█▀▀▄", "█▀▀▄", "▀▀▀ "],
    "L": ["█   ", "█   ", "▀▀▀▀"], "O": ["▄▀▀▄", "█  █", " ▀▀ "], "K": ["█ ▄▀", "█▀▄ ", "▀  ▀"],
    "F": ["█▀▀", "█▀ ", "▀  "],
}


def put(win, y, x, s, attr=0, w=None):
    """writes s, cut to w columns, without ever raising"""
    h, W = win.getmaxyx()
    if y < 0 or y >= h or x >= W or x < 0:
        return
    w = W - x if w is None else min(w, W - x)
    if w <= 0:
        return
    s = str(s)[:w]
    try:
        win.addstr(y, x, s, attr)
    except curses.error:
        pass


def hline(win, y, x, n, attr=0):
    if UTF8:
        put(win, y, x, "─" * n, attr)
    else:
        try:
            win.hline(y, x, curses.ACS_HLINE | attr, n)
        except curses.error:
            pass


def box(win, y, x, h, w, title="", attr=0, tattr=None):
    if h < 2 or w < 2:
        return
    if UTF8:  # real characters: some terminals (PuTTY) show ncurses' line drawing as letters
        put(win, y, x, "┌" + "─" * (w - 2) + "┐", attr)
        for i in range(1, h - 1):
            put(win, y + i, x, "│", attr)
            put(win, y + i, x + w - 1, "│", attr)
        put(win, y + h - 1, x, "└" + "─" * (w - 2), attr)
        try:
            win.addstr(y + h - 1, x + w - 1, "┘", attr)
        except curses.error:
            pass
    else:
        try:
            win.attron(attr)
            win.hline(y, x + 1, curses.ACS_HLINE, w - 2)
            win.hline(y + h - 1, x + 1, curses.ACS_HLINE, w - 2)
            win.vline(y + 1, x, curses.ACS_VLINE, h - 2)
            win.vline(y + 1, x + w - 1, curses.ACS_VLINE, h - 2)
            win.addch(y, x, curses.ACS_ULCORNER)
            win.addch(y, x + w - 1, curses.ACS_URCORNER)
            win.addch(y + h - 1, x, curses.ACS_LLCORNER)
            try:
                win.addch(y + h - 1, x + w - 1, curses.ACS_LRCORNER)
            except curses.error:
                pass
            win.attroff(attr)
        except curses.error:
            pass
    if title:
        put(win, y, x + 2, f" {title} ", tattr if tattr is not None else A["title"], w - 4)


def clear_area(win, y, x, h, w):
    for i in range(h):
        put(win, y + i, x, " " * w)


def wrap(text, width):
    out = []
    for para in str(text).split("\n"):
        indent = " " * (len(para) - len(para.lstrip(" ")))
        para = para.lstrip(" ")
        line = indent
        for word in para.split(" "):
            if len(line) + len(word) + (1 if line.strip() else 0) > width and line.strip():
                out.append(line)
                line = word
            else:
                line = f"{line} {word}" if line.strip() else line + word
        while len(line) > width:
            out.append(line[:width])
            line = line[width:]
        out.append(line)
    return out


