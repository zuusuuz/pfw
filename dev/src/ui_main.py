HELP = """Moving around
  Tab / Shift+Tab   move between the main box, the side panel and the tabs
  ↑ ↓ PgUp PgDn     choose a line          Enter   open or do it
  1 2 3 4 5 6       Apps, Live, Flagged, Test, Checkup, Settings
  Every action also has its own key, shown in the side panel.

Text boxes
  ← →  Home End     move the cursor        Ctrl+← →   by word
  Backspace Delete  delete a character     Ctrl+W     delete a word
  Ctrl+U / Ctrl+K   delete to the start / to the end
  Enter or ↓        next box (Enter in the last box saves)   Esc  cancel

Changes
  Every change undoes itself after 60 seconds unless you press y to keep it.
  That still happens if pfw or your SSH connection dies, so you can't lock yourself out.

Modes (w, b, o for the whole firewall; m for one app)
  watch   writes down what would be blocked, blocks nothing
  block   blocks it
  paused  (one app) not checked at all
  off     (whole firewall) removes the rules

What to type in the boxes
  Addresses   IP addresses only: no https://, no names, no :port.
              One:      192.168.1.20
              Several:  192.168.1.20, 192.168.1.1   (commas between them)
              A range:  192.168.1.0/24   (the network address, a slash and the size)
  Ports       one 8096, several 80, 443 (commas), a range 8000-8100, or the word any.
  Numbers     whole numbers with no units: 5, not 5MB.
  Notes       any text, but no # sign.
  Choices     shown as ‹ value ›: press ← or → to change them.
  Tick boxes  shown as [x]: press space to tick or untick.

What is always allowed for a public app
  The internet, other containers on its own Docker network, and DNS lookups (port 53)
  to any address in your home network. Everything else at home is blocked unless an
  allow rule lets it through.

Test (tab 4: t runs it, t or Esc cancels it; or "pfw test" in a shell)
  Proves the firewall works by connecting from inside every public container:
  internet reachable, sensitive addresses and this server's other ports NOT
  reachable, every allow rule working, no container on a network pfw doesn't cover.
  Targets that don't answer from this server show as NOT TESTED, never OK.
  The test's own attempts show in Live as TEST and are kept out of Flagged.

Checkup (tab 5, read only; or "pfw checkup" in a shell)
  Looks at Docker and the firewall and lists what's worth changing: how serious it
  is, why, and the exact change. Enter shows all of one finding, with a preview of
  what a suggested limit would have blocked. x acknowledges one and hides it; s shows
  the acknowledged ones. v switches between findings, published ports (who uses
  them) and DNS servers. It never edits compose files or shows environment
  variables or secrets.
  The advice depends on where your reverse proxy runs (Settings, Reverse proxy).
  Nothing that takes access away from a published port is suggested before pfw has
  watched who uses it for 30 days, and a suggested limit keeps everything it saw.

Sensitive addresses (Settings)
  Machines that would give an app a way further in: a reverse proxy, your router,
  your DNS server's admin page (AdGuard Home, Pi-hole), Proxmox or a NAS. They're
  blocked like everything else; the list adds a loud warning before allowing them and
  puts attempts to reach them at the top of Flagged with !!. DNS lookups to them
  still work."""


def install_dialog(app, state):
    reqs = requirements()
    bad = [r for r in reqs if r[0] is False]
    host = host_info()
    upgrading = state == "old"
    fields = []
    if upgrading:
        fields.append(Field("label", value="public-firewall is already installed here, but not set up for pfw. "
                                           "You can upgrade it (your apps and rules are kept) or remove it.",
                            attr=A["bold"]))
    else:
        fields.append(Field("label", value="public-firewall keeps your internet-facing Docker apps away from the "
                                           "rest of your home network. It isn't installed yet.", attr=A["bold"]))
    fields.append(Field("label", value=""))
    fields.append(Field("label", value="Checks", attr=A["title"]))
    for ok, what, detail in reqs:
        mark = {True: "✓" if UTF8 else "ok", False: "✗" if UTF8 else "NO", None: "!"}[ok]
        fields.append(Field("label", value=f" {mark} {what}" + (f"  ({detail})" if detail else ""),
                            attr={True: A["green"], False: A["red"] | A["bold"], None: A["yellow"]}[ok]))
    fields.append(Field("label", value=""))
    have_lan = FwConf.load().settings.get("lan") if upgrading else ""
    if not have_lan:
        fields.append(Field("text", "Home network", "lan", host["lan"] or "",
                            help="Filled in from this server's own address; it's usually right.\n"
                                 + format_text("lan")))
    fields.append(Field("text", "Sensitive addresses", "sensitive", pconf_load().get("sensitive", ""),
                        help=format_text("sensitive") + "\n\n" + SENSITIVE_HELP))
    fields.append(Field("label", value="This will", attr=A["title"]))
    fields.append(Field("label", key="plan", value=""))
    fields.append(Field("button", "Upgrade" if upgrading else "Install", "install"))
    if upgrading:
        fields.append(Field("button", "Uninstall it", "uninstall", check=False))
    fields.append(Field("button", "Quit", "cancel"))

    def change(d):
        lan = d.values().get("lan", have_lan)
        d.get("plan").text = "\n".join("• " + p if UTF8 else "- " + p for p in install_plan(lan, upgrading))

    def validate(d):
        if bad:
            return "Fix the ✗ checks first: " + ", ".join(r[1] for r in bad)
        v = d.values()
        lan = v.get("lan", have_lan)
        if not lan.strip():
            return "Home network: enter your home range, like 192.168.1.0/24."
        e = addr_list_error(lan, private=True)
        if e:
            return "Home network: " + e
        e = addr_list_error(v["sensitive"])
        if e:
            return "Sensitive addresses: " + e
    d = Dialog("Upgrade public-firewall" if upgrading else "Install public-firewall", fields, width=90,
               validate=validate, on_change=change)
    change(d)
    r = d.run(app)
    if r == "uninstall":
        return "uninstall"
    if r != "install":
        return None
    v = d.values()
    lan = ", ".join(v.get("lan", have_lan).replace(",", " ").split())
    sens = ", ".join(v["sensitive"].replace(",", " ").split())
    log = do_install(lan, sens, upgrading)
    message(app, "Done", "\n".join(log) + ("\n\npublic-firewall is in WATCH mode with no apps. Next: press a to "
                                           "add your first public app." if not upgrading else ""), A["green"])
    return "ok"


def uninstall_dialog(app):
    d = Dialog("Uninstall public-firewall", [
        Field("label", value="This turns the firewall off straight away, then removes:", attr=A["bold"]),
        Field("label", value=f"• {FW}\n• the services and timer ({', '.join(ENABLE)})\n• {FWDIR}, {STATE}, "
                             f"{DISKLOG} and {RUN}\n• {CONF} and {PCONF}\n• pfw itself ({PFW})"),
        Field("label", value=""),
        Field("check", "Delete everything, without keeping a backup of the config", "all", False),
        Field("label", value="Unticked, your two config files are copied to /root/pfw-backup-<date>/ first.",
              attr=A["dim"]),
        Field("button", "Uninstall", "yes"), Field("button", "Cancel", "cancel")], attr=A["red"])
    d.focus = len(d.fields) - 1
    if d.run(app) != "yes":
        return False
    log, backup = do_uninstall(d.get("all").value)
    message(app, "Uninstalled", "\n".join(log) + "\n\nYour Docker apps are no longer checked by public-firewall.")
    return True


def tui(scr):
    global UTF8
    UTF8 = "utf" in (locale.getpreferredencoding() or "").lower()
    init_colors()
    curses.curs_set(0)
    scr.keypad(True)
    scr.timeout(500)
    app = App(scr)
    state = installed_state()
    if state == "update":
        old = installed_version()
        same = old == VERSION
        if not pfw_differs():
            text = (f"The installed pfw ({PFW}) needs a small fix: its background logger service starts it "
                    "directly, which fails with 'Exec format error' if the file's first line got changed on the "
                    "way (by an editor or a Windows copy).\n\nUpdate it? This starts the logger through python3, "
                    f"cleans up the start of {PFW} and restarts the logger. Your apps, rules, settings and mode "
                    "are kept.")
        else:
            text = ((f"The installed pfw ({PFW}) is a different build of {VERSION}." if same else
                     f"This is pfw {VERSION}. The installed one ({PFW}) is pfw {old}.") +
                    "\n\nUpdate it? This copies this file over it and restarts the background logger, so the "
                    "history and the Test tab both use this version. Your apps, rules, settings and mode are kept." +
                    (f"\n\nThe installed one is kept as {update_backup(old)}. To go back to it: "
                     f"sudo python3 {update_backup(old)}, and choose Update." if not same else "") +
                    ("\n\nIt also makes the logger service start pfw through python3, which fixes the logger "
                     "failing with 'Exec format error'." if units_outdated() else ""))
        if confirm(app, "Update pfw", text +
                   ("\n\nIt also takes the test's own earlier attempts out of Flagged (the older logger couldn't "
                    "tell them apart). Only attempts that match a test run exactly are taken out."
                    if old in ("1.0", "1.1", "unknown") else ""),
                   yes="Update", no="Not now", default_no=False):
            n = do_update()
            app.reload()
            app.flash(f"Updated to pfw {VERSION}." + (f" Took {n} test attempts out of Flagged." if n else ""),
                      A["green"], 10)
        else:
            app.flash(f"Not updated: the logger is still pfw {old}.", A["yellow"], 10)
        state = "ok"
    if state != "ok":
        r = install_dialog(app, state)
        if r == "uninstall":
            uninstall_dialog(app)
            return
        if r != "ok":
            return
        app.reload()
        app.services_setup()
    app.loop()


def main():
    args = sys.argv[1:]
    cmd = args[0] if args else ""
    if cmd in ("-h", "--help", "help"):
        print(__doc__.strip())
        return 0
    if cmd in ("--version", "version"):
        print(f"pfw {VERSION}")
        return 0
    if os.geteuid() != 0:
        print("pfw needs to run as root:  sudo pfw", file=sys.stderr)
        return 1
    if cmd == "logger":
        logger_main()
        return 0
    if cmd == "rollback":
        ok, out = rollback()
        print("undone" if ok else out)
        return 0 if ok else 1
    if cmd == "keep":
        print("kept" if keep_change() else "nothing was waiting")
        return 0
    if cmd == "test":
        cancel = threading.Event()

        def on_int(*_):  # first Ctrl+C stops after the current container, a second one stops at once
            if cancel.is_set():
                raise KeyboardInterrupt
            cancel.set()
            print("  cancelling after this container (Ctrl+C again to stop now)", file=sys.stderr)

        signal.signal(signal.SIGINT, on_int)
        try:
            res = run_selftest((lambda t: print("  " + t, file=sys.stderr)) if sys.stderr.isatty() else
                               (lambda t: None), cancel)
        except KeyboardInterrupt:
            res = None
        if res is None:
            print("pfw test: cancelled (the last full result is kept)", file=sys.stderr)
            return 130
        sys.stdout.write(test_report(res, verbose="-v" in args))
        return {"ALL GOOD": 0, "PROBLEMS": 1}.get(res["result"], 2)
    if cmd == "checkup":
        r = run_checkup()
        fl = [f for f in r["findings"] if "-a" in args or not f["fine"]]
        print(f"pfw checkup: {len(fl)} findings" + (f", watching published ports for {int(r['days'])} days"
                                                    if r["since"] else "") + f". IPv6 on this server: {r['ipv6']['text']}.")
        for f in fl:
            print("\n" + "=" * 78 + f"\n[{f['sev'].upper()}] {f['title']}" + (" (acknowledged)" if f["fine"] else ""))
            if f["where"]:
                print(f"Where: {f['where']}")
            for k, t in (("what", "What"), ("why", "Why it matters"), ("fix", "What to do"),
                         ("preview", "What this would have blocked")):
                text = "\n".join(f[k]) if k == "preview" else f[k]
                if text:
                    print(f"\n{t}:\n  " + text.replace("\n", "\n  "))
        return 0
    if cmd == "--markdown":
        text = markdown()
        if len(args) > 1:
            write_file(args[1], text)
        else:
            sys.stdout.write(text)
        return 0
    if cmd:
        print(f"unknown command: {cmd}\n\n" + __doc__.strip(), file=sys.stderr)
        return 1
    locale.setlocale(locale.LC_ALL, "")
    os.environ.setdefault("ESCDELAY", "25")
    try:
        curses.wrapper(tui)
    except KeyboardInterrupt:
        pass
    left = undo_pending()
    if left is not None:
        print(f"pfw: your last change will be undone in {left} seconds. To keep it: pfw keep")
    return 0


if __name__ == "__main__":
    sys.exit(main())
