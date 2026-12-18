# pfw developer notes

`pfw` ships as one stdlib-only Python file. The source is split into small modules in `src/`,
and `python3 build.py` joins them, in the order listed in `build.py`, into `dist/pfw`. Copy that
file to `../pfw` to release it.

The modules are not imported. They are pasted together into one file, so they all share one
namespace: a function or constant defined in any module can be used in every other module without
an import. Only `core_base.py` has imports, the `#!` line and the docstring that `pfw --help` prints.
Don't add `import` lines between modules. Add any new stdlib import to the import line in `core_base.py`.

The main window `App` is split across mixin classes, one per view. `ui_app.py` defines
`class App(AppsView, LiveView, TestView, CheckupView, SettingsView)`, and the mixins must come
before it in `build.py`. Method names must stay unique across the mixins.

## Which module holds what

Read only the modules for the part you are changing.

| Module | What it holds |
|---|---|
| `core_base.py` | `#!` line, `--help` text, imports, `VERSION` and `SCRIPT_VERSION`, all paths (`PFW_*` test overrides), systemd units, pfw settings defaults, small helpers (`run`, `write_file`, address and port checks), `FwConf` (reads/writes `/etc/public-firewall.conf`), `pconf_load`/`pconf_save` (`/etc/pfw.conf`) |
| `core_system.py` | What's on the server: Docker networks, containers, published and forwarded ports, `host_info`, nft state, `Classifier` (labels each logged event), the 60 second undo (`snapshot`, `schedule_undo`, `keep_change`, `rollback`) |
| `core_logger.py` | The background logger (`pfw logger`): NFLOG netlink reader, `RotatingLog`, `logger_main`, DNS servers used, published-port watching; reading history for Live and Flagged, dismissed items |
| `core_install.py` | Install, update and uninstall: `installed_state`, `do_update`, `requirements`, `install_plan`, `do_install`, `do_uninstall` |
| `core_selftest.py` | The Test tab and `pfw test`: `run_selftest`, the probe run inside containers, saving and reporting results; `markdown()` for `pfw --markdown` |
| `checkup_detect.py` | Known services file (`/etc/pfw-services.conf`), the product list for detection (`_prod`), reading containers, host DNS, listening processes, IPv6 state, firewall script features |
| `checkup_web.py` | Is it a reverse proxy, a web server or a web UI: reads web server configs (`classify_web`, `read_web_config`), and `suggest_services` |
| `checkup_rules.py` | The Checkup findings: `checkup()` (every rule), acknowledged findings, `run_checkup` (used by the tab and `pfw checkup`) |
| `ui_base.py` | Colours, key names, drawing helpers (`put`, `box`, `hline`, `wrap`) |
| `ui_widgets.py` | `LineEdit` (text box with real cursor editing), `Field`, `Dialog`, `message`, `confirm`, `ListDialog`, `TextView`, `ListState`, `LiveTail`, the input format help (`FORMATS`), view names and status colours |
| `ui_apps.py` | `AppsView`: Apps list and details, add/edit/remove app, block/watch/pause, allow rules |
| `ui_live.py` | `LiveView`: Live and Flagged lists, pause/filter, the connection-details panel, allow from an event, dismiss |
| `ui_test.py` | `TestView`: Test tab, starting and cancelling the test in the background |
| `ui_checkup.py` | `CheckupView`: Checkup tab and finding details, Known services dialogs, reverse proxy and DNS questions |
| `ui_settings.py` | `SettingsView`: Settings list, editing a setting, address names, Markdown export, config check |
| `ui_app.py` | `App`: state, reload/tick, the side panel and actions list, generic `draw_list`, key handling and the main loop, `commit` with the 60 second undo, mode changes, quit, help |
| `ui_main.py` | Help text, install and uninstall dialogs, `tui()` (start-up and the Update offer), `main()` (command line) |
| `public-firewall` | The firewall script itself. `build.py` pastes it into `core_base.py` at `@@FIREWALL_SCRIPT@@` |

## Testing

Run the whole suite as root after building: `cd test && unshare -n bash test.sh`. It builds a
pretend network out of network namespaces (needs `nft`, `iproute2`, `nsenter`) and never touches
the real one. It tests `../dist/pfw` and `../src/public-firewall`, and runs the Checkup scenarios
in `checkup_test.py`.
