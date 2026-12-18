# Builds dist/pfw: one stdlib-only file made by joining the modules in src/ in this order.
# They share one namespace (no imports between them), so anything defined in one is usable in all.
# See README.md in this folder for which module holds what.
import os
d = os.path.dirname(os.path.abspath(__file__))
MODULES = [
    "core_base.py", "core_system.py", "core_logger.py", "core_install.py", "core_selftest.py",
    "checkup_detect.py", "checkup_web.py", "checkup_rules.py",
    "ui_base.py", "ui_widgets.py",
    "ui_apps.py", "ui_live.py", "ui_test.py", "ui_checkup.py", "ui_settings.py", "ui_app.py",
    "ui_main.py",
]
fwscript = open(f"{d}/src/public-firewall").read()
assert "'''" not in fwscript
parts = [open(f"{d}/src/{m}").read() for m in MODULES]
assert sum(p.count("@@FIREWALL_SCRIPT@@") for p in parts) == 1
out = "".join(parts).replace("@@FIREWALL_SCRIPT@@", fwscript)
os.makedirs(f"{d}/dist", exist_ok=True)
open(f"{d}/dist/pfw", "w").write(out)
os.chmod(f"{d}/dist/pfw", 0o755)
print("built dist/pfw", len(out.splitlines()), "lines")
