"""Check the package contract without running privileged operations."""
import subprocess
import sys
import xml.etree.ElementTree as ET

binary = sys.argv[1]
policy = ET.fromstring(subprocess.check_output([binary, "--print-policy"]))
seen = set()
for action in policy.findall("action"):
    annotations = {e.attrib["key"]: e.text for e in action.findall("annotate")}
    key = annotations["org.freedesktop.policykit.exec.argv1"]
    assert key and key not in seen
    seen.add(key)
    assert action.attrib["id"] == "io.github.catunlock.aegis." + key
    assert annotations["org.freedesktop.policykit.exec.path"] == "/usr/libexec/aegis-admin"
    assert action.findtext("defaults/allow_active") == "auth_admin"
    assert action.findtext("defaults/allow_any") == "no"
    assert action.findtext("defaults/allow_inactive") == "no"
    assert action.findtext("message") and action.findtext("description")
assert {"dns", "opensnitch", "tetragon", "audit-on", "audit-off", "bootstrap", "lsm"} <= seen
print(f"Se comprobaron {len(seen)} acciones de Polkit.")
