// Linux only. Authorization runs before gocryptfs opens the plaintext handle.
package fusefrontend

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hanwen/go-fuse/v2/fuse"

	"github.com/rfjakob/gocryptfs/v2/internal/tlog"
)

type guard struct {
	app         string
	interactive bool
	prompt      sync.Mutex
	mu          sync.Mutex
	decisions   map[string]decision
	reported    map[string]bool
}
type decision struct {
	allow bool
	until time.Time
}

var validID = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)

var active *guard

func ConfigureGuard(dir string) {
	app := filepath.Base(dir)
	mode := os.Getenv("AEGIS_VAULT_ACCESS")
	if !validID.MatchString(app) || (mode != "strict" && mode != "interactive") {
		panic("missing or invalid vault policy")
	}
	active = &guard{app: app, interactive: mode == "interactive", decisions: make(map[string]decision), reported: make(map[string]bool)}
}

func ownerInfo(info []byte, app string) string {
	section, id, instance := "", "", ""
	for _, line := range strings.Split(string(info), "\n") {
		if strings.HasPrefix(line, "[") {
			section = line
			continue
		}
		if section == "[Application]" && strings.HasPrefix(line, "name=") {
			if id != "" {
				return ""
			}
			id = strings.TrimPrefix(line, "name=")
		}
		if section == "[Instance]" && strings.HasPrefix(line, "instance-id=") {
			if instance != "" {
				return ""
			}
			instance = strings.TrimPrefix(line, "instance-id=")
		}
	}
	if _, err := strconv.ParseUint(instance, 10, 64); err != nil || id != app {
		return ""
	}
	return instance
}

func (g *guard) owner(proc string) bool {
	mounts, err := os.ReadFile(proc + "/mountinfo")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(mounts), "\n") {
		if !strings.Contains(line, " /.flatpak-info ") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 7 || f[4] != "/.flatpak-info" || !strings.HasPrefix(f[5], "ro,") || !strings.Contains(line, " - tmpfs ") {
			return false
		}
		info, err := os.ReadFile(proc + "/root/.flatpak-info")
		if err != nil {
			return false
		}
		instance := ownerInfo(info, g.app)
		if instance == "" {
			return false
		}
		uid := os.Getuid()
		if uid == 0 {
			outer, err := strconv.Atoi(os.Getenv("AEGIS_OUTER_UID"))
			if err != nil || outer <= 0 {
				return false
			}
			uid = outer
		}
		record, err := os.ReadFile(fmt.Sprintf("/run/user/%d/.flatpak/%s/info", uid, instance))
		return err == nil && bytes.Equal(record, info)
	}
	return false
}

func identity(proc string) string {
	b, err := os.ReadFile(proc + "/stat")
	if err != nil {
		return ""
	}
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return ""
	}
	fields := strings.Fields(string(b[i+1:]))
	if len(fields) < 20 {
		return ""
	}
	ns, err := os.Readlink(proc + "/ns/mnt")
	if err != nil {
		return ""
	}
	exe, err := os.Readlink(proc + "/exe")
	if err != nil {
		return ""
	}
	return proc + ":" + fields[19] + ":" + ns + ":" + exe
}

func (g *guard) allow(pid uint32) bool {
	if pid == 0 {
		return false
	}
	proc := "/proc/" + strconv.FormatUint(uint64(pid), 10)
	key := identity(proc)
	if key == "" {
		return false
	}
	g.mu.Lock()
	d, ok := g.decisions[key]
	g.mu.Unlock()
	if ok && time.Now().Before(d.until) {
		return d.allow
	}
	allowed := g.owner(proc)
	ttl := 5 * time.Second
	if !allowed && g.interactive {
		if !g.prompt.TryLock() {
			return false
		}
		defer g.prompt.Unlock()
		exe, err := os.Readlink(proc + "/exe")
		if err != nil {
			return false
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		msg := fmt.Sprintf("¿Permitir a %s (PID %d) abrir archivos de %s durante 30 segundos?", strconv.QuoteToASCII(exe), pid, g.app)
		reply, err := ask(exec.CommandContext(ctx, "/usr/bin/kdialog", "--title", "AEGIS · Acceso a la bóveda", "--default", "deny", "--menu", msg, "deny", "Denegar", "allow", "Permitir 30 segundos"))
		allowed = err == nil && strings.TrimSpace(string(reply)) == "allow"
		ttl = 30 * time.Second
	}
	if key != identity(proc) {
		return false
	}
	g.mu.Lock()
	if len(g.decisions) >= 2048 {
		g.decisions = make(map[string]decision)
	}
	g.decisions[key] = decision{allowed, time.Now().Add(ttl)}
	g.mu.Unlock()
	return allowed
}

// Nobody has clicked to see this window, so KWin would leave it behind the others.
// The same as in crates/aegis-core/src/dialog.rs, which says why it does not take the keyboard.
const frontScript = `const front = w => {
if (!w || w.pid !== %d) return;
workspace.windowAdded.disconnect(front);
w.minimized = false;
w.desktops = [workspace.currentDesktop];
w.keepAbove = true;
workspace.raiseWindow(w);
if (!w.active) w.demandsAttention = true;
};
workspace.windowAdded.connect(front);
workspace.windowList().forEach(front);
`

func ask(dialog *exec.Cmd) ([]byte, error) {
	var reply bytes.Buffer
	dialog.Stdout = &reply
	if err := dialog.Start(); err != nil {
		return nil, err
	}
	loaded := make(chan func(), 1)
	go func() { loaded <- bringToFront(dialog.Process.Pid) }()
	err := dialog.Wait()
	(<-loaded)()
	return reply.Bytes(), err
}

// Returns what undoes it. Where there is no KWin nothing happens.
func bringToFront(pid int) func() {
	kwin := func(object, member string, args ...string) (string, error) {
		call := append([]string{"--user", "--auto-start=no", "--timeout=2", "call", "org.kde.KWin", object, "org.kde.kwin." + member}, args...)
		out, err := exec.Command("/usr/bin/busctl", call...).Output()
		return strings.TrimSpace(string(out)), err
	}
	file, err := os.CreateTemp(os.Getenv("XDG_RUNTIME_DIR"), "aegis-dialog-*.js")
	if err != nil {
		return func() {}
	}
	defer file.Close()
	name := filepath.Base(file.Name())
	fmt.Fprintf(file, frontScript, pid)
	if number, err := kwin("/Scripting", "Scripting", "loadScript", "ss", file.Name(), name); err == nil {
		_, _ = kwin("/Scripting/Script"+strings.TrimPrefix(number, "i "), "Script", "run")
	}
	return func() {
		_ = os.Remove(file.Name())
		_, _ = kwin("/Scripting", "Scripting", "unloadScript", "s", name)
	}
}

// Flatpak builds its loader cache before entering the application sandbox.
// Only temporary cache creation, the change of the active one and Flatpak's own cache reads are needed.
var cacheName = regexp.MustCompile(`^[a-f0-9]{64}(\.[A-Za-z0-9]{6}){0,2}~?$`)

// The first start after an update points .ld.so/active to the new cache. Flatpak moves the old link over
// an empty file of this name, which it creates, to read and remove its target.
var switchedLink = regexp.MustCompile(`^\.switched-symlink-[A-F0-9]{8}$`)

func flatpakLink(path string) bool {
	return filepath.Dir(path) == ".ld.so" && (filepath.Base(path) == "active" || switchedLink.MatchString(filepath.Base(path)))
}

func systemBinary(pid uint32, path string) bool {
	binary, err := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return false
	}
	trusted, err := os.Stat(path)
	return err == nil && os.SameFile(binary, trusted)
}
func (n *Node) permits(ctx context.Context, op, name string) bool {
	caller, ok := fuse.FromContext(ctx)
	if !ok || caller.Pid == 0 || active == nil {
		return false
	}
	allowed := n.allowed(caller, op, name)
	// The desktop looks at the attributes of every folder: it means nothing and hides the rest.
	if !allowed && op != "Getxattr" && op != "Listxattr" {
		active.report(caller.Pid, op)
	}
	return allowed
}

// The journal says what was denied and to which program, once for each. Never the name of the file:
// it is inside the vault, and the journal is not.
func (g *guard) report(pid uint32, op string) {
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		exe = "unknown program"
	}
	line := fmt.Sprintf("%s: denied %s to %s", g.app, op, strconv.QuoteToASCII(exe))
	g.mu.Lock()
	known := g.reported[line]
	if !known && len(g.reported) < 256 {
		g.reported[line] = true
	}
	full := len(g.reported) >= 256
	g.mu.Unlock()
	if !known && !full {
		tlog.Warn.Println(line)
	}
}

func (n *Node) allowed(caller *fuse.Caller, op, name string) bool {
	path := n.Path()
	if op == "Setattr" && filepath.Dir(path) == ".ld.so" && cacheName.MatchString(filepath.Base(path)) && strings.HasSuffix(path, "~") {
		exe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", caller.Pid))
		return strings.HasSuffix(exe, "/ldconfig")
	}
	if path == ".ld.so" && cacheName.MatchString(name) && strings.HasSuffix(name, "~") && (op == "Create" || op == "Rename") {
		exe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", caller.Pid))
		if strings.HasSuffix(exe, "/ldconfig") {
			return true
		}
	}
	if op == "Mkdir" && systemBinary(caller.Pid, "/usr/libexec/flatpak-portal") {
		return true
	}
	if (op == "Mkdir" || (op == "Readlink" && steamProfileLink(active.app, path))) && systemBinary(caller.Pid, "/usr/bin/bwrap") {
		return true
	}
	if systemBinary(caller.Pid, "/usr/bin/flatpak") {
		switch op {
		case "OpendirHandle", "Mkdir":
			return true
		case "Unlink", "Rename", "Symlink":
			return path == ".ld.so"
		case "Create":
			return path == ".ld.so" && switchedLink.MatchString(name)
		case "Open":
			return filepath.Dir(path) == ".ld.so" && cacheName.MatchString(filepath.Base(path))
		case "Readlink":
			return flatpakLink(path) || steamProfileLink(active.app, path) || steamRuntimeLink(active.app, path)
		}
	}
	return active.allow(caller.Pid)
}

// Steam persists its home directory. Flatpak resolves these top-level XDG
// symlinks before the sandbox has its own .flatpak-info.
func steamProfileLink(app, path string) bool {
	return app == "com.valvesoftware.Steam" && (path == "data" || path == "cache" || path == "config")
}

// Flatpak reproduces the selected Steam Linux Runtime's /etc symlinks in
// the nested sandbox. Restrict this to direct children of the runtime etc.
const runtimeRoot = `^\.local/share/Steam/(steamapps/common/SteamLinuxRuntime_[A-Za-z0-9_-]+|steamrt64/pv-runtime/steam-runtime-steamrt)/var/tmp-[A-Za-z0-9_-]+/usr/`

var steamEtc = regexp.MustCompile(runtimeRoot + `etc/[^/]+$`)
var steamRef = regexp.MustCompile(runtimeRoot + `\.ref$`)

func (n *Node) steamLock(ctx context.Context, flags uint32) bool {
	caller, ok := fuse.FromContext(ctx)
	return ok && caller.Pid != 0 && active != nil && active.app == "com.valvesoftware.Steam" && flags&3 == 0 && steamRef.MatchString(n.Path()) && systemBinary(caller.Pid, "/usr/bin/bwrap")
}

func steamRuntimeLink(app, path string) bool {
	return app == "com.valvesoftware.Steam" && steamEtc.MatchString(path)
}
