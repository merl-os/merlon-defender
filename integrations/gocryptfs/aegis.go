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
)

type guard struct {
	app         string
	interactive bool
	prompt      sync.Mutex
	mu          sync.Mutex
	decisions   map[string]decision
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
	active = &guard{app: app, interactive: mode == "interactive", decisions: make(map[string]decision)}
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
		reply, err := exec.CommandContext(ctx, "/usr/bin/kdialog", "--title", "AEGIS · Acceso a la bóveda", "--default", "deny", "--menu", msg, "deny", "Denegar", "allow", "Permitir 30 segundos").Output()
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

// Flatpak builds its loader cache before entering the application sandbox.
// Only temporary cache creation and Flatpak's own cache reads are needed.
var cacheName = regexp.MustCompile(`^[a-f0-9]{64}(\.[A-Za-z0-9]{6}){0,2}~?$`)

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
		case "Open":
			return filepath.Dir(path) == ".ld.so" && cacheName.MatchString(filepath.Base(path))
		case "Readlink":
			return path == ".ld.so/active" || steamProfileLink(active.app, path) || steamRuntimeLink(active.app, path)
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
