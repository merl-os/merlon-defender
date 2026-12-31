package fusefrontend

import (
	"os"
	"testing"
)

func TestAegisOwner(t *testing.T) {
	info := []byte("[Application]\nname=org.example.App\n[Instance]\ninstance-id=42\n")
	if ownerInfo(info, "org.example.App") != "42" || ownerInfo(info, "org.example.Other") != "" || ownerInfo(append(info, []byte("instance-id=43\n")...), "org.example.App") != "" {
		t.Fatal("ambiguous app identity")
	}
	g := guard{app: "org.example.App", decisions: make(map[string]decision)}
	if g.allow(0) || g.allow(uint32(os.Getpid())) {
		t.Fatal("unidentified requester accepted")
	}
}

func TestAegisSteamProfileLinks(t *testing.T) {
	const steam = "com.valvesoftware.Steam"
	for _, path := range []string{"config", "data", "cache"} {
		if !steamProfileLink(steam, path) || steamProfileLink("org.example.Other", path) || steamProfileLink(steam, "nested/"+path) {
			t.Fatal(path)
		}
	}
	for _, path := range []string{"", "config/other", "data2", ".local/share"} {
		if steamProfileLink(steam, path) {
			t.Fatal(path)
		}
	}
}

func TestAegisSteamRuntimeLinks(t *testing.T) {
	const steam = "com.valvesoftware.Steam"
	const base = ".local/share/Steam/steamapps/common/SteamLinuxRuntime_4/var/tmp-8FVUZ3/usr/"
	if !steamRuntimeLink(steam, ".local/share/Steam/steamrt64/pv-runtime/steam-runtime-steamrt/var/tmp-O4DQZ3/usr/etc/ld.so.conf") {
		t.Fatal("missing Steam client runtime link")
	}
	if !steamRef.MatchString(base+".ref") || steamRef.MatchString(base+"etc/.ref") || steamRef.MatchString("data/.ref") {
		t.Fatal("unexpected lock path")
	}
	if !steamRuntimeLink(steam, base+"etc/os-release") {
		t.Fatal("missing SteamRT link")
	}
	for _, p := range []string{base + "etc/subdir/file", base + "bin/tool", "etc/os-release", "config/settings", base + "etc/"} {
		if steamRuntimeLink(steam, p) {
			t.Fatal(p)
		}
	}
	if steamRuntimeLink("org.example.Other", base+"etc/os-release") {
		t.Fatal("wrong owner")
	}
}

func TestAegisFlatpakLinks(t *testing.T) {
	for _, p := range []string{".ld.so/active", ".ld.so/.switched-symlink-0A1B2C3D"} {
		if !flatpakLink(p) {
			t.Fatal(p)
		}
	}
	for _, p := range []string{"active", ".switched-symlink-0A1B2C3D", ".ld.so/x/active", ".ld.so/.switched-symlink-", ".ld.so/.switched-symlink-0A1B2C3D/x", "config/.switched-symlink-0A1B2C3D"} {
		if flatpakLink(p) {
			t.Fatal(p)
		}
	}
}
