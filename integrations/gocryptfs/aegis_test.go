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
