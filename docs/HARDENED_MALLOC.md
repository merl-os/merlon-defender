# Optional build with hardened_malloc

On x86_64 Linux with glibc, this build links aegisctl, aegis-ui and aegis-watchd directly with
[hardened_malloc](https://github.com/GrapheneOS/hardened_malloc). aegis-run is left out. It changes neither LD_PRELOAD nor the
system loader, so games launched as separate executables do not inherit it.

From the root of the project, with the development dependencies of the project and the interface, Rust, GCC, Make, Git with SSH signatures,
OpenSSH, tar and binutils available:

```bash
git clone --branch 14 --depth 1 https://github.com/GrapheneOS/hardened_malloc.git ../hardened_malloc
cargo fetch --locked
bash scripts/build-hardened-aegis.sh ../hardened_malloc ../aegis-hardened
../aegis-hardened/bin/aegisctl --version
```

The output folder must be new. The script checks the signature of tag 14 and the commit identifier, extracts the code from Git
and builds it without CPU-specific optimisations. The C++ new/delete operators are turned off for compatibility with the
compiler used in the tests. Cargo uses the hardened profile and the dependencies downloaded before.

Keep the bin and lib/aegis folders together under the same private prefix. The script only builds the package. To update an
installation, first keep a copy of the executables, install the library and its licence before replacing the three binaries, and
restart the affected processes. A regular installation may replace those binaries and lose the optional link.

Check with `readelf -d` that libhardened_malloc.so is the first NEEDED dependency of each executable. To undo the change,
restore the three original executables and restart the processes before removing the library.
