"""Insert checks in the pinned gocryptfs forward filesystem only."""
from pathlib import Path
import re

base = Path("internal/fusefrontend")
for filename, methods in {
    "node_open_create.go": "Open Create",
    "file_dir_ops.go": "OpendirHandle",
    "node_dir_ops.go": "Mkdir Rmdir",
    "node.go": "Link Symlink Setattr Unlink Rename Mknod Readlink",
    "node_xattr.go": "Setxattr Removexattr Getxattr Listxattr",
}.items():
    path = base / filename
    text = path.read_text()
    for method in methods.split():
        result = {
            "Mkdir": "nil, syscall.EACCES",
            "Rmdir": "syscall.EACCES",
            "Setxattr": "syscall.EACCES",
            "Removexattr": "syscall.EACCES",
            "Getxattr": "0, syscall.EACCES",
            "Listxattr": "0, syscall.EACCES",
        }.get(method)
        deny = "return " + result if result else "errno=syscall.EACCES; return"
        arg = "name" if method in {"Create", "Unlink", "Symlink", "Mkdir", "Rename"} else '""'
        check = f'n.permits(ctx, "{method}", {arg})'
        if method == "Open":
            check = f'(n.steamLock(ctx,flags) || {check})'
        if method == "Rename":
            check = f'  ({check} && (newParent.EmbeddedInode() == &n.Inode || n.permits(ctx,"move","")))'
        regex = rf"^func \(n \*Node\) {method}\(ctx context.Context.*\{{\n"
        text, count = re.subn(regex, lambda m: m[0] + f'    if !{check} {{ {deny} }}\n', text, flags=re.M)
        if count != 1:
            raise RuntimeError(method)
    path.write_text(text)
