//! Which program a process really is.
//!
//! Its name and the path that `/proc` gives prove nothing: anybody can call a program `git`, or give it
//! a file system of its own where it is `/usr/bin/git`. What counts is that the file that runs is the
//! same one that the administrator has installed here.
use super::policy::own_programs;
use crate::env::SystemEnv;
use std::path::Path;

/// Where a system leaves its programs, for a process that sees them somewhere else.
const FOLDERS: &[&str] = &["/usr/bin", "/usr/libexec", "/usr/lib", "/usr/local/bin"];
/// Those that are a script: the file that runs is that of its interpreter. The name of the process is
/// all there is to know them, and it is only believed for these.
const SCRIPTS: &[&str] = &[
    "aws", "flit", "npm", "npx", "pnpm", "poetry", "twine", "yarn",
];
const INTERPRETERS: &[&str] = &["node", "python"];

/// The name of the program of a process, if it is one of the system or of Security.
pub(super) fn identify(
    env: &dyn SystemEnv,
    proc_dir: &Path,
    comm: &str,
    exe: &str,
) -> Option<String> {
    let running = env.running_program(proc_dir)?;
    let deleted = exe.strip_suffix(" (deleted)");
    let path = Path::new(deleted.unwrap_or(exe));
    let name = path.file_name()?.to_str()?;

    let ours = || {
        own_programs(env, &env.real_home())
            .iter()
            .any(|own| Path::new(own) == path)
    };
    let known = if deleted.is_some() {
        // An update has replaced it. Where it was is only known if it sees the same files as we do.
        let system = running.uid == 0 && path.parent().is_some_and(|dir| env.is_protected(dir));
        (system || ours()) && same_files(env, proc_dir)
    } else {
        let is = |path: &Path| env.file_id(path) == Some(running.id);
        std::iter::once(path.to_owned())
            .chain(FOLDERS.iter().map(|folder| Path::new(folder).join(name)))
            .any(|path| env.is_protected(&path) && is(&path))
            || (is(path) && ours())
    };
    if !known {
        return None;
    }
    let comm = comm.trim();
    let script = INTERPRETERS
        .iter()
        .any(|program| name.starts_with(program))
        .then(|| comm.split_whitespace().next())
        .flatten()
        .filter(|script| SCRIPTS.contains(script));
    Some(script.unwrap_or(name).to_owned())
}

fn same_files(env: &dyn SystemEnv, proc_dir: &Path) -> bool {
    let namespace = |dir: &Path| env.read_link(&dir.join("ns/mnt")).ok();
    let own = namespace(Path::new("/proc/self"));
    own.is_some() && own == namespace(proc_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::RealEnv;
    use std::fs;
    use std::process::{Child, Command, Stdio};

    /// It waits for its input, after changing what it calls itself.
    fn start(command: &mut Command, script: &str) -> Child {
        command
            .args(["-c", &format!("{script}; echo ready; read x")])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }

    fn is_ready(child: &mut Child) -> bool {
        use std::io::{BufRead, BufReader};
        let mut line = String::new();
        let mut out = BufReader::new(child.stdout.as_mut().unwrap());
        out.read_line(&mut line).is_ok() && line.trim() == "ready"
    }

    fn name_of(child: &Child) -> Option<String> {
        let dir = Path::new("/proc").join(child.id().to_string());
        let comm = fs::read_to_string(dir.join("comm")).unwrap();
        let exe = fs::read_link(dir.join("exe")).unwrap();
        identify(&RealEnv, &dir, &comm, &exe.to_string_lossy())
    }

    fn end(mut child: Child) {
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn a_program_is_not_what_it_calls_itself() {
        let bash = Path::new("/usr/bin/bash");
        if !RealEnv.is_protected(bash) {
            return;
        }
        let rename = "echo git > /proc/$$/comm";
        let mut real = start(&mut Command::new(bash), rename);
        assert!(is_ready(&mut real));
        assert_eq!(name_of(&real).as_deref(), Some("bash"));
        end(real);

        let folder = tempfile::tempdir().unwrap();
        for name in ["git", "aegis/python3"] {
            let copy = folder.path().join(name);
            fs::create_dir_all(copy.parent().unwrap()).unwrap();
            // Not from here: another test that started a program meanwhile would keep the copy open
            // for writing, and it could not be run.
            let copied = Command::new("/usr/bin/cp").arg(bash).arg(&copy).status();
            assert!(copied.unwrap().success());
            let mut false_one = start(&mut Command::new(&copy), rename);
            assert!(is_ready(&mut false_one));
            assert_eq!(name_of(&false_one), None);
            end(false_one);
        }

        // With other files over those of the system, its path is the right one and the file is not.
        let copy = folder.path().join("git");
        let mount = format!(
            "mount --bind {} /usr/bin/env && exec /usr/bin/env -c 'echo ready; read x'",
            copy.display()
        );
        let mut hidden = Command::new("/usr/bin/unshare");
        let mut hidden = hidden
            .args(["--map-root-user", "--mount", "/usr/bin/bash", "-c", &mount])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        // Not every system lets an account do it.
        if is_ready(&mut hidden) {
            assert_eq!(name_of(&hidden), None);
        }
        end(hidden);
    }
}
