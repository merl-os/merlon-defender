//! Programs that the user builds and installs in `~/.local/bin`, which are not news.
//!
//! The name of a program proves nothing, so it is not looked at alone: what is installed has to be,
//! byte for byte, what one of the folders that the user has chosen has just built.
use super::config::{load_edr_config_with_env, save_edr_config_with_env};
use crate::env::{RealEnv, SystemEnv};
use crate::l10n::tr;
use crate::model::ActionOutcome;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

/// Where a project leaves what it installs. Nothing else in its folder counts, because what it
/// downloads (`node_modules`, sources of others) is there too.
const OUTPUTS: &[&str] = &["build/stage/bin", "target/release"];

/// The program that one of `folders`, or a project right inside it, has built and is now in `installed`.
pub fn built_in_project(folders: &[String], installed: &Path) -> Option<PathBuf> {
    let name = installed.file_name()?;
    folders.iter().find_map(|folder| {
        let folder = Path::new(folder).canonicalize().ok()?;
        let inside = std::fs::read_dir(&folder).ok()?.flatten();
        std::iter::once(folder.clone())
            .chain(inside.map(|entry| entry.path()))
            .flat_map(|project| OUTPUTS.iter().map(move |output| project.join(output)))
            .filter_map(|output| output.join(name).canonicalize().ok())
            // A link may leave the folder that was chosen.
            .find(|built| built.starts_with(&folder) && same_content(built, installed))
    })
}

fn same_content(one: &Path, other: &Path) -> bool {
    let compare = || -> std::io::Result<bool> {
        let (one, other) = (File::open(one)?, File::open(other)?);
        let (first, second) = (one.metadata()?, other.metadata()?);
        if !first.is_file() || !second.is_file() || first.len() != second.len() {
            return Ok(false);
        }
        let mut left = first.len();
        let (mut one, mut other) = (BufReader::new(one), BufReader::new(other));
        let (mut a, mut b) = ([0; 65536], [0; 65536]);
        while left > 0 {
            let size = left.min(a.len() as u64) as usize;
            one.read_exact(&mut a[..size])?;
            other.read_exact(&mut b[..size])?;
            if a[..size] != b[..size] {
                return Ok(false);
            }
            left -= size as u64;
        }
        Ok(true)
    };
    compare().unwrap_or(false)
}

pub fn add_project_folder(folder: &str) -> ActionOutcome {
    add_project_folder_with_env(folder, &RealEnv)
}

pub fn add_project_folder_with_env(folder: &str, env: &dyn SystemEnv) -> ActionOutcome {
    let refuse = |message: &str| ActionOutcome {
        action_id: "edr-project-folder".into(),
        success: false,
        message: message.into(),
    };
    let path = Path::new(folder.trim());
    if !path.is_absolute() {
        return refuse(tr("Write the whole path of the folder."));
    }
    let Ok(path) = env.resolve_path(path).canonicalize() else {
        return refuse(tr("That folder does not exist."));
    };
    if !path.is_dir() {
        return refuse(tr("That folder does not exist."));
    }
    let home = env.resolve_path(&env.home_dir());
    let home = home.canonicalize().unwrap_or(home);
    // Anything could leave a program in there.
    if home.starts_with(&path) || path.starts_with(home.join(".local")) {
        return refuse(tr(
            "Choose the folder of your projects, not your whole personal folder.",
        ));
    }
    let shared = ["/tmp", "/var/tmp", "/dev/shm"];
    if env.root() == Path::new("/") && shared.iter().any(|dir| path.starts_with(dir)) {
        return refuse(tr(
            "Any program can write in that folder. Choose another one.",
        ));
    }
    let mut cfg = load_edr_config_with_env(env);
    let path = path.to_string_lossy().into_owned();
    if !cfg.project_folders.contains(&path) {
        cfg.project_folders.push(path);
        cfg.project_folders.sort();
    }
    save_edr_config_with_env(&cfg, env)
}

pub fn remove_project_folder(folder: &str) -> ActionOutcome {
    remove_project_folder_with_env(folder, &RealEnv)
}

pub fn remove_project_folder_with_env(folder: &str, env: &dyn SystemEnv) -> ActionOutcome {
    let given = folder.trim();
    // It may not exist any more, and then it is known by what was written.
    let real = env.resolve_path(Path::new(given)).canonicalize().ok();
    let mut cfg = load_edr_config_with_env(env);
    cfg.project_folders
        .retain(|saved| saved != given && Some(Path::new(saved)) != real.as_deref());
    save_edr_config_with_env(&cfg, env)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::ChrootFsEnv;
    use std::fs;

    fn root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("aegis-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root.canonicalize().unwrap()
    }

    fn write(path: PathBuf, content: &[u8]) -> PathBuf {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn only_what_a_project_has_built_is_known() {
        let root = root("projects");
        let projects = root.join("projects");
        let folders = [projects.to_string_lossy().into_owned()];
        let known = |path: &Path| built_in_project(&folders, path);

        let program = vec![7; 200_000];
        let mut other = program.clone();
        *other.last_mut().unwrap() = 8;
        let built = write(projects.join("terminal/build/stage/bin/terminal"), &program);
        let installed = write(root.join("bin/terminal"), &program);
        assert_eq!(known(&installed), Some(built));
        // The same name, and even the same size, are not enough.
        assert_eq!(known(&write(root.join("bin/terminal"), &other)), None);
        assert_eq!(
            known(&write(root.join("bin/terminal"), &program[1..])),
            None
        );
        // Neither is the content with another name.
        assert_eq!(known(&write(root.join("bin/sudo"), &program)), None);
        assert_eq!(built_in_project(&[], &root.join("bin/sudo")), None);

        // The folder may be the project itself.
        write(projects.join("target/release/tool"), b"tool");
        assert!(known(&write(root.join("bin/tool"), b"tool")).is_some());

        // What a project downloads is not what it builds, and a link does not bring things in.
        write(projects.join("web/node_modules/x/bin/evil"), b"evil");
        write(root.join("downloads/evil"), b"evil");
        let evil = write(root.join("bin/evil"), b"evil");
        assert_eq!(known(&evil), None);
        let link = projects.join("terminal/build/stage/bin/evil");
        std::os::unix::fs::symlink(root.join("downloads/evil"), link).unwrap();
        assert_eq!(known(&evil), None);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_folder_where_anything_ends_up_is_refused() {
        let root = root("project-folders");
        let env = ChrootFsEnv::new(root.clone(), true, Some("tester"));
        let home = env.home_dir();
        for folder in ["Projects", ".local/bin"] {
            fs::create_dir_all(env.resolve_path(&home.join(folder))).unwrap();
        }
        let add = |path: &Path| add_project_folder_with_env(&path.to_string_lossy(), &env).success;
        assert!(!add(&home));
        assert!(!add(home.parent().unwrap()));
        assert!(!add(&home.join(".local/bin")));
        assert!(!add(&home.join("missing")));
        assert!(!add(Path::new("Projects")));
        assert!(load_edr_config_with_env(&env).project_folders.is_empty());

        let projects = home.join("Projects");
        assert!(add(&projects) && add(&projects));
        assert_eq!(load_edr_config_with_env(&env).project_folders.len(), 1);
        assert!(remove_project_folder_with_env(&projects.to_string_lossy(), &env).success);
        assert!(load_edr_config_with_env(&env).project_folders.is_empty());
        fs::remove_dir_all(root).unwrap();
    }
}
