use super::*;

impl SystemEnv for SimLinuxEnv {
    fn root(&self) -> &Path {
        &self.root_dir
    }

    fn home_dir(&self) -> PathBuf {
        self.home.clone()
    }

    fn uid(&self) -> u32 {
        self.uid
    }

    fn env_var(&self, key: &str) -> Option<String> {
        match key {
            "HOME" => Some(self.home.display().to_string()),
            "USER" => Some(self.user.clone()),
            "XDG_SESSION_TYPE" => Some("wayland".into()),
            "AEGIS_ROOT" => Some(self.root_dir.display().to_string()),
            _ => None,
        }
    }

    fn command_exists(&self, program: &str) -> bool {
        self.state.lock().unwrap().available_cmds.contains(program)
    }

    fn run_cmd(&self, program: &str, args: &[&str]) -> Result<CmdOutput> {
        self.handle_cmd(program, args)
            .with_context(|| format!("SimLinuxEnv::run_cmd({program}, {args:?})"))
    }

    fn run_privileged(
        &self,
        program: &str,
        args: &[&str],
        _prefer_pkexec: bool,
    ) -> Result<CmdOutput> {
        self.handle_cmd(program, args)
            .with_context(|| format!("SimLinuxEnv::run_privileged({program}, {args:?})"))
    }

    fn service_is_active(&self, unit: &str, user: bool) -> bool {
        let st = self.state.lock().unwrap();
        let normalized = if unit.contains('.') {
            unit.to_string()
        } else {
            format!("{unit}.service")
        };
        if user {
            st.active_user_units.contains(&normalized)
        } else {
            st.active_sys_units.contains(&normalized)
        }
    }

    fn http_request(&self, addr: &str, _method: &str, path: &str) -> Result<(u16, String)> {
        let st = self.state.lock().unwrap();
        if addr == "127.0.0.1:4000" && path == "/api/blocking/status" {
            if st.active_sys_units.contains("blocky.service") {
                return Ok((
                    200,
                    r#"{"enabled":true,"disabledGroups":[],"autoEnableInSec":0}"#.into(),
                ));
            }
            bail!("Connection refused: blocky.service inactive");
        }
        bail!("Unhandled http_request {addr}{path}")
    }
}
