use super::{ServiceInfo, ServiceScope, ServicesReport};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateFilter {
    All,
    Active,
    Boot,
    Security,
    Failed,
    Disabled,
}

impl ServicesReport {
    /// Preserve report order and leave pagination to the caller.
    pub fn filtered(
        &self,
        scope: Option<ServiceScope>,
        state: StateFilter,
        query: &str,
    ) -> impl Iterator<Item = &ServiceInfo> {
        let needle = query.to_lowercase();
        self.services
            .iter()
            .filter(move |s| scope.is_none_or(|scope| scope == s.scope))
            .filter(move |s| match state {
                StateFilter::All => true,
                StateFilter::Active => s.active_state == "active",
                StateFilter::Boot => s.starts_on_boot,
                StateFilter::Security => s.is_security_service,
                StateFilter::Failed => s.active_state == "failed",
                StateFilter::Disabled => {
                    matches!(s.unit_file_state.as_str(), "disabled" | "masked")
                }
            })
            .filter(move |s| {
                needle.is_empty()
                    || s.unit.to_lowercase().contains(&needle)
                    || s.description.to_lowercase().contains(&needle)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combines_scope_state_and_search_without_reordering() {
        let system = ServiceInfo {
            unit: "dns.service".into(),
            scope: ServiceScope::System,
            active_state: "active".into(),
            sub_state: "running".into(),
            unit_file_state: "enabled".into(),
            starts_on_boot: true,
            description: "Resolución DNS".into(),
            is_security_service: true,
        };
        let user = ServiceInfo {
            scope: ServiceScope::User,
            active_state: "failed".into(),
            unit_file_state: "masked".into(),
            starts_on_boot: false,
            is_security_service: false,
            ..system.clone()
        };
        let report = ServicesReport {
            services: vec![system, user],
            ..Default::default()
        };
        let scopes = |scope, state, q: &str| {
            report
                .filtered(scope, state, q)
                .map(|s| s.scope)
                .collect::<Vec<_>>()
        };
        use ServiceScope::{System, User};
        assert_eq!(
            scopes(None, StateFilter::All, "DNS.SERVICE"),
            [System, User]
        );
        for state in [
            StateFilter::Boot,
            StateFilter::Active,
            StateFilter::Security,
        ] {
            assert_eq!(scopes(None, state, "LUCIÓN"), [System]);
            assert!(scopes(Some(User), state, "").is_empty());
        }
        for state in [StateFilter::Failed, StateFilter::Disabled] {
            assert_eq!(scopes(None, state, ""), [User]);
        }
        assert!(scopes(None, StateFilter::All, "missing").is_empty());
    }
}
