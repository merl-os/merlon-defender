use aegis_core::l10n::{mark, tr};
use aegis_core::model::Severity;
use aegis_core::vault_manager::{FlatpakAppVaultInfo, FlatpakVaultMode, MigrationStatus};

/// Why an application that runs while its vault is closed needs review.
pub(super) const APP_ONLY: &str =
    mark("Not mounted on the desktop. The application may still have access to the data.");

// Sort issues and suggestions before the rest of the catalogue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Status {
    /// The encryption was cut short and unencrypted data remains.
    Interrupted,
    Review,
    Encrypting,
    Recommended,
    Encrypted,
    Plain,
}

impl Status {
    pub(super) fn for_app(app: &FlatpakAppVaultInfo) -> Self {
        match app.migration {
            MigrationStatus::Interrupted => return Self::Interrupted,
            MigrationStatus::Running => return Self::Encrypting,
            MigrationStatus::None => {}
        }
        match app.mode {
            FlatpakVaultMode::DirectVault if app.mount_occupied => Self::Review,
            FlatpakVaultMode::DirectVault => Self::Encrypted,
            FlatpakVaultMode::Unprotected
                if app.recommended_to_encrypt && !app.suggestion_dismissed =>
            {
                Self::Recommended
            }
            FlatpakVaultMode::Unprotected => Self::Plain,
        }
    }

    pub(super) fn encrypted(self) -> bool {
        matches!(self, Self::Encrypted | Self::Review)
    }

    pub(super) fn matches(self, selected: u32) -> bool {
        match selected {
            1 => self.encrypted(),
            2 => !self.encrypted(),
            3 => self == Self::Recommended,
            _ => true,
        }
    }

    /// A recommendation is optional: its place in the list and its button already highlight it.
    pub(super) fn label(self, app: &FlatpakAppVaultInfo) -> (&'static str, Severity) {
        match self {
            Self::Interrupted => (tr("Encryption interrupted"), Severity::Warn),
            Self::Review => (tr("To review"), Severity::Warn),
            Self::Encrypting => (tr("Encrypting…"), Severity::NotApplicable),
            Self::Recommended => (tr("Encryption recommended"), Severity::NotApplicable),
            Self::Plain => (tr("Not encrypted"), Severity::NotApplicable),
            Self::Encrypted if app.vault_open => (tr("Encrypted · Open"), Severity::Ok),
            Self::Encrypted if app.running => (tr("Encrypted · App running"), Severity::Warn),
            Self::Encrypted => (tr("Encrypted"), Severity::Ok),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::example_app;
    use super::*;

    #[test]
    fn review_is_prioritized_and_counted_as_encrypted() {
        let mut app = example_app();
        app.recommended_to_encrypt = true;
        assert_eq!(Status::for_app(&app), Status::Encrypted);
        app.mount_occupied = true;
        let status = Status::for_app(&app);
        assert_eq!(status, Status::Review);
        assert!(status < Status::Recommended);
        assert!(status.matches(0) && status.matches(1));
        assert!(!status.matches(2) && !status.matches(3));
    }

    #[test]
    fn dismissing_a_recommendation_keeps_the_app_in_the_unencrypted_list() {
        let mut app = example_app();
        app.mode = FlatpakVaultMode::Unprotected;
        app.recommended_to_encrypt = true;
        let status = Status::for_app(&app);
        assert_eq!(status, Status::Recommended);
        assert!(status.matches(2) && status.matches(3));
        app.suggestion_dismissed = true;
        let status = Status::for_app(&app);
        assert_eq!(status, Status::Plain);
        assert!(status.matches(0) && status.matches(2));
        assert!(!status.matches(1) && !status.matches(3));
    }

    #[test]
    fn an_interrupted_encryption_comes_first_and_never_counts_as_encrypted() {
        let mut app = example_app();
        app.mount_occupied = true;
        for mode in [FlatpakVaultMode::DirectVault, FlatpakVaultMode::Unprotected] {
            app.mode = mode;
            app.migration = MigrationStatus::Interrupted;
            let status = Status::for_app(&app);
            assert_eq!(status, Status::Interrupted);
            assert!(status < Status::Review && !status.encrypted());
            assert_eq!(status.label(&app).1, Severity::Warn);
            app.migration = MigrationStatus::Running;
            assert_eq!(Status::for_app(&app), Status::Encrypting);
        }
    }
}
