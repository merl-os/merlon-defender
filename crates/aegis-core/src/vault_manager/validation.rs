

pub(super) fn validate_vault_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 32 {
        return Err("Vault name must be 1–32 characters.".into());
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("Vault name may only contain letters, numbers, '-' or '_'.".into());
    }
    Ok(())
}

pub fn validate_flatpak_id(app_id: &str) -> Result<(), String> {
    if app_id.len() < 3 || app_id.len() > 128 {
        return Err("Flatpak App ID must be 3–128 characters.".into());
    }
    if !app_id.contains('.')
        || app_id.starts_with('.')
        || app_id.ends_with('.')
        || app_id.contains("..")
    {
        return Err(format!(
            "Invalid Flatpak App ID '{app_id}' (expected reverse-DNS format like org.telegram.desktop)."
        ));
    }
    if !app_id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
    {
        return Err(format!(
            "Flatpak App ID '{app_id}' contains unsupported characters."
        ));
    }
    Ok(())
}
