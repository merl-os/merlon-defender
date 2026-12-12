use super::{
    OPENSNITCH_CONFIG_PATH, OpenSnitchAction, OpenSnitchDuration, OpenSnitchFirewallBackend,
    OpenSnitchLogLevel, OpenSnitchSettings, ProcMonitorMethod,
};
use serde_json::{Value, json};

/// Parses `OpenSnitchSettings` from `/etc/opensnitchd/default-config.json`.
pub fn parse_opensnitch_settings(json_text: &str) -> OpenSnitchSettings {
    let Ok(val) = serde_json::from_str::<Value>(json_text) else {
        return OpenSnitchSettings::default();
    };
    let mut s = OpenSnitchSettings::default();

    if let Some(a) = val
        .get("DefaultAction")
        .and_then(|v| v.as_str())
        .and_then(OpenSnitchAction::parse)
    {
        s.default_action = a;
    }
    if let Some(d) = val
        .get("DefaultDuration")
        .and_then(|v| v.as_str())
        .and_then(OpenSnitchDuration::parse)
    {
        s.default_duration = d;
    }
    if let Some(b) = val.get("InterceptUnknown").and_then(|v| v.as_bool()) {
        s.intercept_unknown = b;
    }
    if let Some(m) = val
        .get("ProcMonitorMethod")
        .and_then(|v| v.as_str())
        .and_then(ProcMonitorMethod::parse)
    {
        s.proc_monitor_method = m;
    }
    if let Some(fw) = val
        .get("Firewall")
        .and_then(|v| v.as_str())
        .and_then(OpenSnitchFirewallBackend::parse)
    {
        s.firewall_backend = fw;
    }
    if let Some(qb) = val
        .get("FwOptions")
        .and_then(|o| o.get("QueueBypass"))
        .and_then(|v| v.as_bool())
    {
        s.queue_bypass = qb;
    }
    if let Some(chk) = val
        .get("Rules")
        .and_then(|o| o.get("EnableChecksums"))
        .and_then(|v| v.as_bool())
    {
        s.enable_checksums = chk;
    }
    if let Some(fl) = val
        .get("Internal")
        .and_then(|o| o.get("FlushConnsOnStart"))
        .and_then(|v| v.as_bool())
    {
        s.flush_conns_on_start = fl;
    }
    if let Some(lvl) = val.get("LogLevel").and_then(|v| v.as_u64()) {
        s.log_level = OpenSnitchLogLevel::from_numeric(lvl);
    }

    s
}

/// Non-destructively merges `OpenSnitchSettings` into existing `default-config.json` content,
/// preserving all Server/TLS/Ebpf/Stats/Internal fields intact!
pub fn merge_opensnitch_config(
    existing_json: Option<&str>,
    settings: &OpenSnitchSettings,
) -> Result<String, String> {
    let mut root = match existing_json.filter(|s| !s.trim().is_empty()) {
        Some(raw) => serde_json::from_str::<Value>(raw)
            .map_err(|e| format!("Failed parsing existing {OPENSNITCH_CONFIG_PATH}: {e}"))?,
        None => json!({
            "Server": {
                "Address": "unix:///tmp/osui.sock",
                "LogFile": "/var/log/opensnitchd.log"
            },
            "LogUTC": true,
            "LogMicro": false,
            "FwOptions": {
                "ConfigPath": "/etc/opensnitchd/system-fw.json",
                "MonitorInterval": "15s",
                "QueueBypass": true
            },
            "Rules": {
                "Path": "/etc/opensnitchd/rules/",
                "EnableChecksums": false
            },
            "Internal": {
                "GCPercent": 100,
                "FlushConnsOnStart": true
            }
        }),
    };

    let Some(obj) = root.as_object_mut() else {
        return Err("OpenSnitch config root is not a JSON object".into());
    };

    obj.insert(
        "DefaultAction".into(),
        Value::String(settings.default_action.config_value().into()),
    );
    obj.insert(
        "DefaultDuration".into(),
        Value::String(settings.default_duration.config_value().into()),
    );
    obj.insert(
        "InterceptUnknown".into(),
        Value::Bool(settings.intercept_unknown),
    );
    obj.insert(
        "ProcMonitorMethod".into(),
        Value::String(settings.proc_monitor_method.config_value().into()),
    );
    obj.insert(
        "Firewall".into(),
        Value::String(settings.firewall_backend.config_value().into()),
    );
    obj.insert(
        "LogLevel".into(),
        Value::Number(settings.log_level.numeric().into()),
    );

    // Ensure nested objects exist before inserting nested flags
    if !obj.get("FwOptions").map(|v| v.is_object()).unwrap_or(false) {
        obj.insert("FwOptions".into(), json!({}));
    }
    if let Some(fw_opts) = obj.get_mut("FwOptions").and_then(|v| v.as_object_mut()) {
        fw_opts.insert("QueueBypass".into(), Value::Bool(settings.queue_bypass));
    }

    if !obj.get("Rules").map(|v| v.is_object()).unwrap_or(false) {
        obj.insert("Rules".into(), json!({}));
    }
    if let Some(rules_opts) = obj.get_mut("Rules").and_then(|v| v.as_object_mut()) {
        rules_opts.insert(
            "EnableChecksums".into(),
            Value::Bool(settings.enable_checksums),
        );
    }

    if !obj.get("Internal").map(|v| v.is_object()).unwrap_or(false) {
        obj.insert("Internal".into(), json!({}));
    }
    if let Some(internal_opts) = obj.get_mut("Internal").and_then(|v| v.as_object_mut()) {
        internal_opts.insert(
            "FlushConnsOnStart".into(),
            Value::Bool(settings.flush_conns_on_start),
        );
    }

    serde_json::to_string_pretty(&root)
        .map(|mut s| {
            s.push('\n');
            s
        })
        .map_err(|e| format!("Failed serializing OpenSnitch config JSON: {e}"))
}
