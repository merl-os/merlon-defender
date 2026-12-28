//! The messages of the daemon of OpenSnitch (`proto/ui.proto` in its repository), only with the
//! fields that are used here.
use prost::Message;
use std::collections::HashMap;

/// Of `Notification::action`: removes the rules with those names.
pub const DELETE_RULE: i32 = 9;
/// Adds a rule, or replaces the one with that name.
pub const CHANGE_RULE: i32 = 10;

/// It comes every second.
#[derive(Clone, PartialEq, Message)]
pub struct Ping {
    #[prost(uint64, tag = "1")]
    pub id: u64,
    #[prost(message, optional, tag = "2")]
    pub statistics: Option<Statistics>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Statistics {
    /// Those since the last time.
    #[prost(message, repeated, tag = "17")]
    pub events: Vec<Happened>,
}

/// A connection, and the rule that decided what to do with it.
#[derive(Clone, PartialEq, Message)]
pub struct Happened {
    #[prost(message, optional, tag = "2")]
    pub connection: Option<Connection>,
    #[prost(message, optional, tag = "3")]
    pub rule: Option<Rule>,
    /// Nanoseconds since 1970.
    #[prost(int64, tag = "4")]
    pub time: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct Connection {
    #[prost(string, tag = "1")]
    pub protocol: String,
    #[prost(string, tag = "4")]
    pub address: String,
    /// Empty if the daemon has not seen the DNS query.
    #[prost(string, tag = "5")]
    pub host: String,
    #[prost(uint32, tag = "6")]
    pub port: u32,
    #[prost(uint32, tag = "7")]
    pub user: u32,
    #[prost(uint32, tag = "8")]
    pub process: u32,
    #[prost(string, tag = "9")]
    pub path: String,
    #[prost(string, repeated, tag = "11")]
    pub arguments: Vec<String>,
    #[prost(map = "string, string", tag = "12")]
    pub environment: HashMap<String, String>,
}

#[derive(Clone, PartialEq, Eq, Message)]
pub struct Operator {
    /// `simple`, `regexp`, `network`, `lists` or `list`.
    #[prost(string, tag = "1")]
    pub kind: String,
    #[prost(string, tag = "2")]
    pub operand: String,
    #[prost(string, tag = "3")]
    pub data: String,
    #[prost(bool, tag = "4")]
    pub sensitive: bool,
    /// With `list`, all of them have to match.
    #[prost(message, repeated, tag = "5")]
    pub list: Vec<Operator>,
}

#[derive(Clone, PartialEq, Eq, Message)]
pub struct Rule {
    #[prost(int64, tag = "1")]
    pub created: i64,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    pub description: String,
    #[prost(bool, tag = "4")]
    pub enabled: bool,
    #[prost(bool, tag = "5")]
    pub precedence: bool,
    #[prost(bool, tag = "6")]
    pub unlogged: bool,
    #[prost(string, tag = "7")]
    pub action: String,
    /// `once`, `until restart`, `always` or a time such as `5m`.
    #[prost(string, tag = "8")]
    pub duration: String,
    #[prost(message, optional, tag = "9")]
    pub operator: Option<Operator>,
}

/// What the daemon says of itself when it connects.
#[derive(Clone, PartialEq, Message)]
pub struct Client {
    #[prost(uint64, tag = "1")]
    pub id: u64,
    #[prost(string, tag = "3")]
    pub version: String,
    /// `/etc/opensnitchd/default-config.json`.
    #[prost(string, tag = "5")]
    pub config: String,
    #[prost(message, repeated, tag = "7")]
    pub rules: Vec<Rule>,
}

/// An order for the daemon.
#[derive(Clone, PartialEq, Message)]
pub struct Notification {
    #[prost(uint64, tag = "1")]
    pub id: u64,
    #[prost(int32, tag = "4")]
    pub action: i32,
    #[prost(message, repeated, tag = "6")]
    pub rules: Vec<Rule>,
}

#[derive(Clone, PartialEq, Message)]
pub struct NotificationReply {
    #[prost(uint64, tag = "1")]
    pub id: u64,
    /// 0 if it went well.
    #[prost(int32, tag = "2")]
    pub code: i32,
    #[prost(string, tag = "3")]
    pub data: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct Alert {
    #[prost(uint64, tag = "1")]
    pub id: u64,
    /// 0 is an error, 1 a warning, and 2 only information.
    #[prost(int32, tag = "2")]
    pub kind: i32,
    #[prost(string, tag = "6")]
    pub text: String,
}
