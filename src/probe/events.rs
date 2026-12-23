//! The one event list, shared by the status page, the JSON API, webhooks and (later) the app.

use serde::Serialize;

/// Every kind the spec names, and the ones the later checks added. Probe 0.5 raises all but
/// `speed_below`, which comes with the speed test.
pub const KINDS: &[&str] = &[
    "ip_changed",
    "ipv6_changed",
    "latency_high",
    "loss_high",
    "link_down",
    "link_up",
    "service_down",
    "service_up",
    "cert_expiring",
    "ddns_updated",
    "ddns_failed",
    "resolver_changed",
    "dns_tampering",
    "new_device",
    "rogue_dhcp",
    "provider_incident",
    "provider_ok",
    "speed_below",
    "port_open",
    "probe_exposed",
    "cert_issued",
    "cert_unexpected",
    "blocking_paused",
    "blocking_resumed",
    "wan_down",
    "wan_up",
    "network_device_down",
    "network_device_up",
    "container_down",
    "container_up",
    "ups_on_battery",
    "ups_on_mains",
    "ups_low_battery",
    "config_changed",
];

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Event {
    /// Set when stored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    /// Unix seconds.
    pub at: i64,
    pub kind: &'static str,
    /// What it's about: an anchor, a service's name, a host or a record.
    pub target: String,
    /// One plain sentence, for people.
    pub message: String,
    /// The details, for scripts.
    pub data: serde_json::Value,
}

impl Event {
    pub fn new(kind: &'static str, target: impl Into<String>, message: impl Into<String>) -> Event {
        debug_assert!(KINDS.contains(&kind), "unknown event kind {kind}");
        Event {
            id: None,
            at: super::now(),
            kind,
            target: target.into(),
            message: message.into(),
            data: serde_json::Value::Null,
        }
    }

    pub fn with(mut self, data: serde_json::Value) -> Event {
        self.data = data;
        self
    }

    /// A short title for notifications.
    pub fn title(&self) -> &'static str {
        match self.kind {
            "ip_changed" => "Public IPv4 changed",
            "ipv6_changed" => "Public IPv6 changed",
            "latency_high" => "Latency is high",
            "loss_high" => "Packet loss",
            "link_down" => "Connection down",
            "link_up" => "Connection back",
            "service_down" => "Service down",
            "service_up" => "Service back",
            "cert_expiring" => "Certificate expiring",
            "ddns_updated" => "DNS record updated",
            "ddns_failed" => "DNS record not updated",
            "resolver_changed" => "DNS resolver changed",
            "dns_tampering" => "DNS answers rewritten",
            "provider_incident" => "Provider incident",
            "provider_ok" => "Provider back to normal",
            "new_device" => "New device",
            "rogue_dhcp" => "Another DHCP server",
            "port_open" => "Port open to the internet",
            "probe_exposed" => "Probe reachable from the internet",
            "cert_issued" => "Certificate issued",
            "cert_unexpected" => "Unexpected certificate",
            "blocking_paused" => "DNS blocking paused",
            "blocking_resumed" => "DNS blocking back on",
            "config_changed" => "Probe settings changed",
            _ => "Dotquad Probe",
        }
    }

    /// Whether this is something to act on, for notification priority.
    pub fn is_bad(&self) -> bool {
        matches!(
            self.kind,
            "latency_high"
                | "loss_high"
                | "link_down"
                | "service_down"
                | "cert_expiring"
                | "ddns_failed"
                | "dns_tampering"
                | "provider_incident"
                | "rogue_dhcp"
                | "port_open"
                | "probe_exposed"
                | "cert_unexpected"
        )
    }
}
