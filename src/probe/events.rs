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
    "media_down",
    "media_up",
    "remote_access_down",
    "remote_access_up",
    "invite_accepted",
    "invite_approved",
    "invite_declined",
    "invite_cancelled",
    "invite_expired",
    "cpu_high",
    "memory_high",
    "disk_low",
    "temperature_high",
    "host_down",
    "host_up",
    "power_battery",
    "power_mains",
    "battery_low",
    "disk_filling",
    "disk_failing",
    "restart_needed",
    "clock_off",
    "listening_new",
    "test",
];

/// The kinds by topic, in plain words, for choosing which a notification sends.
pub const GROUPS: &[(&str, &[&str])] = &[
    ("Internet", &["link_down", "link_up", "latency_high", "loss_high", "speed_below", "wan_down", "wan_up"]),
    ("Public address", &["ip_changed", "ipv6_changed", "ddns_updated", "ddns_failed"]),
    ("Services and containers", &["service_down", "service_up", "container_down", "container_up"]),
    ("Plex and Jellyfin", &["media_down", "media_up", "remote_access_down", "remote_access_up"]),
    ("Home network", &["new_device", "rogue_dhcp", "network_device_down", "network_device_up"]),
    ("DNS", &["resolver_changed", "dns_tampering", "blocking_paused", "blocking_resumed"]),
    ("Security", &["port_open", "probe_exposed", "cert_expiring", "cert_issued", "cert_unexpected"]),
    (
        "Power",
        &["ups_on_battery", "ups_on_mains", "ups_low_battery", "power_battery", "power_mains", "battery_low"],
    ),
    (
        "Machines",
        &[
            "cpu_high",
            "memory_high",
            "disk_low",
            "disk_filling",
            "disk_failing",
            "temperature_high",
            "restart_needed",
            "clock_off",
            "listening_new",
            "host_down",
            "host_up",
        ],
    ),
    (
        "People",
        &["invite_accepted", "invite_approved", "invite_declined", "invite_cancelled", "invite_expired"],
    ),
    ("Providers and the probe", &["provider_incident", "provider_ok", "config_changed"]),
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

/// A short title for a kind of event, for notifications and for choosing them.
pub fn title_for(kind: &str) -> &'static str {
    match kind {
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
        "speed_below" => "Internet slower than it should be",
        "wan_down" => "Internet line down",
        "wan_up" => "Internet line back",
        "network_device_down" => "Network device offline",
        "network_device_up" => "Network device back",
        "container_down" => "Container in trouble",
        "container_up" => "Container running again",
        "ups_on_battery" => "Power cut: on battery",
        "ups_on_mains" => "Power back",
        "ups_low_battery" => "UPS battery low",
        "media_down" => "Media server down",
        "media_up" => "Media server back",
        "remote_access_down" => "Plex remote access down",
        "remote_access_up" => "Plex remote access back",
        "invite_accepted" => "Someone is waiting to join",
        "invite_approved" => "Someone joined",
        "invite_declined" => "Invite declined",
        "invite_cancelled" => "Invite cancelled",
        "invite_expired" => "Invite ran out",
        "cpu_high" => "Processor busy",
        "memory_high" => "Memory nearly full",
        "disk_low" => "Disk nearly full",
        "temperature_high" => "Running hot",
        "host_down" => "Machine stopped reporting",
        "host_up" => "Machine reporting again",
        "power_battery" => "On battery",
        "power_mains" => "Back on mains power",
        "battery_low" => "Battery low",
        "disk_filling" => "Disk filling up",
        "disk_failing" => "Disk failing",
        "restart_needed" => "Restart needed",
        "clock_off" => "Clock is wrong",
        "listening_new" => "New port open",
        "test" => "Test from Dotquad Probe",
        _ => "Dotquad Probe",
    }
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
        title_for(self.kind)
    }

    /// Whether this is something to act on, for notification priority.
    pub fn is_bad(&self) -> bool {
        is_bad_kind(self.kind)
    }
}

/// Whether a kind of event is a problem, not news.
pub fn is_bad_kind(kind: &str) -> bool {
    matches!(
        kind,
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
            | "speed_below"
            | "wan_down"
            | "network_device_down"
            | "container_down"
            | "ups_on_battery"
            | "ups_low_battery"
            | "media_down"
            | "remote_access_down"
            | "cpu_high"
            | "memory_high"
            | "disk_low"
            | "disk_filling"
            | "disk_failing"
            | "temperature_high"
            | "host_down"
            | "battery_low"
            | "clock_off"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_has_a_title_and_a_topic() {
        for k in KINDS.iter().filter(|k| **k != "test") {
            assert_ne!(Event::new(k, "x", "y").title(), "Dotquad Probe", "{k} has no title");
            assert_eq!(GROUPS.iter().filter(|(_, ks)| ks.contains(k)).count(), 1, "{k} needs one topic");
        }
    }

    #[test]
    fn a_failing_disk_is_a_problem_and_a_new_device_isnt() {
        for k in ["disk_failing", "disk_low", "host_down", "temperature_high", "service_down"] {
            assert!(is_bad_kind(k), "{k}");
        }
        for k in ["new_device", "host_up", "power_mains", "restart_needed", "test"] {
            assert!(!is_bad_kind(k), "{k}");
        }
    }
}
