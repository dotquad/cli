//! NUT: a UPS through upsd (Network UPS Tools), read every minute over its plain-text protocol
//! on port 3493. Battery charge, load, time left, and whether it's running on battery.
//! `ups_on_battery`, `ups_on_mains` and `ups_low_battery` follow the change from a known state.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use serde_json::json;

use super::config::Nut;
use super::events::Event;
use super::{Probe, live, now};

pub fn check(p: &Probe, cfg: &Nut) -> live::Nut {
    let at = now();
    let mut n =
        live::Nut { host: format!("{}:{}", cfg.host, cfg.port), checked_at: Some(at), ..Default::default() };
    match read_upsd(cfg) {
        Ok(list) => n.ups = list,
        Err(e) => n.error = Some(format!("Couldn't read NUT at {} ({e}).", n.host)),
    }
    let before = p.live.lock().unwrap().integrations.nut.clone();
    if let Some(b) = &before {
        for e in changes(b, &n) {
            p.emit(e);
        }
    }
    n
}

struct Conn {
    w: TcpStream,
    r: BufReader<TcpStream>,
}

impl Conn {
    fn line(&mut self) -> Result<String, String> {
        let mut line = String::new();
        if self.r.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
            return Err("upsd closed the connection".into());
        }
        let line = line.trim_end().to_string();
        match line.strip_prefix("ERR ") {
            Some(err) => Err(err.to_lowercase().replace('-', " ")),
            None => Ok(line),
        }
    }

    /// A command answered by one line, such as USERNAME's "OK".
    fn say(&mut self, cmd: &str) -> Result<String, String> {
        self.w.write_all(format!("{cmd}\n").as_bytes()).map_err(|e| e.to_string())?;
        self.line()
    }

    /// A LIST command, read to its END LIST line.
    fn list(&mut self, cmd: &str) -> Result<Vec<String>, String> {
        self.w.write_all(format!("{cmd}\n").as_bytes()).map_err(|e| e.to_string())?;
        let mut lines = Vec::new();
        loop {
            let line = self.line()?;
            let end = line.starts_with("END LIST");
            lines.push(line);
            if end {
                return Ok(lines);
            }
        }
    }
}

pub(super) fn read_upsd(cfg: &Nut) -> Result<Vec<live::Ups>, String> {
    let addr = (cfg.host.as_str(), cfg.port)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or("no address")?;
    let s = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(5))).map_err(|e| e.to_string())?;
    let mut c = Conn { w: s.try_clone().map_err(|e| e.to_string())?, r: BufReader::new(s) };
    // Reading needs no login on most setups; it's sent only when given.
    if let (Some(u), Some(pw)) = (&cfg.username, &cfg.password) {
        c.say(&format!("USERNAME {u}"))?;
        c.say(&format!("PASSWORD {pw}"))?;
    }
    let names: Vec<String> = match &cfg.ups {
        Some(n) => vec![n.clone()],
        None => read_list(&c.list("LIST UPS")?),
    };
    if names.is_empty() {
        return Err("upsd has no UPS set up".into());
    }
    let mut out = Vec::new();
    for name in names {
        out.push(read_vars(&name, &c.list(&format!("LIST VAR {name}"))?));
    }
    let _ = c.say("LOGOUT");
    Ok(out)
}

/// `UPS <name> "<description>"` lines.
pub fn read_list(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|l| l.strip_prefix("UPS "))
        .filter_map(|l| l.split_whitespace().next().map(String::from))
        .collect()
}

/// `VAR <ups> <name> "<value>"` lines.
pub fn read_vars(name: &str, lines: &[String]) -> live::Ups {
    let var = |k: &str| {
        let prefix = format!("VAR {name} {k} ");
        lines.iter().find_map(|l| l.strip_prefix(&prefix)).map(|v| v.trim().trim_matches('"').to_string())
    };
    let f = |k: &str| var(k).and_then(|v| v.parse::<f64>().ok());
    let status = var("ups.status").unwrap_or_default();
    let flags: Vec<&str> = status.split_whitespace().collect();
    live::Ups {
        name: name.to_string(),
        model: var("ups.model").or_else(|| var("device.model")).map(|m| m.trim().to_string()),
        status: status.clone(),
        on_battery: flags.contains(&"OB"),
        low_battery: flags.contains(&"LB"),
        replace_battery: flags.contains(&"RB"),
        charge: f("battery.charge").map(|c| c / 100.0),
        load: f("ups.load").map(|l| l / 100.0),
        runtime_seconds: f("battery.runtime").map(|r| r as i64),
    }
}

pub fn changes(before: &live::Nut, now_: &live::Nut) -> Vec<Event> {
    if before.error.is_some() || now_.error.is_some() {
        return Vec::new();
    }
    let mut events = Vec::new();
    for u in &now_.ups {
        let Some(o) = before.ups.iter().find(|o| o.name == u.name) else { continue };
        let left = u
            .runtime_seconds
            .map(|s| format!(" About {} left.", super::checks::duration(s)))
            .unwrap_or_default();
        let charge = u.charge.map(|c| format!(" Battery at {:.0}%.", c * 100.0)).unwrap_or_default();
        let data = json!({ "charge": u.charge, "runtime_seconds": u.runtime_seconds, "status": u.status });
        if u.on_battery && !o.on_battery {
            events.push(
                Event::new(
                    "ups_on_battery",
                    &u.name,
                    format!("The power's out: {} is on battery.{charge}{left}", u.name),
                )
                .with(data.clone()),
            );
        } else if !u.on_battery && o.on_battery {
            events.push(
                Event::new(
                    "ups_on_mains",
                    &u.name,
                    format!("The power's back: {} is on mains again.{charge}", u.name),
                )
                .with(data.clone()),
            );
        }
        if u.low_battery && !o.low_battery {
            events.push(
                Event::new(
                    "ups_low_battery",
                    &u.name,
                    format!("{}'s battery is low. Machines on it may shut down soon.{left}", u.name),
                )
                .with(data),
            );
        }
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(s: &str) -> Vec<String> {
        s.lines().map(String::from).collect()
    }

    #[test]
    fn reads_upsd_answers() {
        assert_eq!(
            read_list(&lines(
                "BEGIN LIST UPS\nUPS rack \"APC Back-UPS\"\nUPS desk \"CyberPower\"\nEND LIST UPS"
            )),
            vec!["rack", "desk"]
        );
        let u = read_vars(
            "rack",
            &lines(
                "BEGIN LIST VAR rack\nVAR rack battery.charge \"87\"\nVAR rack battery.runtime \"1260\"\n\
                 VAR rack ups.load \"23\"\nVAR rack ups.status \"OB DISCHRG\"\nVAR rack ups.model \"Back-UPS 1500 \"\nEND LIST VAR rack",
            ),
        );
        assert!(u.on_battery && !u.low_battery);
        assert_eq!((u.charge, u.load, u.runtime_seconds), (Some(0.87), Some(0.23), Some(1260)));
        assert_eq!(u.model.as_deref(), Some("Back-UPS 1500"));
    }

    #[test]
    fn raises_power_events() {
        let one = |status: &str| live::Nut {
            ups: vec![read_vars("rack", &[format!("VAR rack ups.status \"{status}\"")])],
            ..Default::default()
        };
        let kinds = |a: &str, b: &str| changes(&one(a), &one(b)).iter().map(|e| e.kind).collect::<Vec<_>>();
        assert_eq!(kinds("OL", "OB DISCHRG"), vec!["ups_on_battery"]);
        assert_eq!(kinds("OB", "OB LB"), vec!["ups_low_battery"]);
        assert_eq!(kinds("OB LB", "OL CHRG"), vec!["ups_on_mains"]);
        assert!(kinds("OL", "OL CHRG").is_empty());
    }
}
