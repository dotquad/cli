//! When the probe runs inside Dotquad Net on a Mac, as its main probe. Net keeps `net.json` in
//! the data folder: whether this Mac has Net Pro, and until when. Net Pro counts as a paid plan
//! here, for the Settings and Devices pages and container readings, without a Dotquad API key.

use serde::Deserialize;
use std::path::Path;

/// The file Net writes, beside `probe.yaml`.
pub const FILE: &str = "net.json";

/// How long Net Pro holds after the date Net last saw, while Net isn't opened to renew it.
const GRACE: i64 = 3 * 86_400;

#[derive(Deserialize, Default)]
struct NetFile {
    #[serde(default)]
    pro: bool,
    /// When the subscription ends, in Unix seconds; none for a lifetime purchase.
    #[serde(default)]
    until: Option<i64>,
    /// Dotquad Pro's App Store signed transaction, which Dotquad's server checks itself.
    #[serde(default)]
    pass: Option<String>,
}

/// Whether this probe was started by Dotquad Net, inside its sandbox.
pub fn inside() -> bool {
    std::env::var_os("DOTQUAD_IN_NET").is_some() && std::env::var_os("APP_SANDBOX_CONTAINER_ID").is_some()
}

/// Stops this probe once the helper in Dotquad Net that started it is gone. macOS can end the
/// helper without a chance to stop its probe, as when Net is updated. The old copy would then keep
/// the ports from the new one, and the firewall lets nothing but this Mac reach it.
#[cfg(unix)]
pub fn stop_with_helper() {
    if std::env::var_os("DOTQUAD_IN_NET").is_none() {
        return;
    }
    // SAFETY: getppid takes nothing and can't fail.
    let parent = || unsafe { libc::getppid() };
    let helper = parent();
    std::thread::spawn(move || {
        // A process whose parent ends is handed to process 1.
        while helper != 1 && parent() == helper {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        super::log("The Dotquad Net helper that started this probe is gone. Stopping.");
        std::process::exit(0);
    });
}

#[cfg(not(unix))]
pub fn stop_with_helper() {}

/// Whether Net Pro counts at `at`, when the probe runs inside Net; `None` otherwise.
pub fn pro(data: &Path, at: i64) -> Option<bool> {
    inside().then(|| pro_in(data, at))
}

/// Net Pro's pass for Dotquad's server, while Pro counts; `None` outside Net.
pub fn pass(data: &Path, at: i64) -> Option<String> {
    if !inside() {
        return None;
    }
    pass_in(data, at)
}

fn read(data: &Path) -> NetFile {
    std::fs::read(data.join(FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn counts(file: &NetFile, at: i64) -> bool {
    file.pro && file.until.is_none_or(|until| at < until + GRACE)
}

fn pro_in(data: &Path, at: i64) -> bool {
    counts(&read(data), at)
}

fn pass_in(data: &Path, at: i64) -> Option<String> {
    let file = read(data);
    if counts(&file, at) { file.pass.filter(|p| !p.is_empty()) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn net_pro_holds_until_its_date_and_a_few_days_more() {
        let dir = std::env::temp_dir().join(format!("dq-net-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!pro_in(&dir, 0), "no file, no Pro");
        std::fs::write(dir.join(FILE), r#"{"pro":true,"until":1000}"#).unwrap();
        assert!(pro_in(&dir, 1000));
        assert!(pro_in(&dir, 1000 + GRACE - 1));
        assert!(!pro_in(&dir, 1000 + GRACE));
        std::fs::write(dir.join(FILE), r#"{"pro":true}"#).unwrap();
        assert!(pro_in(&dir, i64::MAX - GRACE), "a lifetime purchase doesn't end");
        std::fs::write(dir.join(FILE), r#"{"pro":false}"#).unwrap();
        assert!(!pro_in(&dir, 0));
        std::fs::write(dir.join(FILE), "not json").unwrap();
        assert!(!pro_in(&dir, 0));
        std::fs::write(dir.join(FILE), r#"{"pro":true,"until":1000,"pass":"eyJ"}"#).unwrap();
        assert_eq!(pass_in(&dir, 1000).as_deref(), Some("eyJ"));
        assert_eq!(pass_in(&dir, 1000 + GRACE), None, "no pass once Pro has ended");
        std::fs::remove_dir_all(&dir).ok();
    }
}
