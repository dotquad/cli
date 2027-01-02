//! `dotquad speed`: download, upload and latency to Dotquad's speed servers (Cloudflare), run
//! from this machine. The method is the website's and the apps' (their engine is
//! `speedtest.ts`): a ramp of growing files, then several transfers at once for 8 seconds, with
//! round trips measured all the while. Keep the numbers here in step with it.

use std::io::{IsTerminal, Read, Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anstream::{println, stderr};
use anyhow::{Result, anyhow, bail};
use serde_json::{Value, json};

use crate::api::{Client, seg};
use crate::style::{dim, flag, ok};

pub const DEFAULT_SPEED: &str = "https://speed.dotquad.app";
/// The upload Worker answers clients whose name starts with Dotquad.
const USER_AGENT: &str = concat!("DotquadCLI/", env!("CARGO_PKG_VERSION"), " (speed test)");

/// The steady part's speed is measured in slices this long.
const SLICE_MS: f64 = 250.0;
/// Fewer slices than this, on a slow line, and the steady part uses its total instead.
const MIN_SLICES: usize = 4;
/// Round trips measured while idle, after one warm-up.
const IDLE_PINGS: usize = 20;
/// Added round-trip time under load, in ms: under the first is good, over the second is poor.
const GRADE_LIMITS: (f64, f64) = (30.0, 100.0);

// ---------------------------------------------------------------- the maths

fn sorted(values: &[f64]) -> Vec<f64> {
    let mut s = values.to_vec();
    s.sort_by(f64::total_cmp);
    s
}

fn median(values: &[f64]) -> Option<f64> {
    let s = sorted(values);
    let mid = s.len() / 2;
    match s.len() {
        0 => None,
        n if n % 2 == 1 => Some(s[mid]),
        _ => Some((s[mid - 1] + s[mid]) / 2.0),
    }
}

/// Nearest-rank percentile, `p` from 0 to 100.
fn percentile(values: &[f64], p: f64) -> Option<f64> {
    let s = sorted(values);
    if s.is_empty() {
        return None;
    }
    let rank = (p / 100.0 * s.len() as f64).ceil() as usize;
    Some(s[rank.clamp(1, s.len()) - 1])
}

/// Mean difference between consecutive round trips.
fn jitter(values: &[f64]) -> Option<f64> {
    (values.len() >= 2)
        .then(|| values.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (values.len() - 1) as f64)
}

fn mbps(bytes: u64, ms: f64) -> f64 {
    if ms > 0.0 { bytes as f64 * 8.0 / ms / 1000.0 } else { 0.0 }
}

/// Data that moved between two moments on the phase's clock, in ms.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Span {
    start: f64,
    end: f64,
    bytes: u64,
}

/// The speed in each whole slice, every span's data spread evenly over its time.
fn slice_rates(spans: &[Span], from: f64, to: f64) -> Vec<f64> {
    let mut rates = Vec::new();
    let mut a = from;
    while a + SLICE_MS <= to {
        let b = a + SLICE_MS;
        let bytes: f64 = spans
            .iter()
            .filter(|s| s.end > s.start)
            .map(|s| s.bytes as f64 * (b.min(s.end) - a.max(s.start)).max(0.0) / (s.end - s.start))
            .sum();
        rates.push(bytes * 8.0 / SLICE_MS / 1000.0);
        a = b;
    }
    rates
}

/// The steady part's speed: the slices' percentile, or the total on too few slices. The slices
/// stop at `busy`, when the first stream ran out of work: after that the line isn't full, and one
/// stuck upload finishing alone would set the median. `end` is when the last one finished.
fn steady_rate(spans: &[Span], from: f64, busy: f64, end: f64, p: f64) -> Option<f64> {
    let slices = slice_rates(spans, from, busy);
    if slices.len() >= MIN_SLICES {
        return percentile(&slices, p);
    }
    let bytes: u64 = spans.iter().map(|s| s.bytes).sum();
    (bytes > 0).then(|| mbps(bytes, end - from))
}

/// The round-trip time added under load: the worse of the two directions, never below 0.
fn added_under_load(idle: f64, download: Option<f64>, upload: Option<f64>) -> Option<f64> {
    let worst = [download, upload].into_iter().flatten().reduce(f64::max)?;
    Some((worst - idle).max(0.0))
}

fn grade(added: f64) -> &'static str {
    match added {
        a if a < GRADE_LIMITS.0 => "good",
        a if a <= GRADE_LIMITS.1 => "fair",
        _ => "poor",
    }
}

fn round1(n: f64) -> f64 {
    (n * 10.0).round() / 10.0
}

// ---------------------------------------------------------------- the run

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    Down,
    Up,
}

/// How one direction is measured.
#[derive(Debug, Clone)]
struct Plan {
    sizes: &'static [u64],
    /// The ramp stops at the first size that takes this long on its own.
    ramp_ms: f64,
    streams: usize,
    /// The most data the direction may move.
    cap: u64,
    percentile: f64,
    /// How long new transfers keep starting.
    phase_ms: f64,
    /// Gap between round trips under load.
    ping_gap: Duration,
}

impl Plan {
    fn new(way: Way, phase_ms: f64) -> Plan {
        let ping_gap = Duration::from_millis(250);
        match way {
            Way::Down => Plan {
                sizes: &[100_000, 1_000_000, 10_000_000, 25_000_000, 100_000_000],
                ramp_ms: 300.0,
                streams: 6,
                cap: 1_000_000_000,
                percentile: 90.0,
                phase_ms,
                ping_gap,
            },
            // The upload Worker takes 10 MB at most.
            Way::Up => Plan {
                sizes: &[100_000, 1_000_000, 10_000_000],
                ramp_ms: 800.0,
                streams: 4,
                cap: 300_000_000,
                percentile: 50.0,
                phase_ms,
                ping_gap,
            },
        }
    }
}

/// One finished transfer.
struct Transfer {
    bytes: u64,
    /// The whole request, in ms.
    ms: f64,
    /// Its own rate, without the time to the first byte.
    mbps: f64,
    spans: Vec<Span>,
}

/// How the test reaches the server; the tests use a made-up line.
trait Line: Sync {
    /// One round trip, in ms.
    fn ping(&self) -> Result<f64>;
    /// Moves `bytes`, adding to `moved` as they go. `clock` is the phase's start.
    fn transfer(
        &self,
        way: Way,
        bytes: u64,
        idle_ms: f64,
        clock: Instant,
        moved: &AtomicU64,
    ) -> Result<Transfer>;
}

struct Measured {
    mbps: f64,
    bytes: u64,
    pings: Vec<f64>,
}

fn since(clock: Instant) -> f64 {
    clock.elapsed().as_secs_f64() * 1000.0
}

/// One direction: the ramp, then `streams` transfers at once until the time or the data runs
/// out. `show` gets the speed over the last second, a few times a second.
fn phase(
    line: &dyn Line,
    way: Way,
    plan: &Plan,
    idle_ms: f64,
    show: &(dyn Fn(f64) + Sync),
) -> Result<Measured> {
    let clock = Instant::now();
    let moved = AtomicU64::new(0);
    let done = AtomicBool::new(false);
    let pings = Mutex::new(Vec::new());

    let rate = std::thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                std::thread::sleep(plan.ping_gap);
                // A round trip lost under load says no more than a slow one, so it's skipped.
                if !done.load(Ordering::Relaxed)
                    && let Ok(ms) = line.ping()
                    && !done.load(Ordering::Relaxed)
                {
                    pings.lock().unwrap().push(ms);
                }
            }
        });
        scope.spawn(|| {
            let mut seen = vec![(0.0, 0u64)];
            while !done.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(200));
                let (at, total) = (since(clock), moved.load(Ordering::Relaxed));
                seen.retain(|(t, _)| at - t <= 1000.0);
                if let Some((t, b)) = seen.first()
                    && !done.load(Ordering::Relaxed)
                {
                    show(mbps(total - b, at - t));
                }
                seen.push((at, total));
            }
        });
        let result = transfers(line, way, plan, idle_ms, clock, &moved);
        done.store(true, Ordering::Relaxed);
        result
    });
    let (rate, bytes) = rate?;
    Ok(Measured { mbps: rate, bytes, pings: pings.into_inner().unwrap() })
}

fn transfers(
    line: &dyn Line,
    way: Way,
    plan: &Plan,
    idle_ms: f64,
    clock: Instant,
    moved: &AtomicU64,
) -> Result<(f64, u64)> {
    // The first transfer only warms the connection and the cache, so its rate isn't counted.
    let mut ramp = Vec::new();
    let mut bytes = 0;
    let mut size = plan.sizes[0];
    for (i, s) in plan.sizes.iter().enumerate() {
        size = *s;
        let r = line.transfer(way, size, idle_ms, clock, moved)?;
        bytes += r.bytes;
        if i > 0 || plan.sizes.len() == 1 {
            ramp.push(r.mbps);
        }
        if r.ms >= plan.ramp_ms || since(clock) >= plan.phase_ms {
            break;
        }
    }

    // When the first stream ran out of work.
    let busy = Mutex::new(f64::INFINITY);
    // What the streams share: data reserved so far, what has moved, and the first failure.
    let start = since(clock);
    let shared = Mutex::new((bytes, Vec::<Span>::new(), None::<anyhow::Error>));
    std::thread::scope(|scope| {
        for _ in 0..plan.streams {
            scope.spawn(|| {
                loop {
                    {
                        let mut s = shared.lock().unwrap();
                        if s.2.is_some() || since(clock) >= plan.phase_ms || s.0 + size > plan.cap {
                            let mut busy = busy.lock().unwrap();
                            *busy = busy.min(since(clock));
                            return;
                        }
                        // Reserved now, so the streams together stay within the cap.
                        s.0 += size;
                    }
                    let r = line.transfer(way, size, idle_ms, clock, moved);
                    let mut s = shared.lock().unwrap();
                    match r {
                        Ok(r) => {
                            s.0 = s.0 - size + r.bytes;
                            s.1.extend(r.spans);
                        }
                        Err(e) => {
                            s.0 -= size;
                            s.2.get_or_insert(e);
                        }
                    }
                }
            });
        }
    });
    let end = since(clock);
    let (bytes, spans, failed) = shared.into_inner().unwrap();
    if let Some(e) = failed {
        return Err(e);
    }
    let rate = steady_rate(&spans, start, busy.into_inner().unwrap().min(end), end, plan.percentile)
        .or_else(|| percentile(&ramp, 90.0))
        .unwrap_or_else(|| mbps(bytes, end));
    Ok((rate, bytes))
}

// ---------------------------------------------------------------- the real line

struct Server {
    base: String,
    pass: Option<String>,
    agent: ureq::Agent,
    /// Random bytes, so nothing on the way can make them smaller.
    noise: Vec<u8>,
}

/// The speed server turned an upload away.
#[derive(Debug)]
struct Refused(String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

/// An upload's body: the noise over and over, counting what has been sent.
struct Noise<'a> {
    noise: &'a [u8],
    left: u64,
    at: usize,
    moved: &'a AtomicU64,
}

impl Read for Noise<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n =
            buf.len().min(self.noise.len() - self.at).min(usize::try_from(self.left).unwrap_or(usize::MAX));
        buf[..n].copy_from_slice(&self.noise[self.at..self.at + n]);
        self.at = (self.at + n) % self.noise.len();
        self.left -= n as u64;
        self.moved.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

fn file_name(bytes: u64) -> String {
    match bytes {
        0 => "0".into(),
        b if b >= 1_000_000 => format!("{}m", b / 1_000_000),
        b => format!("{}k", b / 1000),
    }
}

impl Server {
    fn new(base: &str, pass: Option<String>) -> Result<Server> {
        use ring::rand::SecureRandom;
        let agent = ureq::Agent::config_builder()
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_global(Some(Duration::from_secs(60)))
            .http_status_as_error(false)
            // One connection for each stream, and one for the round trips.
            .max_idle_connections(12)
            .max_idle_connections_per_host(12)
            .user_agent(USER_AGENT)
            .build()
            .into();
        let mut noise = vec![0u8; 1 << 20];
        ring::rand::SystemRandom::new().fill(&mut noise).map_err(|_| anyhow!("no random numbers"))?;
        Ok(Server { base: base.trim_end_matches('/').to_string(), pass, agent, noise })
    }

    /// Which Cloudflare location answers, and where it is.
    fn location(&self) -> Option<Value> {
        let mut res = self.agent.get(format!("{}/meta", self.base)).call().ok()?;
        let v: Value = serde_json::from_str(&res.body_mut().read_to_string().ok()?).ok()?;
        let colo = v.get("colo")?.as_str()?;
        (colo.len() == 3 && colo.bytes().all(|b| b.is_ascii_uppercase()))
            .then(|| json!({ "colo": colo, "city": v.get("city"), "country": v.get("country") }))
    }

    fn download(&self, bytes: u64, clock: Instant, moved: &AtomicU64) -> Result<Transfer> {
        let begun = since(clock);
        let res = self.agent.get(format!("{}/dl/{}.bin", self.base, file_name(bytes))).call()?;
        if res.status() != 200 {
            bail!("the server answered {}", res.status().as_u16());
        }
        let mut body = res.into_body().into_reader();
        let mut buf = vec![0u8; 128 * 1024];
        let first = body.read(&mut buf)?;
        if first == 0 {
            bail!("the server sent no data");
        }
        moved.fetch_add(first as u64, Ordering::Relaxed);
        let first_at = since(clock);
        let mut total = first as u64;
        let mut spans = Vec::new();
        let mut open = Span { start: first_at, end: first_at, bytes: 0 };
        loop {
            let n = body.read(&mut buf)? as u64;
            let at = since(clock);
            total += n;
            moved.fetch_add(n, Ordering::Relaxed);
            open.bytes += n;
            open.end = at;
            // Pieces of 10 ms are fine enough for 250 ms slices.
            if n == 0 || at - open.start >= 10.0 {
                if open.bytes > 0 {
                    spans.push(open);
                }
                open = Span { start: at, end: at, bytes: 0 };
            }
            if n == 0 {
                break;
            }
        }
        let end = since(clock);
        // The rate leaves out the first piece, which arrives with the time to the first byte.
        // Not when the rest came in one burst, too quick to time.
        let rate = if total > first as u64 && end - first_at >= 20.0 {
            mbps(total - first as u64, end - first_at)
        } else {
            mbps(total, end - begun)
        };
        Ok(Transfer { bytes: total, ms: end - begun, mbps: rate, spans })
    }

    fn upload(&self, bytes: u64, idle_ms: f64, clock: Instant, moved: &AtomicU64) -> Result<Transfer> {
        let begun = since(clock);
        let pass = self.pass.as_deref().map(|p| format!("?pass={}", seg(p))).unwrap_or_default();
        let mut body = Noise { noise: &self.noise, left: bytes, at: 0, moved };
        let mut res = self
            .agent
            .post(format!("{}/up{pass}", self.base))
            .header("content-type", "application/octet-stream")
            .header("content-length", bytes.to_string())
            .send(ureq::SendBody::from_reader(&mut body))?;
        let status = res.status().as_u16();
        let answer: Value =
            serde_json::from_str(&res.body_mut().read_to_string().unwrap_or_default()).unwrap_or_default();
        match status {
            200 => {}
            403 => bail!(Refused("The speed server didn't accept uploads this time.".into())),
            429 => bail!(Refused("Too many uploads from this address. Try again in a minute.".into())),
            s => bail!("the server answered {s}"),
        }
        let end = since(clock);
        let wall = end - begun;
        let server_ms = answer.get("ms").and_then(Value::as_f64).unwrap_or(0.0);
        // The server's own time, but never less than ours without the round trip, in case the
        // data was held on the way before the server saw it.
        let ms = server_ms.max(wall - idle_ms).max(1.0);
        let start = (end - ms).max(begun);
        Ok(Transfer { bytes, ms: wall, mbps: mbps(bytes, ms), spans: vec![Span { start, end, bytes }] })
    }
}

impl Line for Server {
    fn ping(&self) -> Result<f64> {
        let start = Instant::now();
        let mut res = self
            .agent
            .get(format!("{}/dl/0.bin", self.base))
            .config()
            .timeout_global(Some(Duration::from_secs(5)))
            .build()
            .call()?;
        let ms = since(start);
        if res.status() != 200 {
            bail!("the server answered {}", res.status().as_u16());
        }
        // Read to the end, so the connection is used again.
        res.body_mut().read_to_vec()?;
        Ok(ms)
    }

    fn transfer(
        &self,
        way: Way,
        bytes: u64,
        idle_ms: f64,
        clock: Instant,
        moved: &AtomicU64,
    ) -> Result<Transfer> {
        match way {
            Way::Down => self.download(bytes, clock, moved),
            Way::Up => self.upload(bytes, idle_ms, clock, moved),
        }
    }
}

// ---------------------------------------------------------------- the command

/// One line that rewrites itself, on a terminal only.
struct Progress(bool);

impl Progress {
    fn show(&self, text: &str) {
        if self.0 {
            let mut err = stderr().lock();
            let _ = write!(err, "\r\x1b[2K{}", dim(text)).and_then(|()| err.flush());
        }
    }

    fn clear(&self) {
        if self.0 {
            let mut err = stderr().lock();
            let _ = write!(err, "\r\x1b[2K").and_then(|()| err.flush());
        }
    }
}

/// "412 Mbit/s", "8.4 Mbit/s", "1.24 Gbit/s".
fn speed(mbps: f64) -> String {
    match mbps {
        m if m >= 1000.0 => format!("{:.2} Gbit/s", m / 1000.0),
        m if m >= 100.0 => format!("{m:.0} Mbit/s"),
        m => format!("{m:.1} Mbit/s"),
    }
}

/// A pass for this test's uploads. Only the daily limit stops a test: with any other answer it
/// runs without one, as on the website.
fn pass(client: &Client, json: bool) -> Result<Option<String>> {
    match client.speed_pass() {
        Ok(v) => Ok(v.get("pass").and_then(Value::as_str).map(String::from)),
        Err(e) if e.code == "rate_limited" => {
            let limit = e.body.as_ref().and_then(|b| b.pointer("/error/limit")).and_then(Value::as_u64);
            if json && let Some(b) = &e.body {
                println!("{}", serde_json::to_string_pretty(b)?);
            }
            match limit {
                Some(n) => bail!(
                    "This address has run {n} speed tests today, here and on the website. Try again tomorrow."
                ),
                None => bail!("{}", e.message),
            }
        }
        Err(_) => Ok(None),
    }
}

pub fn run(client: &Client, base: &str, phase_ms: u64, json: bool) -> Result<()> {
    let pass = pass(client, json)?;
    let server = Server::new(base, pass)?;
    let progress = Progress(!json && std::io::stderr().is_terminal());
    let v = measure(&server, phase_ms as f64, &progress);
    progress.clear();
    let v = v?;
    if json {
        println!("{}", serde_json::to_string_pretty(&v)?);
    } else {
        for l in lines(&v) {
            println!("{l}");
        }
    }
    Ok(())
}

fn measure(server: &Server, phase_ms: f64, progress: &Progress) -> Result<Value> {
    let failed =
        |e: anyhow::Error| anyhow!("The speed test stopped: {e:#}. Check your connection and try again.");
    progress.show("Measuring latency…");
    // One warm-up opens the connection.
    server.ping().map_err(failed)?;
    let location = server.location();
    let idle = (0..IDLE_PINGS).map(|_| server.ping()).collect::<Result<Vec<f64>>>().map_err(failed)?;
    let rtt = median(&idle).unwrap_or(0.0);

    let down = phase(server, Way::Down, &Plan::new(Way::Down, phase_ms), rtt, &|m| {
        progress.show(&format!("Downloading… {}", speed(m)))
    })
    .map_err(failed)?;
    // The download stands even when the upload can't be measured.
    let up = phase(server, Way::Up, &Plan::new(Way::Up, phase_ms), rtt, &|m| {
        progress.show(&format!("Uploading… {}", speed(m)))
    });
    let note = up.as_ref().err().map(|e| match e.downcast_ref::<Refused>() {
        Some(r) => r.to_string(),
        None => format!("The upload stopped: {e:#}."),
    });
    let up = up.ok();

    let loaded_down = median(&down.pings);
    let loaded_up = up.as_ref().and_then(|u| median(&u.pings));
    let added = added_under_load(rtt, loaded_down, loaded_up);
    Ok(json!({
        "download_mbps": round1(down.mbps),
        "upload_mbps": up.as_ref().map(|u| round1(u.mbps)),
        "upload_error": note,
        "rtt_ms": round1(rtt),
        "jitter_ms": jitter(&idle).map(round1),
        "loaded_download_ms": loaded_down.map(round1),
        "loaded_upload_ms": loaded_up.map(round1),
        "added_ms": added.map(round1),
        "grade": added.map(grade),
        "download_bytes": down.bytes,
        "upload_bytes": up.as_ref().map(|u| u.bytes),
        "server": location,
        "tested_at": crate::probe::timestamp(crate::probe::now()).replace(' ', "T"),
    }))
}

fn lines(v: &Value) -> Vec<String> {
    let n = |k: &str| v.get(k).and_then(Value::as_f64);
    let s = |p: &str| v.pointer(p).and_then(Value::as_str);
    let mut out = vec![format!("Download            {}", speed(n("download_mbps").unwrap_or(0.0)))];
    out.push(match (n("upload_mbps"), s("/upload_error")) {
        (Some(u), _) => format!("Upload              {}", speed(u)),
        (None, e) => format!("Upload              {}", flag(&format!("Not measured. {}", e.unwrap_or("")))),
    });
    out.push(format!(
        "Latency             {:.0} ms  {}",
        n("rtt_ms").unwrap_or(0.0),
        dim(&format!("jitter {:.1} ms", n("jitter_ms").unwrap_or(0.0)))
    ));
    if let (Some(added), Some(g)) = (n("added_ms"), s("/grade")) {
        let text = format!("+{added:.0} ms");
        out.push(match g {
            "good" => format!("Latency under load  {}", ok(&format!("{text}  Stays quick when busy"))),
            "fair" => format!("Latency under load  {text}  Slows down a little when busy"),
            _ => format!(
                "Latency under load  {}",
                flag(&format!("{text}  Calls and games will stutter while the line is busy"))
            ),
        });
    }
    if let Some(colo) = s("/server/colo") {
        let place: Vec<&str> = [s("/server/city"), s("/server/country")].into_iter().flatten().collect();
        let place = if place.is_empty() { String::new() } else { format!(" in {}", place.join(", ")) };
        out.push(dim(&format!("Measured to Cloudflare {colo}{place}")));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // The website's cases (web/src/lib/speedtest.test.ts).

    #[test]
    fn statistics() {
        assert_eq!(median(&[]), None);
        assert_eq!(median(&[3.0, 1.0, 2.0]), Some(2.0));
        assert_eq!(median(&[4.0, 1.0, 3.0, 2.0]), Some(2.5));
        assert_eq!(percentile(&[1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0], 90.0), Some(9.0));
        assert_eq!(percentile(&[5.0], 90.0), Some(5.0));
        assert_eq!(jitter(&[10.0]), None);
        assert_eq!(jitter(&[10.0, 14.0, 12.0]), Some(3.0));
        assert_eq!(mbps(1_000_000, 80.0), 100.0);
        assert_eq!(mbps(1, 0.0), 0.0);
    }

    #[test]
    fn the_file_names_match_the_r2_objects() {
        let names: Vec<String> =
            [0, 100_000, 1_000_000, 25_000_000, 100_000_000].into_iter().map(file_name).collect();
        assert_eq!(names, ["0", "100k", "1m", "25m", "100m"]);
    }

    #[test]
    fn round_trip_time_under_load_is_graded_on_the_worse_direction() {
        assert_eq!(added_under_load(20.0, Some(35.0), Some(140.0)), Some(120.0));
        assert_eq!(added_under_load(20.0, Some(15.0), None), Some(0.0));
        assert_eq!(added_under_load(20.0, None, None), None);
        assert_eq!([29.0, 30.0, 100.0, 101.0].map(grade), ["good", "fair", "fair", "poor"]);
    }

    #[test]
    fn slices_add_up_the_streams_and_spread_each_ones_data() {
        // Two streams of 1 MB over the same second: 16 Mbit/s together, in each of 4 slices.
        let one = Span { start: 0.0, end: 1000.0, bytes: 1_000_000 };
        assert_eq!(slice_rates(&[one, one], 0.0, 1000.0), [16.0; 4]);
        assert_eq!(steady_rate(&[one, one], 0.0, 1000.0, 1000.0, 90.0), Some(16.0));
        // Under four slices, the total over the time.
        assert_eq!(steady_rate(&[one], 0.0, 900.0, 900.0, 90.0).map(round1), Some(8.9));
        assert_eq!(steady_rate(&[], 0.0, 900.0, 900.0, 90.0), None);
    }

    #[test]
    fn speeds_read_plainly() {
        assert_eq!([8.42, 412.3, 1240.0].map(speed), ["8.4 Mbit/s", "412 Mbit/s", "1.24 Gbit/s"]);
    }

    /// A line of a fixed speed that every stream shares, in real time.
    struct Fake {
        mbps: f64,
        /// When the line is next free.
        free: Mutex<Instant>,
        /// Transfers in progress. While there are any, the line is under load and keeps to its
        /// schedule, however late a busy machine wakes the streams.
        open: AtomicU64,
        moved: AtomicU64,
        fail: bool,
        /// Which transfer gets stuck, counted from 1, at this many Mbit/s; 0 for none.
        stuck: (u64, f64),
        asked: AtomicU64,
    }

    impl Line for Fake {
        fn ping(&self) -> Result<f64> {
            Ok(if self.open.load(Ordering::Relaxed) > 0 { 50.0 } else { 10.0 })
        }

        fn transfer(
            &self,
            _: Way,
            bytes: u64,
            _: f64,
            clock: Instant,
            moved: &AtomicU64,
        ) -> Result<Transfer> {
            if self.fail {
                bail!(Refused("no".into()));
            }
            {
                let mut free = self.free.lock().unwrap();
                if self.open.fetch_add(1, Ordering::Relaxed) == 0 {
                    *free = (*free).max(Instant::now());
                }
            }
            let begun = since(clock);
            let mut spans = Vec::new();
            let mut left = bytes;
            if self.asked.fetch_add(1, Ordering::Relaxed) + 1 == self.stuck.0 {
                std::thread::sleep(Duration::from_secs_f64(bytes as f64 * 8.0 / self.stuck.1 / 1e6));
                spans.push(Span { start: begun, end: since(clock), bytes });
                moved.fetch_add(bytes, Ordering::Relaxed);
                left = 0;
            }
            while left > 0 {
                let n = left.min(25_000);
                let start = since(clock);
                let until = {
                    let mut free = self.free.lock().unwrap();
                    *free += Duration::from_secs_f64(n as f64 * 8.0 / self.mbps / 1e6);
                    *free
                };
                std::thread::sleep(until.saturating_duration_since(Instant::now()));
                spans.push(Span { start, end: since(clock), bytes: n });
                moved.fetch_add(n, Ordering::Relaxed);
                left -= n;
            }
            self.open.fetch_sub(1, Ordering::Relaxed);
            self.moved.fetch_add(bytes, Ordering::Relaxed);
            let ms = since(clock) - begun;
            Ok(Transfer { bytes, ms, mbps: mbps(bytes, ms), spans })
        }
    }

    fn fake(mbps: f64, fail: bool) -> Fake {
        Fake {
            mbps,
            free: Mutex::new(Instant::now()),
            open: AtomicU64::new(0),
            moved: AtomicU64::new(0),
            fail,
            stuck: (0, 0.0),
            asked: AtomicU64::new(0),
        }
    }

    fn quick(cap: u64) -> Plan {
        Plan {
            sizes: &[10_000, 50_000, 250_000],
            ramp_ms: 300.0,
            streams: 4,
            cap,
            percentile: 50.0,
            phase_ms: 1200.0,
            ping_gap: Duration::from_millis(50),
        }
    }

    #[test]
    fn a_phase_measures_the_line_and_the_round_trips_under_load() {
        let line = fake(40.0, false);
        let m = phase(&line, Way::Down, &quick(1_000_000_000), 10.0, &|_| {}).unwrap();
        // Wide, for a busy machine running the tests: it can only read low.
        assert!(m.mbps > 20.0 && m.mbps < 50.0, "{}", m.mbps);
        assert!(median(&m.pings).is_some_and(|p| p == 50.0));
        assert_eq!(m.bytes, line.moved.load(Ordering::Relaxed));
    }

    #[test]
    fn one_stuck_upload_finishing_alone_doesnt_set_the_speed() {
        // The ramp's three files, then a fourth that takes 4 seconds of a phase of 1.6.
        let line = Fake { stuck: (4, 0.5), ..fake(40.0, false) };
        let plan = Plan { phase_ms: 1600.0, ..quick(1_000_000_000) };
        let m = phase(&line, Way::Up, &plan, 10.0, &|_| {}).unwrap();
        assert!(m.mbps > 20.0 && m.mbps < 50.0, "{}", m.mbps);
    }

    #[test]
    fn a_fast_line_stays_within_the_data_cap() {
        let line = fake(800.0, false);
        let m = phase(&line, Way::Down, &quick(2_000_000), 10.0, &|_| {}).unwrap();
        assert!(m.bytes <= 2_000_000 && m.bytes > 1_000_000, "{}", m.bytes);
        assert_eq!(m.bytes, line.moved.load(Ordering::Relaxed));
    }

    #[test]
    fn a_refused_upload_is_an_error_that_says_why() {
        let e = phase(&fake(40.0, true), Way::Up, &quick(1_000_000), 10.0, &|_| {}).err().unwrap();
        assert!(e.downcast_ref::<Refused>().is_some());
    }
}
