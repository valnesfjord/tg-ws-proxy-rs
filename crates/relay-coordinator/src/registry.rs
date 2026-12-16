//! Registrations are leases on the observed peer IP. No address supplied by
//! a volunteer is ever dialled. Only our own end-to-end probes can admit a
//! route, and a new descriptor must pass probation even after a restart.

use super::*;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};

const WINDOW: u64 = 86400;
const MAX_NODES: usize = 2048;
const LEASE: u64 = 3 * HEARTBEAT;

fn prefix(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v) => IpAddr::V4((u32::from(v) & (!0 << 8)).into()),
        IpAddr::V6(v) => IpAddr::V6((u128::from(v) & (!0 << 72)).into()),
    }
}

#[derive(Default)]
pub struct Limits {
    minute: u64,
    counts: HashMap<(IpAddr, bool), u16>,
}
impl Limits {
    pub fn admit(&mut self, ip: IpAddr, time: u64) -> bool {
        if self.minute != time / 60 {
            self.counts.clear();
            self.minute = time / 60;
        }
        let host = (ip, false);
        let net = (prefix(ip), true);
        let requests = self.counts.get(&host).copied().unwrap_or(0);
        let shared = self.counts.get(&net).copied().unwrap_or(0);
        let new_keys = usize::from(requests == 0) + usize::from(shared == 0);
        if requests >= 36 || shared >= 240 || self.counts.len() + new_keys > 65536 {
            return false;
        }
        self.counts.insert(host, requests + 1);
        self.counts.insert(net, shared + 1);
        true
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Route {
    pub dc: i16,
    pub mode: Mode,
    pub exit: Exit,
    history: VecDeque<(u64, Option<u64>)>,
    #[serde(skip)]
    next: u64,
    #[serde(skip)]
    admitted: bool,
    #[serde(skip)]
    streak: u8,
}
impl Route {
    fn new(dc: i16, mode: Mode, exit: Exit) -> Self {
        Self {
            dc,
            mode,
            exit,
            history: VecDeque::new(),
            next: 0,
            admitted: false,
            streak: 0,
        }
    }
    fn observe(&mut self, time: u64, ms: Option<u64>) {
        self.history
            .retain(|(at, _)| time.saturating_sub(*at) < WINDOW);
        self.history.push_back((time, ms));
        while self.history.len() > 20 {
            self.history.pop_front();
        }
        let delay = if ms.is_some() {
            self.streak = self.streak.saturating_add(1);
            self.admitted |= self.streak >= 2;
            if self.admitted {
                rand::random_range(180..=300)
            } else {
                1
            }
        } else {
            self.streak = 0;
            let failures = self
                .history
                .iter()
                .rev()
                .take_while(|(_, ms)| ms.is_none())
                .count();
            (10 << failures.min(6)) + rand::random_range(0..10)
        };
        self.next = time + delay;
    }
    fn ready(&self, time: u64) -> bool {
        self.admitted
            && self.streak > 0
            && self
                .history
                .back()
                .is_some_and(|(t, _)| time.saturating_sub(*t) <= 600)
    }
    fn weight(&self, time: u64, free: u16) -> f64 {
        if !self.ready(time) {
            return 0.;
        }
        let mut latency = Vec::new();
        let mut total = 0;
        for &(at, ms) in &self.history {
            if time.saturating_sub(at) >= WINDOW {
                continue;
            }
            total += 1;
            if let Some(ms) = ms {
                latency.push(ms);
            }
        }
        if latency.is_empty() {
            return 0.;
        }
        latency.sort_unstable();
        let reliability = (latency.len() + 1) as f64 / (total + 2) as f64;
        let p75 = latency[(latency.len() * 3).div_ceil(4) - 1];
        let quality = reliability.powi(2) / (1. + p75 as f64 / 1000.);
        let weight = quality * f64::from(free.min(8));
        if total < 5 { weight.min(0.5) } else { weight }
    }
}

pub struct Job {
    pub verify: bool,
    pub node: Node,
    pub ip: IpAddr,
    pub route: Route,
    index: usize,
}

struct Entry {
    node: Node,
    ip: IpAddr,
    seen: u64,
    stamp: u64,
    free: u16,
    busy: bool,
    verified: bool,
    next_proof: u64,
    failures: u8,
    routes: Vec<Route>,
    storage: Key,
}
impl Entry {
    fn eligible(&self, time: u64) -> bool {
        time < self.seen + LEASE && self.free > 0
    }
    // Registration groups exits by signed DC and transport. One bit per
    // group covers any exit, a second covers clients who decline community TLS.
    fn coverage(&self, time: u64) -> u64 {
        let mut mask = 0;
        for (i, exits) in self.routes.chunks_exact(self.node.exits.len()).enumerate() {
            for r in exits {
                if r.ready(time) {
                    mask |= 1u64 << (2 * i);
                    if !matches!(r.exit, Exit::Community(_)) {
                        mask |= 2u64 << (2 * i);
                        break;
                    }
                }
            }
        }
        mask
    }
    fn choose(&self, req: &Lookup, time: u64) -> Option<(Grant, f64)> {
        for exit in &self.node.exits {
            if !exit.permitted(req.community) {
                continue;
            }
            let mut weight: f64 = 0.;
            let mut modes = Vec::new();
            for route in &self.routes {
                if route.dc != req.dc || route.exit != *exit || !req.modes.contains(&route.mode) {
                    continue;
                }
                let score = route.weight(time, self.free);
                if score > 0. {
                    weight = weight.max(score);
                    modes.push(route.mode);
                }
            }
            if weight > 0. {
                let grant = Grant {
                    node: self.node.clone(),
                    exit: exit.clone(),
                    ip: self.ip,
                    client: req.client,
                    dc: req.dc,
                    modes,
                    expires: time + GRANT_TTL,
                };
                return Some((grant, weight));
            }
        }
        None
    }
    fn due(&self, time: u64) -> Option<(usize, &Route)> {
        if self.busy || !self.eligible(time) || self.next_proof > time {
            return None;
        }
        self.routes
            .iter()
            .enumerate()
            .filter(|(i, r)| {
                // Avoid spending volunteer bandwidth on backup exits while the
                // preferred exit works. Retry a failed primary on its own timer.
                r.next <= time
                    && !self.routes[..*i]
                        .iter()
                        .rev()
                        .take_while(|prev| prev.dc == r.dc && prev.mode == r.mode)
                        .any(|prev| {
                            prev.history.is_empty() || prev.streak > 0 && prev.next + 300 > time
                        })
            })
            .min_by_key(|(_, r)| {
                if r.streak == 1 && !r.admitted {
                    0
                } else {
                    r.next.saturating_add(1)
                }
            })
    }
}

pub struct Registry {
    entries: HashMap<Key, Entry>,
    secret: Key,
    previous: HashMap<Key, Vec<Route>>,
}
impl Registry {
    pub fn new(previous: HashMap<Key, Vec<Route>>) -> Self {
        Self {
            entries: HashMap::new(),
            secret: rand::random(),
            previous,
        }
    }
    fn remember(&mut self, mut entry: Entry) {
        entry.routes.retain(|route| !route.history.is_empty());
        if entry.routes.is_empty() {
            return;
        }
        if self.previous.len() >= MAX_NODES
            && let Some(key) = self.previous.keys().next().copied()
        {
            self.previous.remove(&key);
        }
        self.previous.insert(entry.storage, entry.routes);
    }
    pub fn register(&mut self, ip: IpAddr, msg: Announce, time: u64) -> io::Result<()> {
        require(
            allowed_ip(ip) && msg.node.valid() && time.abs_diff(msg.time) <= 30,
            "invalid registration",
        )?;
        if let Some(e) = self.entries.get_mut(&msg.node.id) {
            require(e.stamp < msg.time, "duplicate heartbeat")?;
            if e.node == msg.node && e.ip == ip && time < e.seen + LEASE {
                e.free = msg.free;
                e.seen = time;
                e.stamp = msg.time;
                return Ok(());
            }
            require(time >= e.seen + HEARTBEAT, "identity already active")?;
        }
        let net = prefix(ip);
        let mut count = 0;
        for e in self.entries.values().filter(|e| e.node.id != msg.node.id) {
            require(e.ip != ip, "one identity per address")?;
            count += usize::from(prefix(e.ip) == net);
        }
        require(
            count < 8
                && (self.entries.len() < MAX_NODES || self.entries.contains_key(&msg.node.id)),
            "registration quota",
        )?;
        if let Some(old) = self.entries.remove(&msg.node.id) {
            self.remember(old);
        }
        let storage: Key = Sha256::new()
            .chain_update(msg.node.id)
            .chain_update(ip.to_string())
            .finalize()
            .into();
        let restored = self.previous.remove(&storage).unwrap_or_default();
        let mut routes = Vec::new();
        for dc in DCS {
            for mode in [Mode::Tls, Mode::Faketls] {
                for exit in &msg.node.exits {
                    let mut r = Route::new(dc, mode, exit.clone());
                    if let Some(prev) = restored
                        .iter()
                        .find(|p| p.dc == dc && p.mode == mode && p.exit == *exit)
                    {
                        r.history.extend(
                            prev.history
                                .iter()
                                .copied()
                                .filter(|(at, _)| time.saturating_sub(*at) < WINDOW),
                        );
                    }
                    routes.push(r);
                }
            }
        }
        self.entries.insert(
            msg.node.id,
            Entry {
                node: msg.node,
                ip,
                seen: time,
                stamp: msg.time,
                free: msg.free,
                busy: false,
                verified: false,
                next_proof: 0,
                failures: 0,
                routes,
                storage,
            },
        );
        Ok(())
    }

    pub fn lookup(&self, ip: IpAddr, req: &Lookup, time: u64) -> io::Result<Vec<Grant>> {
        require(
            DCS.contains(&req.dc) && (1..=2).contains(&req.modes.len()),
            "invalid lookup",
        )?;
        let mut prf = Hmac::<Sha256>::new_from_slice(&self.secret).unwrap();
        prf.update(prefix(ip).to_string().as_bytes());
        prf.update(&(time / GRANT_TTL).to_be_bytes());
        // Bound address harvesting across DC, transport and client-key changes.
        let mut candidates = Vec::new();
        for e in self
            .entries
            .values()
            .filter(|e| e.verified && e.eligible(time))
        {
            let mask = e.coverage(time);
            if mask == 0 {
                continue;
            }
            let mut hash = prf.clone();
            hash.update(&e.node.id);
            candidates.push((hash.finalize().into_bytes(), e, mask));
        }
        candidates.sort_unstable_by_key(|(hash, ..)| *hash);
        // Keep one stable pool for every request in the subnet. Cover missing
        // routes before filling the remaining places in the original order.
        let mut covered = 0u64;
        for slot in 0..6.min(candidates.len()) {
            let Some(offset) = candidates[slot..]
                .iter()
                .position(|(_, _, mask)| mask & !covered != 0)
            else {
                break;
            };
            candidates[slot..=slot + offset].rotate_right(1);
            covered |= candidates[slot].2;
        }
        let mut choices = Vec::new();
        for (_, e, _) in candidates.into_iter().take(6) {
            if e.ip != ip
                && let Some((grant, weight)) = e.choose(req, time)
            {
                let cost = -(1. - rand::random::<f64>()).ln() / weight;
                choices.push((cost, grant));
            }
        }
        choices.sort_by(|a, b| a.0.total_cmp(&b.0));
        let mut seen = HashSet::new();
        let (unique, others): (Vec<_>, Vec<_>) = choices
            .into_iter()
            .partition(|(_, g)| seen.insert(prefix(g.ip)));
        Ok(unique
            .into_iter()
            .chain(others)
            .take(3)
            .map(|(_, g)| g)
            .collect())
    }

    pub fn schedule(&mut self, time: u64, slots: usize) -> Vec<Job> {
        let expired: Vec<_> = self
            .entries
            .extract_if(|_, e| e.seen + LEASE <= time)
            .collect();
        for (_, entry) in expired {
            self.remember(entry);
        }
        let mut due: Vec<_> = self
            .entries
            .values_mut()
            .filter_map(|e| {
                let (index, r) = e.due(time)?;
                Some((r.next, index, e))
            })
            .collect();
        due.sort_unstable_by_key(|(next, ..)| *next);
        due.into_iter()
            .take(slots)
            .map(|(_, index, e)| {
                e.busy = true;
                Job {
                    verify: !e.verified,
                    node: e.node.clone(),
                    ip: e.ip,
                    index,
                    route: e.routes[index].clone(),
                }
            })
            .collect()
    }
    pub fn complete(&mut self, job: Job, ms: Option<u64>, time: u64) {
        if let Some(e) = self.entries.get_mut(&job.node.id)
            && e.node == job.node
            && job.ip == e.ip
        {
            if job.verify {
                e.verified = ms.is_some();
                if !e.verified {
                    e.failures = e.failures.saturating_add(1);
                    e.next_proof = time + (15 << e.failures.min(5)) + rand::random_range(0..10);
                }
            } else {
                e.routes[job.index].observe(time, ms);
            }
            e.busy = false;
        }
    }
    pub fn snapshot(&self) -> Vec<(Key, Vec<Route>)> {
        self.entries
            .values()
            .map(|e| (e.storage, e.routes.clone()))
            .collect()
    }
}

pub fn restore(db: &rusqlite::Connection) -> rusqlite::Result<HashMap<Key, Vec<Route>>> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS samples (id BLOB PRIMARY KEY, updated INTEGER, routes BLOB)",
    )?;
    db.execute(
        "DELETE FROM samples WHERE updated < ?1",
        [now().saturating_sub(WINDOW)],
    )?;
    let mut stmt = db.prepare("SELECT id,routes FROM samples ORDER BY updated DESC LIMIT 2048")?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, Key>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
    let mut previous = HashMap::new();
    for row in rows {
        let (id, bytes) = row?;
        if let Ok(routes) = serde_json::from_slice(&bytes) {
            previous.insert(id, routes);
        }
    }
    Ok(previous)
}
pub fn persist(
    db: &mut rusqlite::Connection,
    rows: Vec<(Key, Vec<Route>)>,
) -> rusqlite::Result<()> {
    let tx = db.transaction()?;
    tx.execute(
        "DELETE FROM samples WHERE updated < ?1",
        [now().saturating_sub(WINDOW)],
    )?;
    for (id, routes) in rows {
        let data = serde_json::to_vec(&routes).unwrap();
        tx.execute(
            "INSERT OR REPLACE INTO samples VALUES (?1,?2,?3)",
            rusqlite::params![id, now(), data],
        )?;
    }
    tx.commit()
}

#[cfg(test)]
mod tests;
