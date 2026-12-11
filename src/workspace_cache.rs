//! Process-wide warm-RAM workspace file cache.
//!
//! * 16-way sharded `RwLock` maps, global byte cap (default 64 MiB) with LRU eviction.
//! * Every hit is re-validated against `(mtime_ns, size)` plus a global epoch, and writers
//!   (`ap_edit` / `ap_rename`) invalidate synchronously, so stale reads are impossible.
//! * Optional live OS watcher per root (Windows: overlapped `ReadDirectoryChangesW`).
//! * Zero third-party dependencies; non-Windows targets rely on stat validation only.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

const SHARDS: usize = 16;
pub const DEFAULT_MAX_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;

const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", "dist", ".sieve"];
const SKIP_FILES: &[&str] = &[
    "Cargo.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
];

/// One cached file with lazily derived views.
pub struct CachedFile {
    pub bytes: Arc<[u8]>,
    pub mtime_ns: u128,
    pub size_bytes: u64,
    epoch: u64,
    lines: OnceLock<Arc<[u32]>>,
    symbols: OnceLock<Vec<String>>,
}

impl CachedFile {
    /// Byte offsets of the start of every line.
    pub fn line_offsets(&self) -> Arc<[u32]> {
        self.lines
            .get_or_init(|| {
                let mut v: Vec<u32> = vec![0];
                for (i, b) in self.bytes.iter().enumerate() {
                    if *b == b'\n' && i + 1 < self.bytes.len() {
                        v.push((i + 1) as u32);
                    }
                }
                Arc::from(v.into_boxed_slice())
            })
            .clone()
    }

    /// Cheap definition summary (`line:kind name`), computed once.
    pub fn symbol_summary(&self) -> &[String] {
        self.symbols.get_or_init(|| {
            const KW: &[&str] = &[
                "fn",
                "struct",
                "enum",
                "trait",
                "class",
                "def",
                "function",
                "interface",
                "type",
                "mod",
            ];
            let text = String::from_utf8_lossy(&self.bytes);
            let mut out = Vec::new();
            for (i, line) in text.lines().enumerate() {
                let mut toks = line.split_whitespace();
                while let Some(t) = toks.next() {
                    if KW.contains(&t) {
                        if let Some(n) = toks.next() {
                            let name: String = n
                                .chars()
                                .take_while(|c| c.is_alphanumeric() || *c == '_')
                                .collect();
                            if !name.is_empty() {
                                out.push(format!("{}:{t} {name}", i + 1));
                            }
                        }
                        break;
                    }
                    if !matches!(t, "pub" | "export" | "async" | "default" | "pub(crate)") {
                        break;
                    }
                }
                if out.len() >= 512 {
                    break;
                }
            }
            out
        })
    }
}

struct Entry {
    file: Arc<CachedFile>,
    last_used: AtomicU64,
}

struct Inner {
    shards: Vec<RwLock<HashMap<PathBuf, Entry>>>,
    bytes: AtomicUsize,
    max_bytes: usize,
    tick: AtomicU64,
    epoch: AtomicU64,
    mutations: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CacheStats {
    pub entries: usize,
    pub bytes: usize,
    pub max_bytes: usize,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub epoch: u64,
    pub watched_roots: usize,
}

pub struct WorkspaceCache {
    inner: Arc<Inner>,
    watchers: Mutex<HashMap<PathBuf, watcher::Watcher>>,
}

fn norm_key(p: &Path) -> PathBuf {
    let abs = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    let mut out = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    #[cfg(windows)]
    {
        PathBuf::from(out.to_string_lossy().to_lowercase())
    }
    #[cfg(not(windows))]
    {
        out
    }
}

fn shard_of(key: &Path) -> usize {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut h);
    (h.finish() as usize) % SHARDS
}

fn skipped_component(p: &Path) -> bool {
    p.components().any(|c| match c {
        Component::Normal(s) => {
            let s = s.to_string_lossy();
            SKIP_DIRS.iter().any(|d| s.eq_ignore_ascii_case(d))
        }
        _ => false,
    })
}

/// True when `path` may be admitted into the cache (name-based part only).
fn admissible_name(path: &Path) -> bool {
    if skipped_component(path) {
        return false;
    }
    match path.file_name().and_then(|n| n.to_str()) {
        Some(n) => !SKIP_FILES.contains(&n),
        None => false,
    }
}

fn mtime_ns(md: &std::fs::Metadata) -> u128 {
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn is_link_like(md: &std::fs::Metadata) -> bool {
    if md.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if md.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    false
}

impl Inner {
    fn new(max_bytes: usize) -> Self {
        Inner {
            shards: (0..SHARDS).map(|_| RwLock::new(HashMap::new())).collect(),
            bytes: AtomicUsize::new(0),
            max_bytes,
            tick: AtomicU64::new(1),
            epoch: AtomicU64::new(0),
            mutations: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    fn remove_key(&self, key: &Path) -> bool {
        let sh = shard_of(key);
        let removed = self.shards[sh].write().ok().and_then(|mut m| m.remove(key));
        if let Some(e) = removed {
            self.bytes.fetch_sub(e.file.bytes.len(), Ordering::AcqRel);
            true
        } else {
            false
        }
    }

    fn purge_prefix(&self, prefix: &Path) -> usize {
        let mut n = 0;
        for shard in &self.shards {
            if let Ok(mut m) = shard.write() {
                let doomed: Vec<PathBuf> = m
                    .keys()
                    .filter(|k| k.starts_with(prefix))
                    .cloned()
                    .collect();
                for k in doomed {
                    if let Some(e) = m.remove(&k) {
                        self.bytes.fetch_sub(e.file.bytes.len(), Ordering::AcqRel);
                        n += 1;
                    }
                }
            }
        }
        if n > 0 {
            self.mutations.fetch_add(1, Ordering::AcqRel);
        }
        n
    }

    fn evict_to_fit(&self) {
        while self.bytes.load(Ordering::Acquire) > self.max_bytes {
            let mut victim: Option<(u64, usize, PathBuf)> = None;
            for (si, shard) in self.shards.iter().enumerate() {
                if let Ok(m) = shard.read() {
                    for (k, e) in m.iter() {
                        let t = e.last_used.load(Ordering::Relaxed);
                        if victim.as_ref().map(|v| t < v.0).unwrap_or(true) {
                            victim = Some((t, si, k.clone()));
                        }
                    }
                }
            }
            let Some((_, _, key)) = victim else { break };
            if self.remove_key(&key) {
                self.evictions.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

impl WorkspaceCache {
    pub fn new() -> Self {
        Self::with_max_bytes(DEFAULT_MAX_BYTES)
    }

    pub fn with_max_bytes(n: usize) -> Self {
        WorkspaceCache {
            inner: Arc::new(Inner::new(n)),
            watchers: Mutex::new(HashMap::new()),
        }
    }

    /// Cached load; `None` when the file is not admissible (too big, binary, link, skipped dir...).
    pub fn get_or_load(&self, path: &Path) -> Option<Arc<CachedFile>> {
        if !admissible_name(path) {
            return None;
        }
        let md = std::fs::symlink_metadata(path).ok()?;
        if is_link_like(&md) || !md.is_file() || md.len() > MAX_FILE_BYTES {
            return None;
        }
        let key = norm_key(path);
        let mt = mtime_ns(&md);
        let size = md.len();
        let epoch = self.inner.epoch.load(Ordering::Acquire);
        let sh = shard_of(&key);
        if let Ok(m) = self.inner.shards[sh].read() {
            if let Some(e) = m.get(&key) {
                if e.file.mtime_ns == mt && e.file.size_bytes == size && e.file.epoch == epoch {
                    e.last_used.store(
                        self.inner.tick.fetch_add(1, Ordering::Relaxed),
                        Ordering::Relaxed,
                    );
                    self.inner.hits.fetch_add(1, Ordering::Relaxed);
                    return Some(e.file.clone());
                }
            }
        }
        self.inner.misses.fetch_add(1, Ordering::Relaxed);
        let gen_before = self.inner.mutations.load(Ordering::Acquire);
        // drop any stale entry first
        self.inner.remove_key(&key);
        let raw = std::fs::read(path).ok()?;
        if raw.len() as u64 > MAX_FILE_BYTES || raw[..raw.len().min(4096)].contains(&0) {
            return None;
        }
        // Re-stat: if the file changed while reading, serve but do not cache.
        let md2 = std::fs::symlink_metadata(path).ok()?;
        let file = Arc::new(CachedFile {
            bytes: Arc::from(raw.into_boxed_slice()),
            mtime_ns: mt,
            size_bytes: size,
            epoch,
            lines: OnceLock::new(),
            symbols: OnceLock::new(),
        });
        let stable = mtime_ns(&md2) == mt && md2.len() == size;
        if stable
            && file.bytes.len() <= self.inner.max_bytes
            && self.inner.mutations.load(Ordering::Acquire) == gen_before
            && self.inner.epoch.load(Ordering::Acquire) == epoch
        {
            let len = file.bytes.len();
            if let Ok(mut m) = self.inner.shards[sh].write() {
                let tick = self.inner.tick.fetch_add(1, Ordering::Relaxed);
                if let Some(old) = m.insert(
                    key,
                    Entry {
                        file: file.clone(),
                        last_used: AtomicU64::new(tick),
                    },
                ) {
                    self.inner
                        .bytes
                        .fetch_sub(old.file.bytes.len(), Ordering::AcqRel);
                }
                self.inner.bytes.fetch_add(len, Ordering::AcqRel);
            }
            self.inner.evict_to_fit();
        }
        Some(file)
    }

    /// Bytes via cache when admissible, otherwise a plain uncached read.
    pub fn read_cached_bytes(&self, path: &Path) -> std::io::Result<Arc<[u8]>> {
        if let Some(f) = self.get_or_load(path) {
            return Ok(f.bytes.clone());
        }
        std::fs::read(path).map(|v| Arc::from(v.into_boxed_slice()))
    }

    pub fn invalidate_path(&self, path: &Path) {
        let key = norm_key(path);
        self.inner.mutations.fetch_add(1, Ordering::AcqRel);
        self.inner.remove_key(&key);
    }

    pub fn invalidate_paths(&self, cwd: &Path, rels: &[String]) {
        for r in rels {
            let p = Path::new(r);
            if p.is_absolute() {
                self.invalidate_path(p);
            } else {
                self.invalidate_path(&cwd.join(p));
            }
        }
    }

    pub fn invalidate_root(&self, root: &Path) {
        let key = norm_key(root);
        self.inner.mutations.fetch_add(1, Ordering::AcqRel);
        self.inner.purge_prefix(&key);
    }

    /// Start (idempotently) a live OS watcher for `root`.
    pub fn watch_root(&self, root: &Path) {
        let key = norm_key(root);
        if let Ok(mut w) = self.watchers.lock() {
            if w.get(&key).is_some_and(|wt| wt.is_alive()) {
                return;
            }
            w.remove(&key);
            if let Some(wt) =
                watcher::Watcher::start(self.inner.clone(), root.to_path_buf(), key.clone())
            {
                w.insert(key, wt);
            }
        }
    }

    pub fn stats(&self) -> CacheStats {
        let entries = self
            .inner
            .shards
            .iter()
            .map(|s| s.read().map(|m| m.len()).unwrap_or(0))
            .sum();
        CacheStats {
            entries,
            bytes: self.inner.bytes.load(Ordering::Acquire),
            max_bytes: self.inner.max_bytes,
            hits: self.inner.hits.load(Ordering::Relaxed),
            misses: self.inner.misses.load(Ordering::Relaxed),
            evictions: self.inner.evictions.load(Ordering::Relaxed),
            epoch: self.inner.epoch.load(Ordering::Acquire),
            watched_roots: self.watchers.lock().map(|w| w.len()).unwrap_or(0),
        }
    }
}

impl Default for WorkspaceCache {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for WorkspaceCache {
    fn drop(&mut self) {
        if let Ok(mut w) = self.watchers.lock() {
            w.clear(); // Watcher::drop stops + joins each thread
        }
    }
}

static GLOBAL: OnceLock<WorkspaceCache> = OnceLock::new();

pub fn global() -> &'static WorkspaceCache {
    GLOBAL.get_or_init(WorkspaceCache::new)
}
pub fn get_or_load(path: &Path) -> Option<Arc<CachedFile>> {
    global().get_or_load(path)
}
pub fn read_cached_bytes(path: &Path) -> std::io::Result<Arc<[u8]>> {
    global().read_cached_bytes(path)
}
/// Cached read returning an owned buffer (for callers that need `Vec<u8>`).
pub fn read_cached_vec(path: &Path) -> std::io::Result<Vec<u8>> {
    read_cached_bytes(path).map(|a| a.to_vec())
}
pub fn invalidate_path(path: &Path) {
    global().invalidate_path(path)
}
pub fn invalidate_paths(cwd: &Path, rels: &[String]) {
    global().invalidate_paths(cwd, rels)
}
pub fn invalidate_root(root: &Path) {
    global().invalidate_root(root)
}
pub fn watch_root(root: &Path) {
    global().watch_root(root)
}
pub fn stats() -> CacheStats {
    global().stats()
}

#[cfg(windows)]
mod watcher {
    use super::*;
    use std::os::windows::ffi::OsStrExt;

    type Handle = *mut core::ffi::c_void;
    const INVALID_HANDLE: Handle = -1isize as Handle;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: Handle,
    }

    extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            sec: *const core::ffi::c_void,
            disp: u32,
            flags: u32,
            tmpl: Handle,
        ) -> Handle;
        fn ReadDirectoryChangesW(
            h: Handle,
            buf: *mut u8,
            len: u32,
            subtree: i32,
            filter: u32,
            returned: *mut u32,
            ov: *mut Overlapped,
            cb: *const core::ffi::c_void,
        ) -> i32;
        fn CreateEventW(
            sec: *const core::ffi::c_void,
            manual: i32,
            initial: i32,
            name: *const u16,
        ) -> Handle;
        fn SetEvent(h: Handle) -> i32;
        fn ResetEvent(h: Handle) -> i32;
        fn WaitForMultipleObjects(n: u32, hs: *const Handle, all: i32, ms: u32) -> u32;
        fn GetOverlappedResult(h: Handle, ov: *mut Overlapped, n: *mut u32, wait: i32) -> i32;
        fn CancelIoEx(h: Handle, ov: *mut core::ffi::c_void) -> i32;
        fn CloseHandle(h: Handle) -> i32;
    }

    const FILE_LIST_DIRECTORY: u32 = 0x1;
    const SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;
    const OPEN_EXISTING: u32 = 3;
    const FLAGS: u32 = 0x0200_0000 | 0x4000_0000; // BACKUP_SEMANTICS | OVERLAPPED
    const FILTER: u32 = 0x1 | 0x2 | 0x8 | 0x10; // FILE_NAME | DIR_NAME | SIZE | LAST_WRITE
    const INFINITE: u32 = 0xFFFF_FFFF;

    pub struct Watcher {
        stop: usize,
        alive: Arc<std::sync::atomic::AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Watcher {
        pub(super) fn is_alive(&self) -> bool {
            self.alive.load(Ordering::Acquire)
        }

        pub(super) fn start(inner: Arc<Inner>, root: PathBuf, key: PathBuf) -> Option<Watcher> {
            let wide: Vec<u16> = root.as_os_str().encode_wide().chain(Some(0)).collect();
            // SAFETY: plain Win32 calls with valid, NUL-terminated buffers.
            let (dir, ev, stop) = unsafe {
                let dir = CreateFileW(
                    wide.as_ptr(),
                    FILE_LIST_DIRECTORY,
                    SHARE_ALL,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FLAGS,
                    std::ptr::null_mut(),
                );
                if dir == INVALID_HANDLE || dir.is_null() {
                    return None;
                }
                let ev = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
                let stop = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
                if ev.is_null() || stop.is_null() {
                    if !ev.is_null() {
                        CloseHandle(ev);
                    }
                    if !stop.is_null() {
                        CloseHandle(stop);
                    }
                    CloseHandle(dir);
                    return None;
                }
                (dir as usize, ev as usize, stop as usize)
            };
            let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
            let alive_th = alive.clone();
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<()>(1);
            let th = match std::thread::Builder::new()
                .name("ap-ws-watch".into())
                .spawn(move || {
                    run(
                        inner,
                        dir as Handle,
                        ev as Handle,
                        stop as Handle,
                        key,
                        alive_th,
                        Some(ready_tx),
                    )
                }) {
                Ok(t) => t,
                Err(_) => {
                    // Close all three handles cleanly if thread creation fails.
                    unsafe {
                        CloseHandle(dir as Handle);
                        CloseHandle(ev as Handle);
                        CloseHandle(stop as Handle);
                    }
                    return None;
                }
            };
            let _ = ready_rx.recv_timeout(std::time::Duration::from_millis(500));
            Some(Watcher {
                stop,
                alive,
                thread: Some(th),
            })
        }
    }

    impl Drop for Watcher {
        fn drop(&mut self) {
            // SAFETY: `stop` is a live event handle owned by us; thread closes dir/ev.
            let h = self.stop as Handle;
            unsafe {
                SetEvent(h);
            }
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
            unsafe {
                CloseHandle(h);
            }
        }
    }

    fn run(
        inner: Arc<Inner>,
        dir: Handle,
        ev: Handle,
        stop: Handle,
        root: PathBuf,
        alive: Arc<std::sync::atomic::AtomicBool>,
        mut ready: Option<std::sync::mpsc::SyncSender<()>>,
    ) {
        let mut buf = vec![0u32; 16 * 1024]; // 64 KiB, DWORD aligned
        let waits = [ev, stop];
        loop {
            let mut ov = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: ev,
            };
            // SAFETY: buffer + overlapped outlive the pending I/O (cancelled/awaited below).
            unsafe {
                ResetEvent(ev);
                let ok = ReadDirectoryChangesW(
                    dir,
                    buf.as_mut_ptr() as *mut u8,
                    (buf.len() * 4) as u32,
                    1,
                    FILTER,
                    std::ptr::null_mut(),
                    &mut ov,
                    std::ptr::null(),
                );
                if let Some(tx) = ready.take() {
                    let _ = tx.try_send(());
                }
                if ok == 0 {
                    purge_all(&inner, &root);
                    break;
                }
                let r = WaitForMultipleObjects(2, waits.as_ptr(), 0, INFINITE);
                if r == 1 {
                    CancelIoEx(dir, (&mut ov as *mut Overlapped).cast());
                    let mut n = 0u32;
                    GetOverlappedResult(dir, &mut ov, &mut n, 1);
                    break;
                }
                if r != 0 {
                    CancelIoEx(dir, (&mut ov as *mut Overlapped).cast());
                    let mut n = 0u32;
                    GetOverlappedResult(dir, &mut ov, &mut n, 1);
                    purge_all(&inner, &root);
                    break;
                }
                let mut n = 0u32;
                let good = GetOverlappedResult(dir, &mut ov, &mut n, 0);
                if good == 0 || n == 0 {
                    purge_all(&inner, &root); // overflow / ERROR_NOTIFY_ENUM_DIR
                    continue;
                }
                parse(&inner, &root, &buf, n as usize);
            }
        }
        alive.store(false, Ordering::Release);
        unsafe {
            CloseHandle(ev);
            CloseHandle(dir);
        }
    }

    fn purge_all(inner: &Inner, root: &Path) {
        inner.epoch.fetch_add(1, Ordering::AcqRel);
        inner.mutations.fetch_add(1, Ordering::AcqRel);
        inner.purge_prefix(root);
    }

    fn parse(inner: &Inner, root: &Path, buf: &[u32], total: usize) {
        let base = buf.as_ptr() as *const u8;
        let mut off = 0usize;
        while off + 12 <= total {
            // SAFETY: bounds checked against `total`; records are DWORD aligned by the kernel.
            let (next, action, name_len) = unsafe {
                let p = base.add(off) as *const u32;
                (*p as usize, *p.add(1), *p.add(2) as usize)
            };
            if off + 12 + name_len > total {
                break;
            }
            let units: Vec<u16> = (0..name_len / 2)
                .map(|i| unsafe {
                    std::ptr::read_unaligned(base.add(off + 12 + i * 2) as *const u16)
                })
                .collect();
            let rel = String::from_utf16_lossy(&units);
            let full = norm_key(&root.join(&rel));
            let relevant = !skipped_component(Path::new(&rel));
            if relevant {
                inner.mutations.fetch_add(1, Ordering::AcqRel);
                let hit = inner.remove_key(&full);
                if !hit && matches!(action, 2 | 4) {
                    inner.purge_prefix(&full);
                }
            }
            if next == 0 {
                break;
            }
            off += next;
        }
    }
}

#[cfg(not(windows))]
mod watcher {
    use super::*;
    /// No-op on non-Windows targets: stat validation + write-through invalidation apply.
    pub struct Watcher;
    impl Watcher {
        pub(super) fn is_alive(&self) -> bool {
            false
        }
        pub(super) fn start(_inner: Arc<Inner>, _root: PathBuf, _key: PathBuf) -> Option<Watcher> {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ap_wc_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn workspace_cache_hit_then_write_invalidates() {
        let d = tmpdir("wr");
        let f = d.join("a.txt");
        fs::write(&f, "one").unwrap();
        let c = WorkspaceCache::with_max_bytes(1 << 20);
        assert_eq!(&*c.read_cached_bytes(&f).unwrap(), b"one");
        assert_eq!(&*c.read_cached_bytes(&f).unwrap(), b"one");
        assert_eq!(c.stats().hits, 1);
        fs::write(&f, "two").unwrap(); // same size
        c.invalidate_path(&f);
        assert_eq!(&*c.read_cached_bytes(&f).unwrap(), b"two");
        fs::write(&f, "three!").unwrap(); // size change caught without invalidation
        assert_eq!(&*c.read_cached_bytes(&f).unwrap(), b"three!");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn workspace_cache_rename_never_serves_stale() {
        let d = tmpdir("mv");
        let a = d.join("a.rs");
        let b = d.join("b.rs");
        fs::write(&a, "fn a() {}").unwrap();
        let c = WorkspaceCache::with_max_bytes(1 << 20);
        c.read_cached_bytes(&a).unwrap();
        fs::rename(&a, &b).unwrap();
        c.invalidate_paths(&d, &["a.rs".to_string(), "b.rs".to_string()]);
        assert!(c.read_cached_bytes(&a).is_err());
        assert_eq!(&*c.read_cached_bytes(&b).unwrap(), b"fn a() {}");
        c.invalidate_root(&d);
        assert_eq!(c.stats().entries, 0);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn workspace_cache_rejects_binary_big_and_skipped() {
        let d = tmpdir("adm");
        fs::write(d.join("bin.dat"), [1u8, 0, 2]).unwrap();
        fs::write(d.join("Cargo.lock"), "x").unwrap();
        fs::create_dir_all(d.join("node_modules")).unwrap();
        fs::write(d.join("node_modules").join("m.js"), "x").unwrap();
        fs::write(d.join("big.txt"), vec![b'a'; (MAX_FILE_BYTES + 1) as usize]).unwrap();
        let c = WorkspaceCache::with_max_bytes(1 << 20);
        assert!(c.get_or_load(&d.join("bin.dat")).is_none());
        assert!(c.get_or_load(&d.join("Cargo.lock")).is_none());
        assert!(c
            .get_or_load(&d.join("node_modules").join("m.js"))
            .is_none());
        assert!(c.get_or_load(&d.join("big.txt")).is_none());
        // uncached fallback still reads
        assert_eq!(c.read_cached_bytes(&d.join("Cargo.lock")).unwrap().len(), 1);
        assert_eq!(c.stats().entries, 0);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn workspace_cache_symlink_rejected() {
        let d = tmpdir("sym");
        let t = d.join("t.txt");
        fs::write(&t, "hi").unwrap();
        let l = d.join("l.txt");
        #[cfg(unix)]
        let ok = std::os::unix::fs::symlink(&t, &l).is_ok();
        #[cfg(windows)]
        let ok = std::os::windows::fs::symlink_file(&t, &l).is_ok();
        if ok {
            let c = WorkspaceCache::with_max_bytes(1 << 20);
            assert!(c.get_or_load(&l).is_none());
            assert!(c.get_or_load(&t).is_some());
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn workspace_cache_eviction_is_bounded() {
        let d = tmpdir("evict");
        let c = WorkspaceCache::with_max_bytes(1000);
        for i in 0..10 {
            let f = d.join(format!("f{i}.txt"));
            fs::write(&f, vec![b'x'; 300]).unwrap();
            c.read_cached_bytes(&f).unwrap();
            assert!(c.stats().bytes <= 1000);
        }
        let s = c.stats();
        assert!(s.entries <= 3 && s.evictions >= 7, "{s:?}");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn workspace_cache_lazy_views() {
        let d = tmpdir("lazy");
        let f = d.join("m.rs");
        fs::write(&f, "pub fn alpha() {}\nstruct Beta;\n").unwrap();
        let c = WorkspaceCache::with_max_bytes(1 << 20);
        let cf = c.get_or_load(&f).unwrap();
        assert_eq!(&*cf.line_offsets(), &[0u32, 18][..]);
        assert_eq!(cf.symbol_summary(), &["1:fn alpha", "2:struct Beta"]);
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(windows)]
    #[test]
    fn workspace_cache_watcher_evicts_on_write() {
        let d = tmpdir("watch");
        let f = d.join("w.txt");
        fs::write(&f, "aaaa").unwrap();
        let c = WorkspaceCache::with_max_bytes(1 << 20);
        c.watch_root(&d);
        assert_eq!(c.stats().watched_roots, 1);
        c.read_cached_bytes(&f).unwrap();
        assert_eq!(c.stats().entries, 1);
        fs::write(&f, "bbbb").unwrap();
        let mut gone = false;
        for _ in 0..200 {
            if c.stats().entries == 0 {
                gone = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(gone, "watcher did not evict");
        assert_eq!(&*c.read_cached_bytes(&f).unwrap(), b"bbbb");
        drop(c); // clean shutdown joins watcher thread
        let _ = fs::remove_dir_all(&d);
    }
}
