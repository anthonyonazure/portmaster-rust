//! Tests for the filter list update flow (Go `filterlists/performUpdate`).

use std::sync::Arc;

use pm_database::{Databases, MemoryStorage};
use pm_intel::{
    update_filter_lists, Category, EntryResource, FilterLists, ListEntry, ListIndexFile, Source,
    BASE_LIST_FILE, URGENT_LIST_FILE,
};
use pm_updates::{Artifact, Version};

fn cache() -> pm_database::Interface {
    let databases = Arc::new(Databases::without_disk());
    databases
        .register_injected("cache", "Cache database")
        .expect("register");
    databases
        .inject("cache", Box::new(MemoryStorage::new()))
        .expect("inject");
    pm_intel::cache_interface(&databases)
}

fn entry(entity: &str, source: &str) -> ListEntry {
    ListEntry {
        type_: "domain".to_string(),
        entity: entity.to_string(),
        whitelist: false,
        resources: vec![EntryResource {
            source_id: source.to_string(),
            resource_id: "r1".to_string(),
        }],
    }
}

fn encode_uvarint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            return out;
        }
    }
}

fn write_list(dir: &std::path::Path, name: &str, entries: &[ListEntry]) -> String {
    let mut data = vec![pm_dsd::format::LIST, pm_dsd::format::JSON];
    for entry in entries {
        let json = serde_json::to_vec(entry).expect("entry json");
        data.extend(encode_uvarint(json.len() as u64));
        data.extend(json);
    }
    let path = dir.join(name);
    std::fs::write(&path, data).expect("write list file");
    path.to_string_lossy().into_owned()
}

fn artifact(filename: &str, local_file: &str, version: &str) -> Artifact {
    Artifact {
        filename: filename.to_string(),
        local_file: local_file.to_string(),
        version: version.to_string(),
        version_num: Version::parse(version).ok(),
        ..Artifact::default()
    }
}

fn temp_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pm-intel-flow-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("create dir");
    dir
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[test]
fn applies_pending_files_and_tracks_the_cache_version() {
    let dir = temp_dir();
    let base = write_list(&dir, "base.dsdl", &[entry("base.example", "a")]);
    let urgent = write_list(&dir, "urgent.dsdl", &[entry("urgent.example", "b")]);
    let index_file = dir.join("index.dsd");
    let index = ListIndexFile {
        version: "v2025.04.14".to_string(),
        categories: vec![Category {
            id: "ADS".to_string(),
            name: "Ads".to_string(),
            ..Category::default()
        }],
        sources: vec![Source {
            id: "a".to_string(),
            category: "ADS".to_string(),
            ..Source::default()
        }],
        ..ListIndexFile::default()
    };
    std::fs::write(
        &index_file,
        pm_dsd::dump(&index, pm_dsd::format::JSON).expect("index dsd"),
    )
    .expect("write index");

    let lists = FilterLists::with_capacity(cache(), 1000, 100, 10, 100, 100);
    let cache_db = lists.cache();

    // First run: both files are newer than the empty cache and are applied.
    let update = update_filter_lists(
        &lists,
        cache_db,
        &index_file,
        "2025.04.14",
        vec![
            artifact(BASE_LIST_FILE, &base, "2.0.0"),
            artifact(URGENT_LIST_FILE, &urgent, "2.5.0"),
        ],
        now(),
    )
    .expect("update")
    .expect("pending update");
    assert_eq!(update.version, "2.5.0");
    assert!(update.report.rebuilt);
    assert_eq!(update.report.files, 2);
    assert_eq!(
        lists.lookup_domain("base.example.").expect("lookup"),
        vec!["a".to_string()]
    );
    assert_eq!(
        lists.lookup_domain("urgent.example.").expect("lookup"),
        vec!["b".to_string()]
    );

    // The index was cached as a side effect.
    assert!(ListIndexFile::load(cache_db).expect("load").is_some());

    // Second run: the cache is current.
    assert_eq!(
        update_filter_lists(
            &lists,
            cache_db,
            &index_file,
            "2025.04.14",
            vec![
                artifact(BASE_LIST_FILE, &base, "2.0.0"),
                artifact(URGENT_LIST_FILE, &urgent, "2.5.0"),
            ],
            now(),
        )
        .expect("update"),
        None
    );

    // A newer urgent file is applied on top without rebuilding.
    let newest = write_list(&dir, "urgent2.dsdl", &[entry("newest.example", "c")]);
    let update = update_filter_lists(
        &lists,
        cache_db,
        &index_file,
        "2025.04.14",
        vec![
            artifact(BASE_LIST_FILE, &base, "2.0.0"),
            artifact(URGENT_LIST_FILE, &urgent, "2.5.0"),
            artifact(URGENT_LIST_FILE, &newest, "3.0.0"),
        ],
        now(),
    )
    .expect("update")
    .expect("newest update");
    assert_eq!(update.version, "3.0.0");
    assert!(!update.report.rebuilt);
    assert_eq!(update.report.files, 1);
    assert_eq!(
        lists.lookup_domain("newest.example.").expect("lookup"),
        vec!["c".to_string()]
    );
    assert_eq!(
        lists.lookup_domain("base.example.").expect("lookup"),
        vec!["a".to_string()]
    );

    let _ = std::fs::remove_dir_all(&dir);
}

fn shared_cache_databases() -> Arc<Databases> {
    let databases = Arc::new(Databases::without_disk());
    databases
        .register_injected("cache", "Cache database")
        .expect("register");
    databases
        .inject("cache", Box::new(MemoryStorage::new()))
        .expect("inject");
    databases
}

fn write_index(dir: &std::path::Path) -> std::path::PathBuf {
    let index_file = dir.join("index.dsd");
    let index = ListIndexFile {
        version: "v2025.04.14".to_string(),
        categories: vec![Category {
            id: "TRAC".to_string(),
            name: "Trackers".to_string(),
            ..Category::default()
        }],
        sources: vec![Source {
            id: "a".to_string(),
            category: "TRAC".to_string(),
            ..Source::default()
        }],
        ..ListIndexFile::default()
    };
    std::fs::write(
        &index_file,
        pm_dsd::dump(&index, pm_dsd::format::JSON).expect("index dsd"),
    )
    .expect("write index");
    index_file
}

/// Regression (Windows VM test, December 2026): when the saved lists could not
/// be loaded at startup, the next update must rebuild them even though the
/// cache database already records the newest version, like Go
/// `getCacheDatabaseVersionOrZero`. Before the fix the update was skipped as
/// "latest version is already used" and no filter list blocked anything.
#[test]
fn unloaded_lists_are_rebuilt_even_when_the_cache_version_is_current() {
    let dir = temp_dir();
    let base = write_list(&dir, "base.dsdl", &[entry("tracker.example", "a")]);
    let index_file = write_index(&dir);
    let files = || vec![artifact(BASE_LIST_FILE, &base, "2.0.0")];
    let databases = shared_cache_databases();

    // First start: the lists are built and the cache records version 2.0.0.
    let first = FilterLists::with_capacity(pm_intel::cache_interface(&databases), 1000, 100, 10, 100, 100);
    update_filter_lists(&first, first.cache(), &index_file, "2025.04.14", files(), now())
        .expect("update")
        .expect("first update applies the files");
    assert_eq!(first.lookup_domain("tracker.example.").expect("lookup"), vec!["a".to_string()]);

    // Restart where loading the saved lists failed: a fresh list set on the
    // same cache database, not loaded, while the cache says 2.0.0 is current.
    let restarted = FilterLists::with_capacity(pm_intel::cache_interface(&databases), 1000, 100, 10, 100, 100);
    assert!(!restarted.is_loaded());
    assert!(restarted.lookup_domain("tracker.example.").expect("lookup").is_empty());

    let update = update_filter_lists(&restarted, restarted.cache(), &index_file, "2025.04.14", files(), now())
        .expect("update");
    assert!(update.is_some(), "lists that are not loaded must be rebuilt, not skipped");
    assert!(restarted.is_loaded());
    assert_eq!(restarted.lookup_domain("tracker.example.").expect("lookup"), vec!["a".to_string()]);

    // Once loaded, the same files are skipped as before.
    assert_eq!(
        update_filter_lists(&restarted, restarted.cache(), &index_file, "2025.04.14", files(), now())
            .expect("update"),
        None
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Builds the filter lists from Safing's released files and looks up well
/// known trackers, the way the firewall does (the name, then each parent).
/// Opt-in because it needs the downloaded files: put `index.dsd`,
/// `base.dsdl`, `intermediate.dsdl` and `urgent.dsdl` in a folder and run
/// `PM_REAL_INTEL_DIR=<folder> cargo test -p pm-intel --test filterlist_flow -- --ignored --nocapture`.
#[test]
#[ignore = "needs Safing's released intel files in PM_REAL_INTEL_DIR"]
fn released_files_build_lists_that_block_known_trackers() {
    let dir = std::path::PathBuf::from(std::env::var("PM_REAL_INTEL_DIR").expect("PM_REAL_INTEL_DIR"));
    let path = |name: &str| dir.join(name).to_string_lossy().into_owned();
    let files = vec![
        artifact(BASE_LIST_FILE, &path("base.dsdl"), "1.0.0"),
        artifact(pm_intel::INTERMEDIATE_LIST_FILE, &path("intermediate.dsdl"), "1.0.0"),
        artifact(URGENT_LIST_FILE, &path("urgent.dsdl"), "1.0.0"),
    ];
    let lists = FilterLists::new(cache());
    let started = std::time::Instant::now();
    update_filter_lists(&lists, lists.cache(), &dir.join("index.dsd"), "2026.10.30", files, now())
        .expect("the released files must be processed")
        .expect("the released files must be applied");
    println!("lists built in {:?}", started.elapsed());
    assert!(lists.is_loaded());

    let trackers = [
        "www.google-analytics.com.",
        "static.hotjar.com.",
        "secure-us.imrworldwide.com.",
        "ads.yahoo.com.",
        "www.googletagmanager.com.",
        "pagead2.googlesyndication.com.",
        "stats.g.doubleclick.net.",
        "connect.facebook.net.",
        "bat.bing.com.",
        "analytics.tiktok.com.",
    ];
    let mut blocked = 0;
    for tracker in trackers {
        let labels: Vec<&str> = tracker.trim_end_matches('.').split('.').collect();
        let hit = (0..labels.len().saturating_sub(1)).find_map(|start| {
            let candidate = format!("{}.", labels[start..].join("."));
            let sources = lists.lookup_domain(&candidate).expect("lookup");
            (!sources.is_empty()).then(|| format!("{candidate} in {}", sources.join(",")))
        });
        println!("{tracker}: {}", hit.as_deref().unwrap_or("not listed"));
        if hit.is_some() {
            blocked += 1;
        }
    }
    assert!(blocked >= 5, "only {blocked} of {} known trackers are listed", trackers.len());
}
