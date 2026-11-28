use std::collections::BTreeMap;
use std::sync::Arc;

use forensic_rs::bridge::client::BridgeClient;
use forensic_rs::bridge::server::ForensicBridgeBuilder;
use forensic_rs::capabilities::{
    CapabilityError, CapabilityErrorKind, CapabilityResult, CapabilityValue, HookedProvider, Page,
    PageRequest, ProviderHook, ResourceContent, ResourceMetadata, VfsProvider, VirtualEntry,
};
use forensic_rs::prelude::testing::InMemoryVirtualFileSystem;
use forensic_rs::prelude::*;
use frnsc_amcache::amcache::AmCacheReader;
use frnsc_hive::reader::{open_hive_with_logs, HiveRegistryReader};

const AMCACHE_PATH: &str = "Windows/AppCompat/Programs/Amcache.hve";

/// A `ProviderHook` that recognizes `Amcache.hve` by content (not just name)
/// inside a plain `VfsProvider`-served filesystem, and exposes its parsed
/// AmCache categories/records under that file's `[amcache]` child — the file
/// stays a normal, readable leaf, and is *also* a node you can list further,
/// entirely through forensic-rs's stock `HookedProvider` (no bespoke
/// provider needed).
///
/// Deliberately holds no parsed records: every `virtual_children`/
/// `read_virtual` call re-derives a fresh iterator from the registry and
/// only materializes the slice actually requested. A category could hold
/// millions of entries — caching a fully-parsed `Vec` per category the first
/// time it's touched would mean retaining all of it in memory forever after
/// just one page was ever requested.
struct AmcacheHook {
    // `AmCacheReader` owns an `Arc<dyn Registry>` + a resolved root `RawKey`
    // (see `frnsc_amcache::amcache`), so it's plain `Send + Sync` and lives
    // here as a normal field, resolved once at startup — no leaking, no
    // re-deriving the hive root on every access.
    amcache: AmCacheReader,
}

impl AmcacheHook {
    fn category_count(&self, category: &str) -> ForensicResult<Option<u64>> {
        let amcache = &self.amcache;
        Ok(Some(match category {
            "Applications" => amcache.applications_count()?,
            "ApplicationFiles" => amcache.application_files_count()?,
            "ApplicationShortcuts" => amcache.application_shortcuts_count()?,
            "DeviceContainers" => amcache.device_containers_count()?,
            "DriverBinaries" => amcache.driver_binaries_count()?,
            "DriverPackages" => amcache.driver_package_count()?,
            "DevicePnps" => amcache.device_pnps_count()?,
            "DeviceInterfaces" => amcache.device_interfaces_count()?,
            "DeviceUsbHubClasses" => amcache.device_usb_hub_classes_count()?,
            _ => return Ok(None),
        }))
    }

    /// Streams a page of a category straight off a fresh iterator — nothing
    /// beyond `offset + limit` records is ever parsed, and none of it is
    /// kept around after this call returns. `Iterator::skip`/`take` still
    /// parse (and discard) each skipped record, since these iterators have
    /// no way to jump straight to an offset — this fixes unbounded memory
    /// growth, not repeated-parse cost on very deep pagination.
    fn category_entries(
        &self,
        category: &str,
        offset: u64,
        limit: u64,
    ) -> ForensicResult<Option<(Vec<VirtualEntry>, u64)>> {
        fn page<T>(
            items: impl Iterator<Item = T>,
            offset: u64,
            limit: u64,
            describe: impl Fn(&T) -> String,
        ) -> Vec<VirtualEntry> {
            items
                .enumerate()
                .skip(usize::try_from(offset).unwrap_or(usize::MAX))
                .take(usize::try_from(limit).unwrap_or(usize::MAX))
                .map(|(idx, item)| {
                    VirtualEntry::leaf(idx.to_string()).with_description(describe(&item))
                })
                .collect()
        }

        let Some(total) = self.category_count(category)? else {
            return Ok(None);
        };
        let amcache = &self.amcache;
        let entries = match category {
            "Applications" => page(amcache.applications()?, offset, limit, |a| a.name.clone()),
            "ApplicationFiles" => page(amcache.application_files()?, offset, limit, |f| {
                f.path.clone()
            }),
            "ApplicationShortcuts" => page(amcache.application_shortcuts()?, offset, limit, |s| {
                s.path.clone()
            }),
            "DeviceContainers" => page(amcache.device_containers()?, offset, limit, |d| {
                d.friendly_name.clone()
            }),
            "DriverBinaries" => page(amcache.driver_binaries()?, offset, limit, |d| {
                d.driver_name.clone()
            }),
            "DriverPackages" => page(amcache.driver_package()?, offset, limit, |d| {
                d.directory.clone()
            }),
            "DevicePnps" => page(amcache.device_pnps()?, offset, limit, |d| {
                d.description.clone()
            }),
            "DeviceInterfaces" => page(amcache.device_interfaces()?, offset, limit, |d| {
                let enabled = [
                    &d.accelerometer_3d,
                    &d.activity_detection,
                    &d.ambient_light,
                    &d.barometer,
                    &d.custom,
                    &d.floor_elevation,
                    &d.geomagnetic_orientation,
                    &d.gravity_vector,
                    &d.gyrometer_3d,
                    &d.humidity,
                    &d.linear_accelerometer,
                    &d.magnetometer_3d,
                    &d.orientation,
                    &d.pedometer,
                    &d.proximity,
                    &d.relative_orientation,
                    &d.simple_device_orientation,
                    &d.temperature,
                    &d.energy_meter,
                ]
                .into_iter()
                .filter(|flag| flag.as_str() == "1")
                .count();
                format!("{enabled} sensor interface(s) enabled")
            }),
            "DeviceUsbHubClasses" => page(amcache.device_usb_hub_classes()?, offset, limit, |d| {
                d.inf.clone()
            }),
            _ => return Ok(None),
        };
        Ok(Some((entries, total)))
    }

    /// Fetches exactly one record via `Iterator::nth`, without materializing
    /// or retaining anything beyond it.
    fn record_value(&self, category: &str, idx: usize) -> ForensicResult<Option<CapabilityValue>> {
        let amcache = &self.amcache;
        Ok(match category {
            "Applications" => amcache
                .applications()?
                .nth(idx)
                .map(|v| CapabilityValue::from(&v)),
            "ApplicationFiles" => amcache
                .application_files()?
                .nth(idx)
                .map(|v| CapabilityValue::from(&v)),
            "ApplicationShortcuts" => amcache
                .application_shortcuts()?
                .nth(idx)
                .map(|v| CapabilityValue::from(&v)),
            "DeviceContainers" => amcache
                .device_containers()?
                .nth(idx)
                .map(|v| CapabilityValue::from(&v)),
            "DriverBinaries" => amcache
                .driver_binaries()?
                .nth(idx)
                .map(|v| CapabilityValue::from(&v)),
            "DriverPackages" => amcache
                .driver_package()?
                .nth(idx)
                .map(|v| CapabilityValue::from(&v)),
            "DevicePnps" => amcache
                .device_pnps()?
                .nth(idx)
                .map(|v| CapabilityValue::from(&v)),
            "DeviceInterfaces" => amcache
                .device_interfaces()?
                .nth(idx)
                .map(|v| CapabilityValue::from(&v)),
            "DeviceUsbHubClasses" => amcache
                .device_usb_hub_classes()?
                .nth(idx)
                .map(|v| CapabilityValue::from(&v)),
            _ => None,
        })
    }
}

const CATEGORIES: &[&str] = &[
    "Applications",
    "ApplicationFiles",
    "ApplicationShortcuts",
    "DeviceContainers",
    "DriverBinaries",
    "DriverPackages",
    "DevicePnps",
    "DeviceInterfaces",
    "DeviceUsbHubClasses",
];

/// The capability error for a failed AmCache read.
fn amcache_error(error: ForensicError) -> CapabilityError {
    CapabilityError::from_forensic(&error, "AmCache record")
}

fn not_found(what: String) -> CapabilityError {
    CapabilityError::new(CapabilityErrorKind::NotFound, what)
}

fn ensure_not_cancelled(cancellation: &CancellationToken) -> CapabilityResult<()> {
    if cancellation.is_cancelled() {
        return Err(CapabilityError::new(
            CapabilityErrorKind::Cancelled,
            "operation cancelled",
        ));
    }
    Ok(())
}

impl ProviderHook for AmcacheHook {
    fn name(&self) -> &str {
        "amcache"
    }

    fn matches_path(&self, path: &str) -> bool {
        path.ends_with("Amcache.hve")
    }

    fn matches_value(&self, _path: &str, value: &CapabilityValue) -> bool {
        // `value` is only a bounded content peek (`HOOK_PROBE_LEN` bytes, see
        // `VfsProvider::probe_value` in forensic-rs) — enough to check the
        // registry hive's magic bytes.
        matches!(value, CapabilityValue::Bytes(bytes) if bytes.starts_with(b"regf"))
    }

    fn virtual_children(
        &self,
        _parent_path: &str,
        _parent_value: &CapabilityValue,
        virtual_path: &str,
        page: PageRequest,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<Page<VirtualEntry>> {
        ensure_not_cancelled(cancellation)?;
        if virtual_path.is_empty() {
            // The hook's own root: the AmCache categories, free (no parsing).
            let categories = CATEGORIES
                .iter()
                .map(|name| VirtualEntry::container(*name))
                .collect();
            return Ok(Page::from_vec(categories, page));
        }

        let (entries, total) = self
            .category_entries(virtual_path, page.offset, page.limit)
            .map_err(amcache_error)?
            .ok_or_else(|| not_found(format!("unknown AmCache category: {virtual_path}")))?;
        Ok(Page::with_total(entries, total, page.offset))
    }

    fn read_virtual(
        &self,
        _parent_path: &str,
        virtual_path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<ResourceContent> {
        ensure_not_cancelled(cancellation)?;
        let (category, idx) = virtual_path
            .split_once('/')
            .ok_or_else(|| not_found(format!("cannot read AmCache category: {virtual_path}")))?;
        let idx: usize = idx
            .parse()
            .map_err(|_| not_found(format!("invalid record index: {idx}")))?;
        let value = self
            .record_value(category, idx)
            .map_err(amcache_error)?
            .ok_or_else(|| not_found(format!("record not found: {virtual_path}")))?;
        Ok(ResourceContent::Structured {
            value,
            media_type: None,
        })
    }

    fn metadata_virtual(
        &self,
        _parent_path: &str,
        virtual_path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<ResourceMetadata> {
        ensure_not_cancelled(cancellation)?;
        let mut values = BTreeMap::new();
        if let Some(count) = self.category_count(virtual_path).map_err(amcache_error)? {
            values.insert(Text::Borrowed("count"), CapabilityValue::U64(count));
        }
        Ok(ResourceMetadata {
            values,
            ..ResourceMetadata::default()
        })
    }
}

/// The `VfsProvider`'s descriptor ID, which the bridge addresses it by.
const FILESYSTEM: &str = "filesystem";

/// Everything a UI would do on load: list providers, walk the dummy
/// filesystem down to the hive, read it as a raw file, then re-explore the
/// same file's `[amcache]` child as a parsed AmCache tree.
fn simulate_ui(client: BridgeClient) -> CapabilityResult<()> {
    let providers: Vec<String> = client.list_providers()?.into_iter().map(|p| p.id).collect();
    println!("providers: {providers:?}");

    for dir in [
        "",
        "Windows",
        "Windows/AppCompat",
        "Windows/AppCompat/Programs",
    ] {
        let page = client.children(FILESYSTEM, dir)?;
        let names: Vec<&str> = page.entries.iter().map(|e| e.name.as_str()).collect();
        println!("children(\"{dir}\") -> total={} {names:?}", page.total);
    }

    // Leaf side: read the hive like any other file.
    match client.read(FILESYSTEM, AMCACHE_PATH)? {
        ResourceContent::Bytes { data, .. } => println!(
            "read(\"{AMCACHE_PATH}\") -> {} bytes, magic={:?}",
            data.len(),
            String::from_utf8_lossy(&data[..4.min(data.len())])
        ),
        other => println!("read(\"{AMCACHE_PATH}\") -> unexpected content: {other:?}"),
    }

    // Node side: the very same file also lists the hook's `[amcache]` child.
    let page = client.children(FILESYSTEM, AMCACHE_PATH)?;
    let names: Vec<&str> = page.entries.iter().map(|e| e.name.as_str()).collect();
    println!(
        "children(\"{AMCACHE_PATH}\") -> total={} {names:?}",
        page.total
    );

    let hook_root = format!("{AMCACHE_PATH}/[amcache]");
    let page = client.children(FILESYSTEM, &hook_root)?;
    let names: Vec<&str> = page.entries.iter().map(|e| e.name.as_str()).collect();
    println!(
        "children(\"{hook_root}\") -> total={} {names:?}",
        page.total
    );

    let applications_path = format!("{hook_root}/Applications");
    let page = client.children(FILESYSTEM, &applications_path)?;
    println!(
        "children(\"{applications_path}\") -> total={} first={:?}",
        page.total,
        page.entries.first().map(|e| e.name.as_str())
    );

    let first_app_path = format!("{applications_path}/0");
    let content = client.read(FILESYSTEM, &first_app_path)?;
    println!("read(\"{first_app_path}\") -> {content:?}");

    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut in_memory_fs = InMemoryVirtualFileSystem::new();
    in_memory_fs.add_file(
        "Users/alice/Desktop/notes.txt",
        b"todo: review amcache findings".to_vec(),
    );
    in_memory_fs.add_file(
        "Users/alice/Downloads/setup.exe",
        b"MZ\x90\x00fake-installer".to_vec(),
    );
    in_memory_fs.add_file(
        "Windows/System32/drivers/etc/hosts",
        b"127.0.0.1 localhost".to_vec(),
    );
    let hive_bytes = std::fs::read("./artifacts/C/Windows/AppCompat/Programs/Amcache.hve")
        .expect("Amcache.hve fixture not found under ./artifacts/C/Windows/AppCompat/Programs");
    in_memory_fs.add_file(AMCACHE_PATH, hive_bytes);

    let fs: Arc<dyn FileSystem> = Arc::new(in_memory_fs);

    let mut reader = HiveRegistryReader::new();
    let mut findings = Vec::new();
    let hive_file = open_hive_with_logs(
        &fs,
        FPath::new(r"Windows\AppCompat\Programs"),
        "Amcache.hve",
        &mut findings,
    )
    .expect("failed to open Amcache.hve from the in-memory filesystem");
    reader.add_other("Amcache", hive_file);
    let root = reader
        .other_hive_root("Amcache")
        .expect("Amcache hive was just mounted above");
    let registry: Arc<dyn Registry> = Arc::new(reader);
    let amcache = AmCacheReader::new(registry, root);

    // Nothing is parsed yet at this point — a category is only enumerated,
    // and only as many records as requested, when the bridge actually
    // receives a request that reaches into it (see `AmcacheHook` above).
    let provider = HookedProvider::new(VfsProvider::new(fs)).with_hook(AmcacheHook { amcache })?;

    let client = ForensicBridgeBuilder::new()
        .add_provider(provider)
        .spawn()?;

    // A dedicated thread stands in for a UI: it only ever talks to the
    // bridge through the cloneable `BridgeClient` handle, same as a real
    // frontend thread would.
    let ui_client = client.clone();
    let ui_thread = std::thread::spawn(move || simulate_ui(ui_client));
    ui_thread.join().expect("UI thread panicked")?;

    client.shutdown()?;
    Ok(())
}
