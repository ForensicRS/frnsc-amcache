use std::sync::Arc;

use forensic_rs::prelude::*;
use frnsc_hive::reader::{open_hive_with_logs, HiveRegistryReader};

use crate::amcache::AmCacheReader;
use crate::common::app::InventoryApplication;
use crate::common::app_file::InventoryApplicationFile;
use crate::common::app_shortcut::InventoryApplicationShortcut;
use crate::common::dev_container::InventoryDeviceContainer;
use crate::common::dev_interface::InventoryDeviceInterface;
use crate::common::dev_pnp::InventoryDevicePnp;
use crate::common::dev_usb_hub::InventoryDeviceUsbHubClass;
use crate::common::drv_binary::InventoryDriverBinary;
use crate::common::drv_package::InventoryDriverPackage;

/// The ForensicArtifacts definition of `Amcache.hve`, which this parser reads.
pub const DEFINITION: &str = "WindowsAMCacheHveFile";

/// Conventional directory an `Amcache.hve` lives under on a live/triage
/// filesystem, for a run with no artifact catalog — mirrors how
/// `HiveRegistryReader::from_fs` hardcodes `C:\Windows\System32\Config` for
/// the standard hives.
const AMCACHE_HIVE_DIR: &str = r"C:\Windows\AppCompat\Programs";
const AMCACHE_HIVE_NAME: &str = "Amcache.hve";

/// Adapts [`AmCacheReader`] to forensic-rs's [`ArtifactParserFactory`] pipeline, emitting
/// one [`ForensicData`] per entry across all nine AmCache inventories, each carrying real
/// provenance minted from a source registered against the run's own [`ProvenanceStore`]
/// (via [`ParseContext::register_source`]).
///
/// Stateless (`&self`): all per-run state — the open hive, the host name, the registered
/// source, the acquisition method — lives in a local inside [`Self::open`], never in `self`,
/// so one instance behind an `Arc` can serve the serial pipeline, every parallel worker, and
/// every `AnalysisModule` that needs it.
///
/// Self-sufficient: unlike a caller that already owns an open `Registry`, this parser
/// discovers and opens `Amcache.hve` itself from the `FileSystem` inside `TriageSources`
/// (see [`AmCacheReader`] for the lower-level API when a caller already has a resolved
/// registry + root and wants to read AmCache data directly). With an artifact catalog that has
/// [`DEFINITION`], the hive is located through [`ParseContext::locate_artifact_files`]: at the
/// definition's location, or by its file name on a collection with its own layout. Without
/// one, the conventional path, then a search by name. Every record says which way its hive was
/// found (`artifact.located_by`), and names the definition when the catalog found it.
pub struct AmCacheParserFactory {
    descriptor: ParserDescriptor,
}

impl Default for AmCacheParserFactory {
    fn default() -> Self {
        Self {
            descriptor: ParserDescriptor::new(
                "windows.amcache",
                "AmCache",
                "Parses Windows Amcache.hve InventoryApplication* registry data",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![RegistryArtifacts::AmCache.into()])
            .with_requirements(vec![Requirement::Artifact(ArtifactRef::from_static(
                DEFINITION,
            ))]),
        }
    }
}

impl AmCacheParserFactory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Every `Amcache.hve` of this run, sorted, with how each was found and whether the
    /// catalog found it, plus the problems met while looking: through the run's catalog when it
    /// has [`DEFINITION`], else with [`Self::locate`].
    fn locate_for(ctx: &ParseContext<'_>, fs: &Arc<dyn FileSystem>) -> ForensicResult<Located> {
        let has_definition = ctx
            .sources()
            .catalog()
            .is_some_and(|catalog| catalog.get(DEFINITION).is_some());
        if !has_definition {
            let (paths, errors, found_by) = Self::locate(fs);
            return Ok(Located {
                hives: paths.into_iter().map(|p| (p, found_by)).collect(),
                by_catalog: false,
                errors,
            });
        }
        let located = ctx.locate_artifact_files(&[DEFINITION])?;
        let mut errors = located.errors;
        errors.extend(located.unresolved.into_iter().map(|u| {
            ForensicError::other(
                "catalog",
                format!(
                    "{DEFINITION}: source {:?} was not searched: {}",
                    u.source, u.reason
                ),
            )
        }));
        for note in &located.notes {
            debug!("windows.amcache: {DEFINITION}: {note}");
        }
        // The definition also names the hive's `.LOG1`/`.LOG2`; `open_hive_with_logs` finds those
        // beside the hive itself, so only the hive is a target.
        let hives = located
            .files
            .into_iter()
            .filter(|f| {
                f.path
                    .as_path()
                    .file_name()
                    .is_some_and(|n| n.to_ascii_lowercase().ends_with(".hve"))
            })
            .map(|f| (f.path, f.found_by))
            .collect();
        Ok(Located {
            hives,
            by_catalog: true,
            errors,
        })
    }

    /// Where `Amcache.hve` is on `fs`, for a run with no artifact catalog: the conventional path
    /// when it exists, else every file of that name found by
    /// [frnsc_hive::discovery::find_hives] (a triage collection keeps it in its own folder), plus
    /// the errors met while searching and which of the two it was.
    fn locate(fs: &Arc<dyn FileSystem>) -> (Vec<FPathBuf>, Vec<ForensicError>, FoundBy) {
        let fixed = FPathBuf::from(format!(r"{AMCACHE_HIVE_DIR}\{AMCACHE_HIVE_NAME}"));
        if fs.exists(fixed.as_path()) {
            return (vec![fixed], Vec::new(), FoundBy::Location);
        }
        let found = frnsc_hive::discovery::find_hives(fs.as_ref());
        (found.amcache, found.errors, FoundBy::FileName)
    }

    /// Opens the `Amcache.hve` at `path` (with its `.LOG1`/`.LOG2`), mounts it as a named "other"
    /// hive (the generic `Registry` trait has no way to reach a non-standard hive itself — only
    /// `HiveRegistryReader::other_hive_root` can), and wraps the result in an owned
    /// [`AmCacheReader`]. Integrity findings go to `findings`.
    fn open_hive(
        fs: &Arc<dyn FileSystem>,
        path: &FPath,
        findings: &mut Vec<Finding>,
    ) -> ForensicResult<AmCacheReader> {
        let dir = path.parent().unwrap_or(FPath::new(""));
        let name = path.file_name().unwrap_or(AMCACHE_HIVE_NAME);
        let hive_file = open_hive_with_logs(fs, dir, name, findings).ok_or_else(|| {
            ForensicError::missing_data(
                "Amcache.hve could not be opened",
                CompactString::from(path.to_string()),
            )
        })?;
        let mut hive_reader = HiveRegistryReader::new();
        hive_reader.add_other("Amcache", hive_file);
        let root = hive_reader.other_hive_root("Amcache")?;
        let registry: Arc<dyn Registry> = Arc::new(hive_reader);
        Ok(AmCacheReader::new(registry, root))
    }
}

/// A hive integrity finding (dirty hive, bad checksum, ...) as a run item: `ParseContext` has no
/// channel for findings, and the pipeline turns an `Err` item into one.
fn finding_item(path: &FPath, finding: Finding) -> ForensicResult<ForensicData> {
    let detail = if finding.description.is_empty() {
        String::new()
    } else {
        format!(": {}", finding.description)
    };
    Err(ForensicError::other(
        "amcache hive",
        format!("{path}: {}{detail}", finding.title),
    ))
}

impl ArtifactParserFactory for AmCacheParserFactory {
    fn descriptor(&self) -> &ParserDescriptor {
        &self.descriptor
    }

    /// A filesystem to search. Deliberately does not search it here: [`Self::open`] would only
    /// have to walk it again, and a source with no `Amcache.hve` is an empty run.
    fn can_parse(&self, ctx: &ParseContext<'_>) -> bool {
        ctx.vfs().is_some()
    }

    fn open(&self, ctx: &ParseContext<'_>) -> ForensicResult<ParserRun> {
        let fs = ctx.vfs().ok_or_else(|| {
            ForensicError::missing_data(
                "FileSystem source required",
                CompactString::const_new("AmCacheParserFactory"),
            )
        })?;
        let located = Self::locate_for(ctx, fs)?;
        let definition = located.by_catalog.then_some(DEFINITION);
        let host = ctx.host().to_string();
        let acquisition = ctx.acquisition();
        // Problems first, so they're not buried after thousands of records.
        let mut head: Vec<ForensicResult<ForensicData>> =
            located.errors.into_iter().map(Err).collect();
        let mut records: Box<dyn Iterator<Item = ForensicResult<ForensicData>>> =
            Box::new(std::iter::empty());
        for (path, found_by) in located.hives {
            let mut findings = Vec::new();
            match Self::open_hive(fs, path.as_path(), &mut findings) {
                Ok(amcache) => {
                    let source = ctx.register_source(SourceKey::Path(path.to_string()));
                    let hive =
                        hive_records(amcache, host.clone(), source, acquisition).map(move |item| {
                            item.map(|mut data| {
                                data.set(ARTIFACT_LOCATED_BY, found_by.as_str());
                                if let Some(definition) = definition {
                                    data.set(ARTIFACT_DEFINITION, definition);
                                }
                                data
                            })
                        });
                    records = Box::new(records.chain(hive));
                }
                Err(e) => head.push(Err(e)),
            }
            head.extend(
                findings
                    .into_iter()
                    .map(|f| finding_item(path.as_path(), f)),
            );
        }
        Ok(ParserRun::pull(head.into_iter().chain(records)))
    }
}

/// The `Amcache.hve` files of one run.
struct Located {
    hives: Vec<(FPathBuf, FoundBy)>,
    by_catalog: bool,
    errors: Vec<ForensicError>,
}

/// Every record of one `Amcache.hve`, category after category.
fn hive_records(
    amcache: AmCacheReader,
    host: String,
    source: SourceHandle,
    acquisition: Acquisition,
) -> Box<dyn Iterator<Item = ForensicResult<ForensicData>>> {
    // Each `.xxx()` call below returns an owned iterator (its `OwnedRegKey` holds its own
    // `Arc::clone` of the registry), so the iterators outlive `amcache`.
    // A category missing from the hive (older Windows builds lack some) yields nothing; one
    // that exists but can't be read is one `Err` item, and the other categories go on.
    let (h, s) = (host.clone(), source.clone());
    let iter = category(amcache.applications(), move |v| {
        map_application(&h, &s, acquisition, v)
    })
    .chain({
        let (h, s) = (host.clone(), source.clone());
        category(amcache.application_files(), move |v| {
            map_application_file(&h, &s, acquisition, v)
        })
    })
    .chain({
        let (h, s) = (host.clone(), source.clone());
        category(amcache.application_shortcuts(), move |v| {
            map_application_shortcut(&h, &s, acquisition, v)
        })
    })
    .chain({
        let (h, s) = (host.clone(), source.clone());
        category(amcache.device_containers(), move |v| {
            map_device_container(&h, &s, acquisition, v)
        })
    })
    .chain({
        let (h, s) = (host.clone(), source.clone());
        category(amcache.driver_binaries(), move |v| {
            map_driver_binary(&h, &s, acquisition, v)
        })
    })
    .chain({
        let (h, s) = (host.clone(), source.clone());
        category(amcache.driver_package(), move |v| {
            map_driver_package(&h, &s, acquisition, v)
        })
    })
    .chain({
        let (h, s) = (host.clone(), source.clone());
        category(amcache.device_pnps(), move |v| {
            map_device_pnp(&h, &s, acquisition, v)
        })
    })
    .chain({
        let (h, s) = (host.clone(), source.clone());
        category(amcache.device_interfaces(), move |v| {
            map_device_interface(&h, &s, acquisition, v)
        })
    })
    .chain({
        let (h, s) = (host.clone(), source.clone());
        category(amcache.device_usb_hub_classes(), move |v| {
            map_device_usb_hub_class(&h, &s, acquisition, v)
        })
    });
    Box::new(iter)
}

/// One AmCache category as records: nothing when its subkey is absent (`KeyNotFound`, expected on
/// older hives), one `Err` item when it exists but can't be opened or listed.
fn category<I, T>(
    opened: ForensicResult<I>,
    map: impl FnMut(T) -> ForensicData + 'static,
) -> Box<dyn Iterator<Item = ForensicResult<ForensicData>>>
where
    I: Iterator<Item = T> + 'static,
{
    let mut map = map;
    match opened {
        Ok(entries) => Box::new(entries.map(move |v| Ok(map(v)))),
        Err(e) if e.is_registry_not_found() => Box::new(std::iter::empty()),
        Err(e) => Box::new(std::iter::once(Err(e))),
    }
}

fn set_timestamp(data: &mut ForensicData, timestamp: Option<ForensicTimestamp>) {
    if let Some(ts) = timestamp {
        data.set("amcache.timestamp", ts);
    }
}

fn map_application(
    host: &str,
    source: &SourceHandle,
    acquisition: Acquisition,
    app: InventoryApplication,
) -> ForensicData {
    let provenance = source.mint(acquisition, Recovery::Allocated);
    let mut data = ForensicData::new(host, RegistryArtifacts::AmCache.into(), provenance);
    data.set("amcache.record_type", "InventoryApplication");
    set_timestamp(&mut data, app.timestamp);
    data.set("amcache.application.program_id", app.program_id);
    data.set(
        "amcache.application.program_instance_id",
        app.program_instance_id,
    );
    data.set("amcache.application.name", app.name);
    data.set("amcache.application.version", app.version);
    data.set("amcache.application.publisher", app.publisher);
    data.set("amcache.application.language", app.language as u64);
    data.set("amcache.application.source", app.source);
    data.set("amcache.application.type", app.r#type);
    data.set("amcache.application.store_app_type", app.store_app_type);
    data.set("amcache.application.msi_package_code", app.msi_package_code);
    data.set("amcache.application.msi_product_code", app.msi_product_code);
    data.set("amcache.application.hidden_arp", app.hidden_arp as u64);
    data.set(
        "amcache.application.inbox_modern_app",
        app.inbox_modern_app as u64,
    );
    data.set(
        "amcache.application.os_version_at_install_time",
        app.os_version_at_install_time,
    );
    data.set("amcache.application.install_date", app.install_date);
    data.set(
        "amcache.application.package_full_name",
        app.package_full_name,
    );
    data.set("amcache.application.manifest_path", app.manifest_path);
    data.set(
        "amcache.application.bundle_manifest_path",
        app.bundle_manifest_path,
    );
    data.set("amcache.application.root_dir_path", app.root_dir_path);
    data.set("amcache.application.uninstall_string", app.uninstall_string);
    data.set(
        "amcache.application.registry_key_path",
        app.registry_key_path,
    );
    data
}

fn map_application_file(
    host: &str,
    source: &SourceHandle,
    acquisition: Acquisition,
    file: InventoryApplicationFile,
) -> ForensicData {
    let provenance = source.mint(acquisition, Recovery::Allocated);
    let mut data = ForensicData::new(host, RegistryArtifacts::AmCache.into(), provenance);
    data.set("amcache.record_type", "InventoryApplicationFile");
    set_timestamp(&mut data, file.timestamp);
    data.set("amcache.application_file.path", file.path);
    data.set(
        "amcache.application_file.product_version",
        file.product_version,
    );
    data.set("amcache.application_file.product_name", file.product_name);
    data.set("amcache.application_file.program_id", file.program_id);
    data.set("amcache.application_file.hash", file.hash);
    data.set("amcache.application_file.publisher", file.publisher);
    data.set("amcache.application_file.link_date", file.link_date);
    data.set("amcache.application_file.language", file.language as u64);
    data.set("amcache.application_file.size", file.size);
    data.set("amcache.application_file.bin_type", file.bin_type);
    data.set("amcache.application_file.usn", file.usn);
    data
}

fn map_application_shortcut(
    host: &str,
    source: &SourceHandle,
    acquisition: Acquisition,
    shortcut: InventoryApplicationShortcut,
) -> ForensicData {
    let provenance = source.mint(acquisition, Recovery::Allocated);
    let mut data = ForensicData::new(host, RegistryArtifacts::AmCache.into(), provenance);
    data.set("amcache.record_type", "InventoryApplicationShortcut");
    set_timestamp(&mut data, shortcut.timestamp);
    data.set("amcache.shortcut.path", shortcut.path);
    data.set("amcache.shortcut.target_path", shortcut.target_path);
    data.set("amcache.shortcut.aum_id", shortcut.aum_id);
    data.set("amcache.shortcut.program_id", shortcut.program_id);
    data
}

fn map_device_container(
    host: &str,
    source: &SourceHandle,
    acquisition: Acquisition,
    device: InventoryDeviceContainer,
) -> ForensicData {
    let provenance = source.mint(acquisition, Recovery::Allocated);
    let mut data = ForensicData::new(host, RegistryArtifacts::AmCache.into(), provenance);
    data.set("amcache.record_type", "InventoryDeviceContainer");
    set_timestamp(&mut data, device.timestamp);
    data.set("amcache.device_container.model_name", device.model_name);
    data.set(
        "amcache.device_container.friendly_name",
        device.friendly_name,
    );
    data.set("amcache.device_container.model_number", device.model_number);
    data.set("amcache.device_container.manufacturer", device.manufacturer);
    data.set("amcache.device_container.model_id", device.model_id);
    data.set(
        "amcache.device_container.primary_category",
        device.primary_category,
    );
    data.set("amcache.device_container.categories", device.categories);
    data.set(
        "amcache.device_container.is_machine_container",
        device.is_machine_container as u64,
    );
    data.set(
        "amcache.device_container.discovery_method",
        device.discovery_method as u64,
    );
    data.set(
        "amcache.device_container.is_connected",
        device.is_connected as u64,
    );
    data.set(
        "amcache.device_container.is_active",
        device.is_active as u64,
    );
    data.set(
        "amcache.device_container.is_paired",
        device.is_paired as u64,
    );
    data.set(
        "amcache.device_container.is_networked",
        device.is_networked as u64,
    );
    data.set("amcache.device_container.state", device.state as u64);
    data
}

fn map_driver_binary(
    host: &str,
    source: &SourceHandle,
    acquisition: Acquisition,
    driver: InventoryDriverBinary,
) -> ForensicData {
    let provenance = source.mint(acquisition, Recovery::Allocated);
    let mut data = ForensicData::new(host, RegistryArtifacts::AmCache.into(), provenance);
    data.set("amcache.record_type", "InventoryDriverBinary");
    set_timestamp(&mut data, driver.timestamp);
    data.set("amcache.driver_binary.driver_name", driver.driver_name);
    data.set("amcache.driver_binary.inf", driver.inf);
    data.set(
        "amcache.driver_binary.driver_version",
        driver.driver_version,
    );
    data.set("amcache.driver_binary.product", driver.product);
    data.set(
        "amcache.driver_binary.product_version",
        driver.product_version,
    );
    data.set("amcache.driver_binary.wdf_version", driver.wdf_version);
    data.set(
        "amcache.driver_binary.driver_company",
        driver.driver_company,
    );
    data.set(
        "amcache.driver_binary.driver_package_strong_name",
        driver.driver_package_strong_name,
    );
    data.set("amcache.driver_binary.service", driver.service);
    data.set(
        "amcache.driver_binary.driver_in_box",
        driver.driver_in_box as u64,
    );
    data.set(
        "amcache.driver_binary.driver_signed",
        driver.driver_signed as u64,
    );
    data.set(
        "amcache.driver_binary.driver_is_kernel_mode",
        driver.driver_is_kernel_mode as u64,
    );
    data.set("amcache.driver_binary.driver_id", driver.driver_id);
    data.set(
        "amcache.driver_binary.driver_last_write_time",
        driver.driver_last_write_time,
    );
    data.set(
        "amcache.driver_binary.driver_type",
        driver.driver_type as u64,
    );
    data.set(
        "amcache.driver_binary.driver_timestamp",
        driver.driver_timestamp as u64,
    );
    data.set(
        "amcache.driver_binary.driver_check_sum",
        driver.driver_check_sum as u64,
    );
    data.set("amcache.driver_binary.image_size", driver.image_size as u64);
    data
}

fn map_driver_package(
    host: &str,
    source: &SourceHandle,
    acquisition: Acquisition,
    pkg: InventoryDriverPackage,
) -> ForensicData {
    let provenance = source.mint(acquisition, Recovery::Allocated);
    let mut data = ForensicData::new(host, RegistryArtifacts::AmCache.into(), provenance);
    data.set("amcache.record_type", "InventoryDriverPackage");
    set_timestamp(&mut data, pkg.timestamp);
    data.set("amcache.driver_package.class_guid", pkg.class_guid);
    data.set("amcache.driver_package.class", pkg.class);
    data.set("amcache.driver_package.directory", pkg.directory);
    data.set("amcache.driver_package.date", pkg.date);
    data.set("amcache.driver_package.version", pkg.version);
    data.set("amcache.driver_package.provider", pkg.provider);
    data.set("amcache.driver_package.submission_id", pkg.submission_id);
    data.set(
        "amcache.driver_package.driver_inbox",
        pkg.driver_inbox as u64,
    );
    data.set("amcache.driver_package.inf", pkg.inf);
    data.set("amcache.driver_package.flight_ids", pkg.flight_ids);
    data.set("amcache.driver_package.recovery_ids", pkg.recovery_ids);
    data.set("amcache.driver_package.is_active", pkg.is_active as u64);
    data.set("amcache.driver_package.hwids", pkg.hwids);
    data.set("amcache.driver_package.sysfile", pkg.sysfile);
    data
}

fn map_device_pnp(
    host: &str,
    source: &SourceHandle,
    acquisition: Acquisition,
    dev: InventoryDevicePnp,
) -> ForensicData {
    let provenance = source.mint(acquisition, Recovery::Allocated);
    let mut data = ForensicData::new(host, RegistryArtifacts::AmCache.into(), provenance);
    data.set("amcache.record_type", "InventoryDevicePnp");
    set_timestamp(&mut data, dev.timestamp);
    data.set("amcache.device_pnp.model", dev.model);
    data.set("amcache.device_pnp.manufacturer", dev.manufacturer);
    data.set("amcache.device_pnp.driver_name", dev.driver_name);
    data.set("amcache.device_pnp.parent_id", dev.parent_id);
    data.set("amcache.device_pnp.matching_id", dev.matching_id);
    data.set("amcache.device_pnp.class", dev.class);
    data.set("amcache.device_pnp.class_guid", dev.class_guid);
    data.set("amcache.device_pnp.description", dev.description);
    data.set("amcache.device_pnp.enumerator", dev.enumerator);
    data.set("amcache.device_pnp.service", dev.service);
    data.set("amcache.device_pnp.install_state", dev.install_state);
    data.set("amcache.device_pnp.device_state", dev.device_state);
    data.set("amcache.device_pnp.inf", dev.inf);
    data.set("amcache.device_pnp.driver_ver_date", dev.driver_ver_date);
    data.set(
        "amcache.device_pnp.driver_ver_version",
        dev.driver_ver_version,
    );
    data.set(
        "amcache.device_pnp.driver_package_strong_name",
        dev.driver_package_strong_name,
    );
    data.set("amcache.device_pnp.container_id", dev.container_id);
    data.set("amcache.device_pnp.problem_code", dev.problem_code);
    data.set("amcache.device_pnp.provider", dev.provider);
    data.set("amcache.device_pnp.driver_id", dev.driver_id);
    data.set(
        "amcache.device_pnp.bus_reported_description",
        dev.bus_reported_description,
    );
    data.set("amcache.device_pnp.hwid", dev.hwid);
    data.set("amcache.device_pnp.extended_infs", dev.extended_infs);
    data.set("amcache.device_pnp.comp_id", dev.comp_id);
    data.set("amcache.device_pnp.stack_id", dev.stack_id);
    data.set(
        "amcache.device_pnp.upper_class_filters",
        dev.upper_class_filters,
    );
    data.set(
        "amcache.device_pnp.lower_class_filters",
        dev.lower_class_filters,
    );
    data.set("amcache.device_pnp.upper_filters", dev.upper_filters);
    data.set("amcache.device_pnp.lower_filters", dev.lower_filters);
    data.set(
        "amcache.device_pnp.device_interface_classes",
        dev.device_interface_classes,
    );
    data.set(
        "amcache.device_pnp.device_driver_flight_id",
        dev.device_driver_flight_id,
    );
    data.set(
        "amcache.device_pnp.device_ext_drivers_flight_ids",
        dev.device_ext_drivers_flight_ids,
    );
    data.set("amcache.device_pnp.install_date", dev.install_date);
    data.set(
        "amcache.device_pnp.first_install_date",
        dev.first_install_date,
    );
    data.set(
        "amcache.device_pnp.is_machine_container",
        dev.is_machine_container,
    );
    data
}

fn map_device_interface(
    host: &str,
    source: &SourceHandle,
    acquisition: Acquisition,
    dev: InventoryDeviceInterface,
) -> ForensicData {
    let provenance = source.mint(acquisition, Recovery::Allocated);
    let mut data = ForensicData::new(host, RegistryArtifacts::AmCache.into(), provenance);
    data.set("amcache.record_type", "InventoryDeviceInterface");
    set_timestamp(&mut data, dev.timestamp);
    data.set(
        "amcache.device_interface.accelerometer_3d",
        dev.accelerometer_3d,
    );
    data.set(
        "amcache.device_interface.activity_detection",
        dev.activity_detection,
    );
    data.set("amcache.device_interface.ambient_light", dev.ambient_light);
    data.set("amcache.device_interface.barometer", dev.barometer);
    data.set("amcache.device_interface.custom", dev.custom);
    data.set(
        "amcache.device_interface.floor_elevation",
        dev.floor_elevation,
    );
    data.set(
        "amcache.device_interface.geomagnetic_orientation",
        dev.geomagnetic_orientation,
    );
    data.set(
        "amcache.device_interface.gravity_vector",
        dev.gravity_vector,
    );
    data.set("amcache.device_interface.gyrometer_3d", dev.gyrometer_3d);
    data.set("amcache.device_interface.humidity", dev.humidity);
    data.set(
        "amcache.device_interface.linear_accelerometer",
        dev.linear_accelerometer,
    );
    data.set(
        "amcache.device_interface.magnetometer_3d",
        dev.magnetometer_3d,
    );
    data.set("amcache.device_interface.orientation", dev.orientation);
    data.set("amcache.device_interface.pedometer", dev.pedometer);
    data.set("amcache.device_interface.proximity", dev.proximity);
    data.set(
        "amcache.device_interface.relative_orientation",
        dev.relative_orientation,
    );
    data.set(
        "amcache.device_interface.simple_device_orientation",
        dev.simple_device_orientation,
    );
    data.set("amcache.device_interface.temperature", dev.temperature);
    data.set("amcache.device_interface.energy_meter", dev.energy_meter);
    data
}

fn map_device_usb_hub_class(
    host: &str,
    source: &SourceHandle,
    acquisition: Acquisition,
    hub: InventoryDeviceUsbHubClass,
) -> ForensicData {
    let provenance = source.mint(acquisition, Recovery::Allocated);
    let mut data = ForensicData::new(host, RegistryArtifacts::AmCache.into(), provenance);
    data.set("amcache.record_type", "InventoryDeviceUsbHubClass");
    set_timestamp(&mut data, hub.timestamp);
    data.set(
        "amcache.device_usb_hub_class.total_user_connectable_ports",
        hub.total_user_connectable_ports as u64,
    );
    data.set(
        "amcache.device_usb_hub_class.total_user_connectable_type_c_ports",
        hub.total_user_connectable_type_c_ports as u64,
    );
    data.set("amcache.device_usb_hub_class.inf", hub.inf);
    data
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use forensic_rs::prelude::*;

    use super::{AmCacheParserFactory, DEFINITION};

    /// `WindowsAMCacheHveFile` as ForensicArtifacts defines it, restated here: this crate can't
    /// depend on `frnsc-artifacts`, and a pinned copy fails loudly if the definition changes.
    fn catalog() -> Arc<dyn ArtifactCatalog> {
        use std::borrow::Cow;
        let def = ArtifactDefinition {
            name: Cow::Borrowed(DEFINITION),
            aliases: Cow::Borrowed(&[]),
            doc: Cow::Borrowed(""),
            sources: Cow::Owned(vec![SourceEntry {
                source: ArtifactSource::File {
                    paths: Cow::Borrowed(&[
                        Cow::Borrowed(r"%%environ_systemroot%%\AppCompat\Programs\Amcache.hve"),
                        Cow::Borrowed(
                            r"%%environ_systemroot%%\AppCompat\Programs\Amcache.hve.LOG1",
                        ),
                        Cow::Borrowed(
                            r"%%environ_systemroot%%\AppCompat\Programs\Amcache.hve.LOG2",
                        ),
                    ]),
                    separator: Separator::Backslash,
                },
                supported_os: Cow::Borrowed(&[]),
            }]),
            supported_os: Cow::Borrowed(&[Os::Windows]),
            urls: Cow::Borrowed(&[]),
        };
        Arc::new(SliceCatalog::new(vec![def]).unwrap())
    }

    fn load_vfs() -> Arc<dyn FileSystem> {
        Arc::new(ChRootFileSystem::new(
            "./artifacts/C",
            Arc::new(StdVirtualFS::new()),
        ))
    }

    #[derive(Clone, Default)]
    struct RecordCollector(Arc<Mutex<Vec<ForensicData>>>);

    impl TriageSink for RecordCollector {
        fn version(&self) -> &str {
            env!("CARGO_PKG_VERSION")
        }

        fn name(&self) -> &str {
            "record_collector"
        }
        fn on_data(&mut self, data: &ForensicData) -> ForensicResult<()> {
            self.0.lock().unwrap().push(data.clone());
            Ok(())
        }
        fn on_finding(&mut self, _finding: &Finding) -> ForensicResult<()> {
            Ok(())
        }
    }

    #[test]
    fn should_yield_records_with_resolvable_confidence() {
        let fs = load_vfs();

        let context = TriageContext::new("TEST-HOST", "default");
        let store = context.provenance_store();
        let collector = RecordCollector::default();

        let mut pipeline = TriagePipeline::builder()
            .context(context)
            .parser(Arc::new(AmCacheParserFactory::new()))
            .sink(Box::new(collector.clone()))
            .build()
            .unwrap();

        let sources = TriageSources::builder()
            .vfs(fs)
            .acquisition(Acquisition::ImageRead)
            .build();
        let result = pipeline.run(&sources).unwrap();

        assert!(result.items_processed > 0);
        // The fixture hive is dirty with no logs to replay; that finding is the only error.
        assert_eq!(result.errors.len(), 1, "{:?}", result.errors);

        let records = collector.0.lock().unwrap();
        assert!(!records.is_empty());

        let mut record_types = std::collections::BTreeSet::new();
        for data in records.iter() {
            let confidence = data.confidence(&store);
            assert_ne!(confidence, Confidence::Unknown);
            if let Some(record_type) = data.field_as_str("amcache.record_type") {
                record_types.insert(record_type.to_string());
            }
        }
        assert!(
            record_types.len() > 1,
            "expected multiple AmCache record types, got {record_types:?}"
        );
    }

    #[test]
    fn a_missing_category_is_empty_and_a_failing_one_is_an_error_item() {
        let data = |v: u32| {
            let mut d = ForensicData::new(
                "h",
                Artifact::UNKNOWN,
                forensic_rs::utils::testing::test_provenance_id(),
            );
            d.set("v", v);
            d
        };
        let ok: ForensicResult<std::vec::IntoIter<u32>> = Ok(vec![1, 2].into_iter());
        assert_eq!(super::category(ok, data).filter(|r| r.is_ok()).count(), 2);

        let missing: ForensicResult<std::vec::IntoIter<u32>> = Err(
            ForensicError::registry_key_not_found(PredefinedHive::LocalMachine, None),
        );
        assert_eq!(super::category(missing, data).count(), 0);

        let failed: ForensicResult<std::vec::IntoIter<u32>> =
            Err(ForensicError::other("test", "corrupt cell".into()));
        let items: Vec<_> = super::category(failed, data).collect();
        assert_eq!(items.len(), 1);
        assert!(items[0].is_err());
    }

    fn collect_records(fs: Arc<dyn FileSystem>) -> Vec<ForensicResult<ForensicData>> {
        collect_from(TriageSources::builder().vfs(fs).build())
    }

    fn collect_with_catalog(fs: Arc<dyn FileSystem>) -> Vec<ForensicResult<ForensicData>> {
        collect_from(TriageSources::builder().vfs(fs).catalog(catalog()).build())
    }

    fn collect_from(sources: TriageSources) -> Vec<ForensicResult<ForensicData>> {
        use forensic_rs::utils::testing::collect_run;
        let triage = TriageContext::new("TEST-HOST", "default");
        let cancellation = CancellationToken::new();
        let ctx = ParseContext::new(&sources, &triage, &cancellation);
        let parser = AmCacheParserFactory::new();
        assert!(parser.can_parse(&ctx));
        collect_run(parser.open(&ctx).unwrap()).unwrap()
    }

    fn record_types(
        records: &[ForensicResult<ForensicData>],
    ) -> std::collections::BTreeSet<String> {
        records
            .iter()
            .filter_map(|r| r.as_ref().ok())
            .filter_map(|d| d.field_as_str("amcache.record_type").map(str::to_string))
            .collect()
    }

    #[test]
    fn a_triage_collection_s_amcache_is_found_by_name() {
        let hive = std::fs::read("./artifacts/C/Windows/AppCompat/Programs/Amcache.hve").unwrap();
        let fs: Arc<dyn FileSystem> = Arc::new(
            forensic_rs::utils::testing::InMemoryVirtualFileSystem::new()
                .with_file("host/CopiedFiles/Amcache.hve", hive),
        );
        let found = collect_records(fs);
        let fixed = collect_records(load_vfs());
        // The fixture hive is dirty with no logs to replay: that finding, and nothing else, comes
        // before the records.
        let errors: Vec<String> = found
            .iter()
            .filter_map(|r| r.as_ref().err().map(|e| e.to_string()))
            .collect();
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("Dirty hive"), "{errors:?}");
        assert!(found[0].is_err());
        // The same hive gives the same records wherever it is.
        assert_eq!(found.len(), fixed.len());
        assert_eq!(record_types(&found), record_types(&fixed));
    }

    #[test]
    fn every_category_in_the_fixture_is_read() {
        let records = collect_records(load_vfs());
        let types = record_types(&records);
        for expected in [
            "InventoryApplication",
            "InventoryApplicationFile",
            "InventoryApplicationShortcut",
            "InventoryDeviceContainer",
            "InventoryDriverBinary",
            "InventoryDriverPackage",
            "InventoryDevicePnp",
        ] {
            assert!(
                types.contains(expected),
                "{expected} missing from {types:?}"
            );
        }
    }

    fn copied_collection() -> Arc<dyn FileSystem> {
        let hive = std::fs::read("./artifacts/C/Windows/AppCompat/Programs/Amcache.hve").unwrap();
        Arc::new(
            forensic_rs::utils::testing::InMemoryVirtualFileSystem::new()
                .with_file("host/CopiedFiles/Amcache.hve", hive),
        )
    }

    /// `(artifact.located_by, artifact.definition)` of every record, deduplicated.
    fn attribution(records: &[ForensicResult<ForensicData>]) -> Vec<(String, Option<String>)> {
        let set: std::collections::BTreeSet<(String, Option<String>)> = records
            .iter()
            .filter_map(|r| r.as_ref().ok())
            .map(|d| {
                (
                    d.field_as_str(ARTIFACT_LOCATED_BY)
                        .unwrap_or("")
                        .to_string(),
                    d.field_as_str(ARTIFACT_DEFINITION).map(str::to_string),
                )
            })
            .collect();
        set.into_iter().collect()
    }

    #[test]
    fn declares_its_catalog_definition() {
        let parser = AmCacheParserFactory::new();
        let declared: Vec<&str> = parser
            .descriptor()
            .requirements
            .iter()
            .filter_map(|r| match r {
                Requirement::Artifact(a) => Some(&*a.name),
                _ => None,
            })
            .collect();
        assert_eq!(declared, vec![DEFINITION]);
    }

    #[test]
    fn with_a_catalog_the_hive_is_found_at_the_definitions_location_once() {
        let records = collect_with_catalog(load_vfs());
        assert_eq!(
            attribution(&records),
            vec![("location".to_string(), Some(DEFINITION.to_string()))]
        );
        // The definition names the hive and its logs; only the hive is read.
        assert_eq!(records.len(), collect_records(load_vfs()).len());
    }

    #[test]
    fn with_a_catalog_a_collection_is_searched_by_the_definitions_file_name() {
        let records = collect_with_catalog(copied_collection());
        assert_eq!(
            attribution(&records),
            vec![("file_name".to_string(), Some(DEFINITION.to_string()))]
        );
    }

    #[test]
    fn without_a_catalog_the_hive_is_still_found_and_no_definition_is_claimed() {
        assert_eq!(
            attribution(&collect_records(load_vfs())),
            vec![("location".to_string(), None)]
        );
        assert_eq!(
            attribution(&collect_records(copied_collection())),
            vec![("file_name".to_string(), None)]
        );
    }

    #[test]
    fn a_source_without_amcache_is_an_empty_run_not_an_error() {
        let empty: Arc<dyn FileSystem> = Arc::new(
            forensic_rs::utils::testing::InMemoryVirtualFileSystem::new()
                .with_file("Windows/notes.txt", b"x".to_vec()),
        );
        assert!(collect_records(Arc::clone(&empty)).is_empty());
        assert!(collect_with_catalog(empty).is_empty());
    }
}
