//! What is installed: the components a sweep looks up advisories for.
//!
//! Each source (macOS, Homebrew, toolchains, apps, project lockfiles) is collected on its own. A
//! source that fails is reported in [`Inventory::problems`] and named in [`Inventory::failed`],
//! and the others still count, so one broken tool never hides the rest. A tool that is not
//! installed is listed in [`Inventory::not_installed`], so an inventory taken with a bare
//! `PATH` (an app started by launchd gets `/usr/bin:/bin:/usr/sbin:/sbin`) shows what it did
//! not check.
//!
//! Collecting only reads: it runs listing commands, lists version managers' folders, reads
//! apps' `Info.plist` files and parses lockfiles, never project or app code.

mod applications;
pub(crate) mod command;
mod homebrew;
pub(crate) mod host;
pub(crate) mod lockfiles;
mod toolchains;
mod version_managers;

use std::collections::BTreeSet;
use std::path::Path;
use std::path::PathBuf;

use serde::Deserialize;
use serde::Serialize;

use crate::cancel::Cancel;
use crate::feeds::Product;
use crate::findings::Subject;
use crate::github;
use crate::package::Package;

/// Everything found installed, plus what could not be collected.
#[derive(Debug, Default)]
pub struct Inventory {
    /// Installed components, in collection order. The same component appears once per place it
    /// was found, except the `node` or `python3` on `PATH`, which is left out when another place
    /// has the same product and version.
    pub components: Vec<Component>,
    /// Sources or files that could not be read, names that cannot be looked up, and notes on
    /// sources that were still read (see [`InventoryError::is_failure`]).
    ///
    /// Every failure here names its source in `failed`: collectors add one through `fail` (or
    /// `run` and `absorb`), and `lockfiles::add_walks` adds the stopped walk's roots itself.
    /// Only notes are pushed without a source.
    pub problems: Vec<InventoryError>,
    /// The sources a failure in `problems` left unread or partly read, so the sweep keeps the
    /// findings they gave last time (see `unchecked`).
    ///
    /// A tool in `not_installed` is deliberately not here. That is a lasting fact, not a
    /// failure: counting it would make a Mac without pipx never clear, and a fix that
    /// uninstalls a tool could never be confirmed. What keeps `brew` found when the app starts
    /// under launchd is the login shell's `PATH` (`command::search_path`).
    pub failed: BTreeSet<InventorySource>,
    /// Listing tools that are not on `PATH`, so their part was not checked.
    pub not_installed: Vec<&'static str>,
    /// The apps found in `/Applications` and `~/Applications`, each once, whether or not a
    /// cask installed it, for the host checks to read their executables.
    pub apps: Vec<PathBuf>,
}

impl Inventory {
    /// Collects this Mac's inventory: macOS, Homebrew, toolchains, the apps in `/Applications`
    /// and `~/Applications`, and lockfiles under `project_dirs`.
    ///
    /// In this order, which is the order of the result: runs `sw_vers` and `brew`, reads each
    /// app's `Contents/Info.plist`, runs `rustup`, `cargo`, `node`, `npm`, `python3`, `uv` and
    /// `pipx`, lists the folders where version managers (nvm, fnm, volta, asdf, pyenv) keep
    /// Node.js and Python versions, and walks `project_dirs`. Each command is found on `PATH`
    /// and run from `/` with a one-minute limit.
    ///
    /// The sources are read side by side, one thread each (the apps after Homebrew, whose casks
    /// they are matched to), and this blocks until all of them finish, so it takes as long as
    /// the slowest: `brew info` alone can take several seconds, and the walk is limited to ten
    /// minutes. The result is the same as reading them one after another.
    ///
    /// Once `cancel` is set, the running commands and walk stop and nothing more is started:
    /// the result is then incomplete, with [`InventoryError::Cancelled`] in its problems.
    pub fn collect_mac(project_dirs: &[PathBuf], cancel: &Cancel) -> Self {
        let homebrew_and_apps = |part: &mut Self, cancel: &Cancel| {
            let casks = homebrew::collect(part, cancel);
            // Reads a few folders, unbounded, as the version managers' are below.
            if !cancel.is_cancelled() {
                let home = std::env::home_dir();
                let root = host::system_root();
                applications::collect(part, &root, home.as_deref(), casks.as_ref());
            }
        };
        // Lists a few known folders, unbounded: a manager's folder on a mount that does not
        // answer (`NVM_DIR` on a dead share) would hang it, which is rare enough to accept,
        // unlike a project folder walk. It starts no listing once cancelled.
        let version_managers = |part: &mut Self, cancel: &Cancel| {
            if !cancel.is_cancelled() {
                version_managers::collect(part);
            }
        };
        let lockfiles = |part: &mut Self, cancel: &Cancel| {
            lockfiles::collect(project_dirs, part, cancel);
        };
        let mut sources: Vec<&Source<'_>> = vec![&toolchains::macos, &homebrew_and_apps];
        sources.extend(toolchains::SOURCES.iter().map(|s| s as &Source<'_>));
        sources.extend([&version_managers as &Source<'_>, &lockfiles]);
        let mut inventory = Self::default();
        for part in gather(&sources, cancel) {
            inventory.merge(part);
        }
        // Lockfiles hold packages, never products, so this leaves their components alone.
        drop_path_duplicates(&mut inventory.components);
        inventory
    }

    /// Adds `part`, collected on its own, after what is here: the same as had it been
    /// collected into `self` after the rest.
    fn merge(&mut self, part: Self) {
        self.components.extend(part.components);
        self.problems.extend(part.problems);
        self.failed.extend(part.failed);
        for program in part.not_installed {
            self.missing(program);
        }
        self.apps.extend(part.apps);
    }

    fn add(&mut self, lookup: Lookup, version: impl Into<String>, found_in: FoundIn) {
        self.components.push(Component {
            lookup,
            version: version.into(),
            found_in,
        });
    }

    /// Adds `result`'s components, or records its error as one of `source`.
    fn absorb(&mut self, source: InventorySource, result: Result<Vec<Component>, InventoryError>) {
        match result {
            Ok(components) => self.components.extend(components),
            Err(e) => self.fail(source, e),
        }
    }

    /// Records `error`, met reading `source`, and when it is a failure that `source` was not
    /// fully read. An [`InventoryError::Cancelled`] counts too, which changes nothing: a
    /// cancelled sweep saves no report.
    fn fail(&mut self, source: InventorySource, error: InventoryError) {
        if error.is_failure() {
            self.failed.insert(source);
        }
        self.problems.push(error);
    }

    /// Records that `program` is not installed, once.
    fn missing(&mut self, program: &'static str) {
        if !self.not_installed.contains(&program) {
            self.not_installed.push(program);
        }
    }

    /// Runs a listing command of `source`, recording a failure as a problem of `source` and a
    /// missing tool in `not_installed`. Returns stdout only when the command succeeded.
    fn run(
        &mut self,
        source: InventorySource,
        program: &'static str,
        args: &[&str],
        cancel: &Cancel,
    ) -> Option<String> {
        match command::run(program, args, cancel) {
            Ok(Some(output)) => Some(output),
            Ok(None) => {
                self.missing(program);
                None
            }
            Err(e) => {
                self.fail(source, e);
                None
            }
        }
    }
}

/// One inventory source: collects into the inventory it is given, stopping once the
/// [`Cancel`] is set.
type Source<'a> = dyn Fn(&mut Inventory, &Cancel) + Sync + 'a;

/// Runs each of `sources` on its own thread, each into an empty inventory, and returns those
/// in the order of `sources`, whichever finished first. A source that panics panics here, once
/// all have finished.
fn gather(sources: &[&Source<'_>], cancel: &Cancel) -> Vec<Inventory> {
    std::thread::scope(|scope| {
        let threads: Vec<_> = sources
            .iter()
            .map(|source| {
                scope.spawn(move || {
                    let mut part = Inventory::default();
                    source(&mut part, cancel);
                    part
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| {
                thread
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .collect()
    })
}

/// Drops the `node` or `python3` on `PATH` when any other component (in practice a version
/// manager's or a Homebrew formula's) has the same product at the same version. The `PATH` one
/// is most likely that install, reached through the manager's shim or Homebrew's `bin` folder
/// on `PATH`. The other entry is the one kept: it names the tool that removes or upgrades the
/// version, and its finding key does not change with the `PATH` Vigil started with.
///
/// The accepted downside: a separate install at the same version (the nodejs.org installer's
/// `/usr/local/bin/node` next to Homebrew's `node` at that version) is reported only once the
/// other copy is gone or upgraded. Also accepted: when Homebrew or the version managers fail,
/// the other entry is missing, so the `PATH` one stays and its findings show as new next to the
/// carried ones of the other place, for that one sweep. Dropping it too would hide a separate
/// install whenever Homebrew fails.
fn drop_path_duplicates(components: &mut Vec<Component>) {
    let is_path_runtime = |c: &Component| matches!(c.found_in, FoundIn::Node | FoundIn::Python);
    let product_version = |c: &Component| match &c.lookup {
        Lookup::Product(p) => Some((p.to_string(), c.version.clone())),
        Lookup::Package(_) => None,
    };
    let others: Vec<_> = components
        .iter()
        .filter(|c| !is_path_runtime(c))
        .filter_map(product_version)
        .collect();
    components.retain(|c| {
        !is_path_runtime(c) || product_version(c).is_none_or(|pv| !others.contains(&pv))
    });
}

/// One installed thing at one version, and where it was found.
#[derive(Debug, Clone, Serialize)]
pub struct Component {
    /// How advisories are looked up for it.
    pub lookup: Lookup,
    /// The version as the source reports it: installed, or for a dependency graph a manifest
    /// range (`^1.2.0`) or `unknown` when the graph has none.
    pub version: String,
    /// Where it was found.
    pub found_in: FoundIn,
}

/// How a component's advisories are found.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Lookup {
    /// An OSV package (ecosystem and name).
    Package(Package),
    /// An NVD CPE product, `name` or `vendor:name`.
    Product(Product),
}

/// Where a component was found, so the agent knows what to check and what to fix.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum FoundIn {
    /// The operating system.
    MacOs,
    /// A Homebrew formula, by its Homebrew name (`openssl@3`).
    HomebrewFormula {
        /// The formula name.
        name: String,
    },
    /// A Homebrew cask, by its token.
    HomebrewCask {
        /// The cask token.
        token: String,
    },
    /// A rustup toolchain, by its name (`stable-aarch64-apple-darwin`).
    Rustup {
        /// The toolchain name.
        toolchain: String,
    },
    /// A binary installed with `cargo install`.
    CargoInstall,
    /// The `node` on `PATH`.
    Node,
    /// A package installed with `npm install -g`.
    NpmGlobal,
    /// The `python3` on `PATH`.
    Python,
    /// A tool installed with `uv tool install`.
    UvTool,
    /// A tool installed with `pipx install`.
    Pipx,
    /// A runtime version a version manager installed, by its folder
    /// (`~/.nvm/versions/node/v22.1.0`).
    VersionManager {
        /// The version manager.
        manager: VersionManager,
        /// The version's folder.
        path: PathBuf,
    },
    /// A lockfile in a project folder.
    Lockfile {
        /// The lockfile's path.
        path: PathBuf,
    },
    /// OS packages built from one source package, by their installed names (`libssl3`,
    /// `openssl`). The component's name is the source package's, as OSV names it.
    OsPackage {
        /// The installed (binary) packages.
        packages: Vec<String>,
    },
    /// A GitHub repository's dependency graph, on its default branch.
    DependencyGraph {
        /// The repository, `owner/name`.
        repo: String,
    },
    /// An app in `/Applications` or `~/Applications` that no Homebrew cask installed, by its
    /// path, and the Electron it ships.
    Application {
        /// The app's path, as found in the folder (`/Applications/Safari.app`, a link).
        path: PathBuf,
        /// Where it came from, which decides how it is updated.
        source: AppSource,
    },
}

/// The NVD product of the Electron framework an app ships, looked up in every app that has one.
pub(crate) const ELECTRON: &str = "electronjs:electron";

/// Where an app outside Homebrew came from.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AppSource {
    /// The Mac App Store, which updates it: the app holds `Contents/_MASReceipt`.
    AppStore,
    /// Anywhere else: its own updater, an installer, or a download.
    Direct,
}

impl FoundIn {
    /// Whether this place is one installed thing, all of whose components one upgrade
    /// replaces: one Homebrew formula can map to several NVD products (curl and libcurl), all
    /// at its version, and an app or a cask also holds the Electron it ships, at Electron's
    /// version. A lockfile, a dependency graph, npm's global packages or macOS hold
    /// many things, each upgraded on its own.
    pub(crate) fn is_one_install(&self) -> bool {
        match self {
            Self::HomebrewFormula { .. }
            | Self::HomebrewCask { .. }
            | Self::Rustup { .. }
            | Self::Node
            | Self::Python
            | Self::VersionManager { .. }
            | Self::OsPackage { .. }
            | Self::Application { .. } => true,
            Self::MacOs
            | Self::CargoInstall
            | Self::NpmGlobal
            | Self::UvTool
            | Self::Pipx
            | Self::Lockfile { .. }
            | Self::DependencyGraph { .. } => false,
        }
    }

    /// The name this place gives its component of NVD product `product` (`None` for an OSV
    /// package), when that names it better than the product: a Homebrew formula's name
    /// (`curl`, for curl and libcurl), a cask's token, or an app's name (`Google Chrome`).
    /// Never for the Electron an app or cask ships, which is at its own version: a heading
    /// "Code 37.7.0" would read as the app at Electron's version.
    pub(crate) fn install_name(&self, product: Option<&str>) -> Option<&str> {
        if product == Some(ELECTRON) {
            return None;
        }
        match self {
            Self::HomebrewFormula { name } => Some(name),
            Self::HomebrewCask { token } => Some(token),
            Self::Application { path, .. } => path.file_stem().and_then(|name| name.to_str()),
            Self::MacOs
            | Self::Rustup { .. }
            | Self::CargoInstall
            | Self::Node
            | Self::NpmGlobal
            | Self::Python
            | Self::UvTool
            | Self::Pipx
            | Self::VersionManager { .. }
            | Self::Lockfile { .. }
            | Self::OsPackage { .. }
            | Self::DependencyGraph { .. } => None,
        }
    }
}

/// How a person reads it: "Homebrew formula openssl@3", "lockfile /path/Cargo.lock".
impl std::fmt::Display for FoundIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MacOs => f.write_str("macOS"),
            Self::HomebrewFormula { name } => write!(f, "Homebrew formula {name}"),
            Self::HomebrewCask { token } => write!(f, "Homebrew cask {token}"),
            Self::Rustup { toolchain } => write!(f, "rustup toolchain {toolchain}"),
            Self::CargoInstall => f.write_str("cargo install"),
            Self::Node => f.write_str("the node on PATH"),
            Self::NpmGlobal => f.write_str("npm global packages"),
            Self::Python => f.write_str("the python3 on PATH"),
            Self::UvTool => f.write_str("uv tools"),
            Self::Pipx => f.write_str("pipx"),
            Self::VersionManager { manager, path } => {
                write!(f, "{} {}", manager.name(), path.display())
            }
            Self::Lockfile { path } => write!(f, "lockfile {}", path.display()),
            Self::OsPackage { packages } => write!(f, "OS packages {}", packages.join(", ")),
            Self::DependencyGraph { repo } => write!(f, "the dependency graph of {repo}"),
            Self::Application { path, .. } => write!(f, "app {}", path.display()),
        }
    }
}

/// A version manager that keeps several versions of a runtime side by side.
#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionManager {
    /// nvm, for Node.js.
    Nvm,
    /// fnm, for Node.js.
    Fnm,
    /// Volta, for Node.js.
    Volta,
    /// asdf, for Node.js and Python.
    Asdf,
    /// pyenv, for Python.
    Pyenv,
}

impl VersionManager {
    /// The manager's command name, as in `nvm uninstall`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Nvm => "nvm",
            Self::Fnm => "fnm",
            Self::Volta => "volta",
            Self::Asdf => "asdf",
            Self::Pyenv => "pyenv",
        }
    }
}

/// A source of components or issues that failed in a sweep, as [`Inventory::failed`] and a
/// report's `unchecked` name it: coarser than [`FoundIn`], one entry per thing listed or read
/// at once.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum InventorySource {
    /// `sw_vers`.
    MacOs,
    /// Homebrew formulae and casks: one `brew info` lists both.
    Homebrew,
    /// rustup toolchains.
    Rustup,
    /// `cargo install --list`.
    CargoInstall,
    /// The `node` on `PATH`.
    Node,
    /// `npm ls -g`.
    NpmGlobal,
    /// The `python3` on `PATH`.
    Python,
    /// `uv tool list`.
    UvTool,
    /// `pipx list`.
    Pipx,
    /// The version managers' folders, all of them: one that cannot be listed is rare enough
    /// that telling the managers apart is not worth a field.
    VersionManagers,
    /// A folder of apps that could not be listed (`/Applications`, `~/Applications`, or a
    /// folder in one): neither its apps' versions nor their executables were read.
    ApplicationFolder {
        /// The folder.
        path: PathBuf,
    },
    /// A folder of apps whose versions were not read because Homebrew's casks could not be
    /// listed. Its apps' executables were still read for the dylib check.
    CaskApps {
        /// The folder.
        path: PathBuf,
    },
    /// One lockfile that could not be read or parsed.
    Lockfile {
        /// The lockfile's path.
        path: PathBuf,
    },
    /// A folder the lockfile walk could not list, or did not finish: lockfiles at or under it
    /// were not read.
    LockfileWalk {
        /// The folder.
        root: PathBuf,
    },
    /// A server's OS package database.
    OsPackages,
    /// A GitHub repository's dependency graph.
    DependencyGraph,
    /// One setting of the target that could not be read, by its key in the bundle's
    /// `settings.json`: a Mac's settings tool that could not run, or a GitHub repository's
    /// setting `gh` could not fetch. A GitHub refusal (the feature off, or not visible to the
    /// login) lasts, so it is not a failure.
    Setting {
        /// The setting's key.
        key: String,
    },
    /// A folder of launch agents or daemons, or `/Library/Extensions`, on this Mac that could
    /// not be listed.
    LaunchFolder {
        /// The folder, decoded lossily as the items in it are.
        path: String,
    },
    /// A launch agent or daemon on this Mac whose property list or signatures could not be
    /// checked. It is still in the bundle, as far as it was read.
    LaunchItem {
        /// Its property list as `mac/persistence.jsonl` and an issue name it: decoded lossily,
        /// so a planted file with a name that is not UTF-8 is still listed, and still saved in
        /// `report.json`, which a `PathBuf` of such a name cannot be.
        path: String,
    },
    /// Background Task Management's records on this Mac (login items, agents and daemons an
    /// app registered from its own bundle, apps that open at login), of which one file or more
    /// could not be read.
    BackgroundItems,
    /// The database of system extensions on this Mac, which could not be read.
    SystemExtensions,
    /// `pluginkit`'s list of Safari's extensions, which could not be read.
    SafariExtensions,
    /// The jobs launchd has loaded on this Mac (`launchctl dumpstate`), which could not be read.
    LoadedJobs,
    /// A program on this Mac whose load commands could not be read for the dylib check.
    LoadCommands {
        /// The program, as the item or app that runs it names it, decoded lossily.
        path: String,
    },
    /// A browser profile on this Mac whose record of its extensions could not be read, or a
    /// browser's folder of profiles that could not be listed.
    BrowserProfile {
        /// The profile's folder, or the browser's folder of profiles, decoded lossily as the
        /// extensions' paths are.
        path: String,
    },
    /// Which account the sweep runs as, from `id`: without it, no program that runs as root is
    /// marked replaceable, and this user's crontab is not read.
    Account,
    /// A GitHub repository's open alerts of one kind, by the name its file has
    /// (`code-scanning`), which `gh` could not fetch.
    Alerts {
        /// The kind's name.
        name: String,
    },
    /// The listing of a GitHub repository's `.github/workflows`.
    Workflows,
    /// The keyboard taps or grants on this Mac, or a signature of a program that holds one:
    /// listed together, since a tap's program and a grant's are told apart only by the line
    /// that names them.
    KeyboardAccess,
    /// One workflow file that `gh` could not fetch, by its file name.
    Workflow {
        /// The file name (`ci.yml`).
        name: String,
    },
    /// A kind a later build saved, read back by this one: the report then still reads, as not
    /// fully checked, instead of failing to parse after a downgrade. Never collected.
    #[serde(other)]
    Unknown,
}

impl InventorySource {
    /// Whether a component found in `place` comes from this source, so a failure of this
    /// source could have left it out.
    pub(crate) fn covers(&self, place: &FoundIn) -> bool {
        match self {
            Self::MacOs => matches!(place, FoundIn::MacOs),
            Self::Homebrew => matches!(
                place,
                FoundIn::HomebrewFormula { .. } | FoundIn::HomebrewCask { .. }
            ),
            Self::Rustup => matches!(place, FoundIn::Rustup { .. }),
            Self::CargoInstall => matches!(place, FoundIn::CargoInstall),
            Self::Node => matches!(place, FoundIn::Node),
            Self::NpmGlobal => matches!(place, FoundIn::NpmGlobal),
            Self::Python => matches!(place, FoundIn::Python),
            Self::UvTool => matches!(place, FoundIn::UvTool),
            Self::Pipx => matches!(place, FoundIn::Pipx),
            Self::VersionManagers => matches!(place, FoundIn::VersionManager { .. }),
            // A folder in `/Applications` covers its own apps, and `/Applications` those of
            // the folders in it too, as they were not listed either.
            Self::ApplicationFolder { path: folder } | Self::CaskApps { path: folder } => {
                matches!(place, FoundIn::Application { path, .. } if path.starts_with(folder))
            }
            Self::Lockfile { path } => {
                matches!(place, FoundIn::Lockfile { path: found } if found == path)
            }
            // `starts_with` compares whole components, so `/a/bc` is not under `/a/b`.
            Self::LockfileWalk { root } => {
                matches!(place, FoundIn::Lockfile { path } if path.starts_with(root))
            }
            Self::OsPackages => matches!(place, FoundIn::OsPackage { .. }),
            Self::DependencyGraph => matches!(place, FoundIn::DependencyGraph { .. }),
            // These give issues, not components.
            Self::Setting { .. }
            | Self::LaunchFolder { .. }
            | Self::LaunchItem { .. }
            | Self::LoadCommands { .. }
            | Self::BackgroundItems
            | Self::SystemExtensions
            | Self::SafariExtensions
            | Self::LoadedJobs
            | Self::BrowserProfile { .. }
            | Self::Account
            | Self::KeyboardAccess
            | Self::Alerts { .. }
            | Self::Workflows
            | Self::Workflow { .. }
            | Self::Unknown => false,
        }
    }

    /// Whether an issue about `subject` comes from this source, so a failure of this source
    /// could have left it out. A report's failed sources are its target's, so a Mac's failed
    /// setting is never asked about a GitHub setting's issue.
    ///
    /// Each covers only what it failed to read, never a whole kind: a failure that repeats on
    /// every sweep (a settings tool that always times out, a program too large to hash in time)
    /// would otherwise keep every issue of the kind open, a removed launch agent's included,
    /// and none could resolve.
    pub(crate) fn covers_issue(&self, subject: &Subject) -> bool {
        match self {
            Self::Setting { key } => matches!(subject, Subject::Setting(s) if s == key),
            // Not recursive: launchd reads only a folder's own entries, and so does the listing.
            Self::LaunchFolder { path } => matches!(
                subject,
                Subject::Item(item) if Path::new(item).parent() == Some(Path::new(path))
            ),
            // An item, or a program the dylib check read, by its path.
            Self::LaunchItem { path } | Self::LoadCommands { path } => {
                matches!(subject, Subject::Item(item) if item == path)
            }
            // An app's executable (`<app>/Contents/MacOS/<name>`) is under it, so a folder that
            // was not listed carries the dylib issues of the apps in it, and nothing else: an
            // app's login items are read from Background Task Management.
            Self::ApplicationFolder { path } => matches!(
                subject,
                Subject::Item(item) if Path::new(item).starts_with(path)
                    && Path::new(item).parent().and_then(Path::file_name)
                        == Some(std::ffi::OsStr::new("MacOS"))
            ),
            // Every item these records give is an app bundle, a file inside one, or a record
            // that could not be placed; no launch folder item is, unless a folder on its path
            // or its own name ends in `.app` (see `host::may_come_from_records`). A file that
            // fails on every sweep keeps these issues open, which is the truth: none of its
            // items was read.
            Self::BackgroundItems => matches!(
                subject,
                Subject::Item(item) if host::may_come_from_records(Path::new(item))
                    && !host::may_be_system_extension(Path::new(item))
                    && !host::may_be_safari_extension(Path::new(item))
                    && !host::may_be_loaded_job(item)
            ),
            // Named `launchd:<domain>/<label>`, as no other source names an item.
            Self::LoadedJobs => {
                matches!(subject, Subject::Item(item) if host::may_be_loaded_job(item))
            }
            Self::SafariExtensions => matches!(
                subject,
                Subject::Item(item) if host::may_be_safari_extension(Path::new(item))
            ),
            // Every extension is named inside its profile, an unpacked one too, and a
            // browser's folder that cannot be listed covers all of its profiles.
            Self::BrowserProfile { path } => matches!(
                subject,
                Subject::Item(item) if Path::new(item).starts_with(path)
            ),
            Self::SystemExtensions => matches!(
                subject,
                Subject::Item(item) if host::may_be_system_extension(Path::new(item))
            ),
            Self::Alerts { name } => match subject {
                Subject::Setting(key) => *key == github::alerts_key(name),
                Subject::File(path) => *path == github::alerts_file(name),
                Subject::Item(_) | Subject::Keyboard(_) => false,
            },
            Self::Workflows => {
                matches!(subject, Subject::File(path) if path.starts_with(github::WORKFLOWS))
            }
            Self::Workflow { name } => matches!(
                subject,
                Subject::File(path) if path.strip_prefix(github::WORKFLOWS) == Some(name.as_str())
            ),
            // What only the account lets the sweep read: this user's crontab.
            Self::Account => matches!(subject, Subject::Item(item) if host::needs_account(item)),
            // Accepted downside: a failed tap list carries the issues of grants too, and a
            // failed grant read those of taps, for that sweep. A subject does not say which
            // gave it, and both fail rarely.
            Self::KeyboardAccess => matches!(subject, Subject::Keyboard(_)),
            // These give components, not issues.
            Self::MacOs
            | Self::CaskApps { .. }
            | Self::Homebrew
            | Self::Rustup
            | Self::CargoInstall
            | Self::Node
            | Self::NpmGlobal
            | Self::Python
            | Self::UvTool
            | Self::Pipx
            | Self::VersionManagers
            | Self::Lockfile { .. }
            | Self::LockfileWalk { .. }
            | Self::OsPackages
            | Self::DependencyGraph
            | Self::Unknown => false,
        }
    }

    /// What a summary calls several sources of this sort, which it counts together rather
    /// than name one by one: an unreadable folder tree fails in many places, a rate limit in
    /// many files. `None` for a sort that fails once at most.
    pub(crate) fn counted_as(&self) -> Option<&'static str> {
        match self {
            // A place is one lockfile or a folder tree of them.
            Self::Lockfile { .. } | Self::LockfileWalk { .. } => Some("places with lockfiles"),
            Self::Setting { .. } => Some("settings"),
            Self::LaunchFolder { .. } => Some("startup folders"),
            Self::LaunchItem { .. } => Some("startup items"),
            Self::LoadCommands { .. } => Some("programs"),
            Self::BrowserProfile { .. } => Some("browser profiles"),
            Self::Alerts { .. } => Some("kinds of alerts"),
            Self::Workflow { .. } => Some("workflow files"),
            Self::ApplicationFolder { .. } | Self::CaskApps { .. } => Some("app folders"),
            Self::MacOs
            | Self::Homebrew
            | Self::Rustup
            | Self::CargoInstall
            | Self::Node
            | Self::NpmGlobal
            | Self::Python
            | Self::UvTool
            | Self::Pipx
            | Self::VersionManagers
            | Self::OsPackages
            | Self::DependencyGraph
            | Self::Workflows
            | Self::BackgroundItems
            | Self::SystemExtensions
            | Self::SafariExtensions
            | Self::LoadedJobs
            | Self::Account
            | Self::KeyboardAccess
            | Self::Unknown => None,
        }
    }
}

/// How a person reads it: "Homebrew", "lockfiles under /Users/me/code".
impl std::fmt::Display for InventorySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MacOs => f.write_str("macOS"),
            Self::Homebrew => f.write_str("Homebrew"),
            Self::Rustup => f.write_str("rustup"),
            Self::CargoInstall => f.write_str("cargo install"),
            Self::Node => f.write_str("the node on PATH"),
            Self::NpmGlobal => f.write_str("npm global packages"),
            Self::Python => f.write_str("the python3 on PATH"),
            Self::UvTool => f.write_str("uv tools"),
            Self::Pipx => f.write_str("pipx"),
            Self::VersionManagers => f.write_str("version managers"),
            Self::ApplicationFolder { path } => write!(f, "app folder {}", path.display()),
            Self::CaskApps { path } => write!(f, "app versions in {}", path.display()),
            Self::Lockfile { path } => write!(f, "lockfile {}", path.display()),
            Self::LockfileWalk { root } => write!(f, "lockfiles under {}", root.display()),
            Self::OsPackages => f.write_str("OS packages"),
            Self::DependencyGraph => f.write_str("the dependency graph"),
            Self::Setting { key } => write!(f, "the setting {key}"),
            Self::BackgroundItems => f.write_str("login items"),
            Self::SystemExtensions => f.write_str("system extensions"),
            Self::SafariExtensions => f.write_str("Safari extensions"),
            Self::LoadedJobs => f.write_str("the jobs launchd has loaded"),
            Self::BrowserProfile { path } => write!(f, "browser profile {path}"),
            Self::LoadCommands { path } => write!(f, "the load commands of {path}"),
            Self::Account => f.write_str("this user's account"),
            Self::KeyboardAccess => f.write_str("the programs that can read the keyboard"),
            Self::LaunchFolder { path } => write!(f, "startup folder {path}"),
            Self::LaunchItem { path } => write!(f, "startup item {path}"),
            Self::Alerts { name } => write!(f, "{name} alerts"),
            Self::Workflows => f.write_str("the list of workflows"),
            Self::Workflow { name } => write!(f, "workflow {name}"),
            Self::Unknown => f.write_str("a source this version does not know"),
        }
    }
}

/// A source or file that could not be collected, or a name that cannot be looked up.
#[derive(Debug, thiserror::Error)]
pub enum InventoryError {
    /// A listing command exists but could not be started, waited for, or its output read.
    #[error("cannot run `{command}`")]
    Spawn {
        /// The command line.
        command: String,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// A listing command exited with an error or ran too long.
    #[error("`{command}` failed: {detail}")]
    Command {
        /// The command line.
        command: String,
        /// The exit status and the start of its stderr.
        detail: String,
    },
    /// A command's output or a lockfile was not in the expected format.
    #[error("cannot parse {what}: {detail}")]
    Parse {
        /// The command or file.
        what: String,
        /// What did not match.
        detail: String,
    },
    /// A file or folder could not be read.
    #[error("cannot read {}", path.display())]
    Io {
        /// The path.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// A `Cargo.lock` uses crates from a registry other than crates.io; they are not checked.
    #[error(
        "{} uses crates from {registry}, which are not checked: OSV covers crates.io only",
        path.display()
    )]
    OtherRegistry {
        /// The lockfile.
        path: PathBuf,
        /// The registry source, as Cargo.lock names it.
        registry: String,
    },
    /// `npm ls -g` reported a problem in the global tree but still listed it, so its packages
    /// are in the inventory.
    #[error(
        "`npm ls -g` reports a problem in the global packages (they are still listed): {detail}"
    )]
    NpmTree {
        /// The exit status and the start of npm's stderr.
        detail: String,
    },
    /// A Homebrew formula or cask name cannot be an NVD product name, so it is not checked.
    #[error("no NVD product name for Homebrew {name:?}; it is not checked")]
    NoProduct {
        /// The formula name or cask token.
        name: String,
    },
    /// An app outside Homebrew is not looked up: no NVD product is known for it, or its
    /// `Info.plist` could not be read or names no identifier or version. The Electron it ships
    /// may still be.
    #[error("the app {} is not looked up: {reason}", app.display())]
    AppNotLookedUp {
        /// The app.
        app: PathBuf,
        /// Why.
        reason: String,
    },
    /// The Electron framework an app ships is not looked up: its `Info.plist` could not be
    /// read or names no version.
    #[error("the Electron in {} is not looked up: {reason}", app.display())]
    ElectronNotLookedUp {
        /// The app.
        app: PathBuf,
        /// Why.
        reason: String,
    },
    /// The apps in a folder were not read because Homebrew's casks could not be listed: an app
    /// a cask installed would otherwise be counted twice.
    #[error(
        "the apps in {} are not checked: Homebrew's casks could not be listed, so which of them \
         a cask installed is not known",
        folder.display()
    )]
    NoCaskList {
        /// The folder of apps.
        folder: PathBuf,
    },
    /// A program the dylib check could not read, or one that is Mach-O but does not hold
    /// together, so which libraries it loads is not known.
    #[error("the libraries {} loads are not checked: {detail}", path.display())]
    MachO {
        /// The program.
        path: PathBuf,
        /// What did not hold together.
        detail: String,
    },
    /// The sweep was cancelled, so a command or the project folder walk was stopped or not
    /// started.
    #[error("stopped {what}: the sweep was cancelled")]
    Cancelled {
        /// The command line, or the project folder walk.
        what: String,
    },
    /// A project folder holds more entries than the walk lists, so the walk stopped there and
    /// lockfiles past that point are not checked.
    #[error(
        "{} holds more than {limit} entries, so the lockfile walk stopped there; choose \
         narrower project folders in the settings",
        root.display()
    )]
    TooManyEntries {
        /// The project folder.
        root: PathBuf,
        /// How many entries the walk lists in one project folder.
        limit: usize,
    },
    /// The project folder walk did not finish in time: a folder under `root` is not answering,
    /// such as a network share whose server is gone.
    #[error(
        "the lockfile walk did not finish {} in {} minutes and was stopped, so its lockfiles and \
         those of the project folders after it are not checked; a folder in it is not answering \
         (a network share whose server is gone?)",
        root.display(),
        limit.as_secs() / 60
    )]
    WalkTimedOut {
        /// The project folder it stopped in.
        root: PathBuf,
        /// How long the walk may take.
        limit: std::time::Duration,
    },
    /// A lockfile is in iCloud only, so it is not read: reading it would download it.
    #[error(
        "{} is in iCloud only and was not read, as reading it would download it; download it \
         in Finder to have it checked",
        path.display()
    )]
    CloudOnly {
        /// The lockfile.
        path: PathBuf,
    },
    /// A project folder the user chose could not be listed, whatever the cause.
    #[error("cannot list the project folder {}", root.display())]
    ProjectFolder {
        /// The project folder.
        root: PathBuf,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// A file named as a lockfile is larger than any real one, so it is not read.
    #[error(
        "{} is {len} bytes, over the {limit}-byte limit for a lockfile, so it is not read",
        path.display()
    )]
    TooLarge {
        /// The file.
        path: PathBuf,
        /// Its size, in bytes.
        len: u64,
        /// The largest lockfile read, in bytes.
        limit: u64,
    },
    /// The event taps could not be listed: this process has no connection to the window
    /// server, as in an ssh session or a launchd daemon.
    #[error(
        "the keyboard event taps are not listed: this process has no window server connection; \
         sweep from a logged-in user's session to list them"
    )]
    NoWindowServer,
    /// macOS refused to read a file or list a folder only a process with Full Disk Access may
    /// read.
    #[error(
        "{unread} are not read: {} needs Full Disk Access; allow Vigil, or the terminal that \
         runs it, in System Settings > Privacy & Security > Full Disk Access",
        path.display()
    )]
    FullDiskAccess {
        /// What was not read, for the message: "login items and the agents apps registered".
        unread: &'static str,
        /// The file or folder.
        path: PathBuf,
    },
}

impl InventoryError {
    /// Returns whether a source failed, as opposed to a lasting fact about one item (a
    /// Homebrew name with no NVD product) that the next sweep would report again.
    pub fn is_failure(&self) -> bool {
        match self {
            Self::Spawn { .. }
            | Self::Command { .. }
            | Self::Parse { .. }
            | Self::Cancelled { .. }
            | Self::WalkTimedOut { .. }
            | Self::NoCaskList { .. }
            // A project folder fails whatever the cause, permission included: the user chose
            // it, and losing access to it is a change (privacy access to `~/Documents` taken
            // away), not a lasting fact found on the way. As a note, every finding under it would
            // read as resolved and its fix as confirmed.
            | Self::ProjectFolder { .. } => true,
            // A file or folder this user may not read (a privacy-protected folder, another
            // user's `0700` one) stays so on every sweep; counting it would keep this Mac from
            // ever being clear. Accepted downside: nothing behind it is carried, so when access
            // to it is taken away, the findings of its lockfiles or version-manager versions
            // read as resolved and their fixes as confirmed.
            Self::Io { source, .. } => source.kind() != std::io::ErrorKind::PermissionDenied,
            // Each is about one item, and the next sweep reports it again: a project folder
            // holds as many entries then, a lockfile is as large, and one in iCloud stays there.
            // An app's `Info.plist` that cannot be read is one too: its findings then read as
            // resolved, accepted since an installer leaves an app's `Info.plist` readable by
            // every user, so one that is not is a damaged app, not a passing failure.
            Self::NoProduct { .. }
            // A malformed program stays so until it changes, and the loader refuses it too; one
            // this user may not read stays so too.
            | Self::MachO { .. }
            | Self::AppNotLookedUp { .. }
            | Self::ElectronNotLookedUp { .. }
            | Self::OtherRegistry { .. }
            | Self::NpmTree { .. }
            | Self::TooManyEntries { .. }
            | Self::TooLarge { .. }
            | Self::CloudOnly { .. }
            // Full Disk Access is the user's choice, which lasts: a Mac whose owner declines it
            // could otherwise never be clear. Accepted downside, as for `Io` above: when access
            // is taken away, the issues of what is in the folder read as resolved.
            | Self::FullDiskAccess { .. }
            // Where a sweep runs lasts too: one from an ssh session would fail on every run and
            // keep the keyboard issues open forever. Accepted downside, as for Full Disk Access:
            // the tap issues read as resolved on such a sweep.
            | Self::NoWindowServer => false,
        }
    }

    fn parse(what: impl Into<String>, detail: &impl ToString) -> Self {
        Self::Parse {
            what: what.into(),
            detail: detail.to_string(),
        }
    }

    fn io(path: &Path, source: std::io::Error) -> Self {
        Self::Io {
            path: path.to_owned(),
            source,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_place_reads_like_a_place_reads_back_and_says_how_it_groups() {
        let places = [
            (FoundIn::MacOs, "macOS", false),
            (
                FoundIn::HomebrewFormula {
                    name: "openssl@3".into(),
                },
                "Homebrew formula openssl@3",
                true,
            ),
            (
                FoundIn::HomebrewCask {
                    token: "codex".into(),
                },
                "Homebrew cask codex",
                true,
            ),
            (
                FoundIn::Rustup {
                    toolchain: "stable".into(),
                },
                "rustup toolchain stable",
                true,
            ),
            (FoundIn::CargoInstall, "cargo install", false),
            (FoundIn::Node, "the node on PATH", true),
            (FoundIn::NpmGlobal, "npm global packages", false),
            (FoundIn::Python, "the python3 on PATH", true),
            (FoundIn::UvTool, "uv tools", false),
            (FoundIn::Pipx, "pipx", false),
            (
                FoundIn::VersionManager {
                    manager: VersionManager::Nvm,
                    path: "/Users/me/.nvm/versions/node/v22.22.2".into(),
                },
                "nvm /Users/me/.nvm/versions/node/v22.22.2",
                true,
            ),
            (
                FoundIn::Lockfile {
                    path: "/p/Cargo.lock".into(),
                },
                "lockfile /p/Cargo.lock",
                false,
            ),
            (
                FoundIn::OsPackage {
                    packages: vec!["libssl3".into(), "openssl".into()],
                },
                "OS packages libssl3, openssl",
                true,
            ),
            (
                FoundIn::DependencyGraph { repo: "o/r".into() },
                "the dependency graph of o/r",
                false,
            ),
            (
                FoundIn::Application {
                    path: "/Applications/Google Chrome.app".into(),
                    source: AppSource::AppStore,
                },
                "app /Applications/Google Chrome.app",
                true,
            ),
        ];
        for (place, text, one) in places {
            assert_eq!(place.to_string(), text);
            let value = serde_json::to_value(&place).unwrap();
            assert_eq!(FoundIn::deserialize(&value).unwrap().to_string(), text);
            assert_eq!(place.is_one_install(), one, "{place}");
        }
        for manager in [
            VersionManager::Fnm,
            VersionManager::Volta,
            VersionManager::Asdf,
            VersionManager::Pyenv,
        ] {
            let value = serde_json::to_value(manager).unwrap();
            assert_eq!(
                VersionManager::deserialize(&value).unwrap().name(),
                manager.name()
            );
        }
    }

    #[test]
    fn an_install_names_its_components_except_electron() {
        let chrome = FoundIn::Application {
            path: "/Applications/Google Chrome.app".into(),
            source: AppSource::Direct,
        };
        let formula = FoundIn::HomebrewFormula {
            name: "openssl@3".to_owned(),
        };
        assert_eq!(formula.install_name(Some("openssl")), Some("openssl@3"));
        assert_eq!(FoundIn::Python.install_name(Some("python")), None);
        assert_eq!(
            chrome.install_name(Some("google:chrome")),
            Some("Google Chrome")
        );
        assert_eq!(chrome.install_name(Some(ELECTRON)), None);
        let cask = FoundIn::HomebrewCask {
            token: "visual-studio-code".into(),
        };
        assert_eq!(cask.install_name(Some(ELECTRON)), None);
        assert_eq!(
            serde_json::to_value(&chrome).unwrap(),
            serde_json::json!({
                "kind": "application",
                "path": "/Applications/Google Chrome.app",
                "source": "direct",
            })
        );
    }

    #[test]
    fn missing_tools_are_listed_once_and_failed_ones_name_their_source() {
        let mut inventory = Inventory::default();
        let mut run = |program, args: &[&str]| {
            inventory.run(InventorySource::Pipx, program, args, &Cancel::new())
        };
        assert_eq!(run("vigil-no-such-tool", &[]), None);
        assert_eq!(run("vigil-no-such-tool", &["x"]), None);
        assert_eq!(run("echo", &["hi"]).as_deref(), Some("hi\n"));
        assert_eq!(inventory.not_installed, ["vigil-no-such-tool"]);
        assert!(
            inventory.failed.is_empty(),
            "a tool that is not installed is no failure"
        );

        let failed = inventory.run(InventorySource::Homebrew, "false", &[], &Cancel::new());
        assert_eq!(failed, None);
        assert!(matches!(
            inventory.problems[..],
            [InventoryError::Command { .. }]
        ));
        assert_eq!(inventory.failed, [InventorySource::Homebrew].into());
    }

    #[test]
    fn version_manager_is_serialized_by_name_and_folder() {
        let found_in = FoundIn::VersionManager {
            manager: VersionManager::Pyenv,
            path: "/Users/me/.pyenv/versions/3.13.1".into(),
        };
        let json = r#"{"kind":"version_manager","manager":"pyenv","#.to_owned()
            + r#""path":"/Users/me/.pyenv/versions/3.13.1"}"#;
        assert_eq!(serde_json::to_string(&found_in).unwrap(), json);
    }

    #[test]
    fn only_source_errors_are_failures() {
        assert!(InventoryError::parse("x", &"y").is_failure());
        assert!(!InventoryError::NoProduct { name: "x".into() }.is_failure());
        let other = InventoryError::OtherRegistry {
            path: PathBuf::from("/p/Cargo.lock"),
            registry: "sparse+https://x/".into(),
        };
        assert!(!other.is_failure());
        assert!(other.to_string().contains("OSV covers crates.io only"));

        let io = |kind: std::io::ErrorKind| InventoryError::io(Path::new("/p"), kind.into());
        assert!(io(std::io::ErrorKind::NotFound).is_failure());
        assert!(
            !io(std::io::ErrorKind::PermissionDenied).is_failure(),
            "a folder this user may not read stays so"
        );
        let large = InventoryError::TooLarge {
            path: PathBuf::from("/p/Cargo.lock"),
            len: 2,
            limit: 1,
        };
        assert!(!large.is_failure());
        assert_eq!(
            large.to_string(),
            "/p/Cargo.lock is 2 bytes, over the 1-byte limit for a lockfile, so it is not read"
        );
    }

    /// What is left after [`drop_path_duplicates`], as `version [found_in]`.
    fn deduplicated(mut components: Vec<Component>) -> Vec<String> {
        drop_path_duplicates(&mut components);
        components
            .iter()
            .map(|c| format!("{} [{}]", c.version, c.found_in))
            .collect()
    }

    fn at(product: &str, version: &str, found_in: FoundIn) -> Component {
        Component {
            lookup: Lookup::Product(product.parse().unwrap()),
            version: version.to_owned(),
            found_in,
        }
    }

    fn formula(name: &str) -> FoundIn {
        FoundIn::HomebrewFormula { name: name.into() }
    }

    #[test]
    fn the_path_runtime_is_dropped_when_a_manager_has_its_version() {
        let managed = |product: &str, version: &str| {
            let found_in = FoundIn::VersionManager {
                manager: VersionManager::Asdf,
                path: PathBuf::from(format!("/m/{version}")),
            };
            at(product, version, found_in)
        };
        let components = vec![
            at("node.js", "22.1.0", FoundIn::Node),
            at("python", "3.13.1", FoundIn::Python),
            at("node.js", "20.0.0", FoundIn::Node),
            managed("node.js", "22.1.0"),
            managed("python", "3.13.1"),
            managed("python", "20.0.0"),
        ];
        assert_eq!(
            deduplicated(components),
            [
                "20.0.0 [the node on PATH]",
                "22.1.0 [asdf /m/22.1.0]",
                "3.13.1 [asdf /m/3.13.1]",
                "20.0.0 [asdf /m/20.0.0]",
            ],
            "only a PATH runtime with a managed twin of the same product and version goes"
        );
    }

    #[test]
    fn the_path_runtime_is_dropped_when_a_formula_has_its_version() {
        let components = vec![
            at("python", "3.14.6", FoundIn::Python),
            at("node.js", "24.1.0", FoundIn::Node),
            at("python", "3.14.6", formula("python@3.14")),
            at("node.js", "24.1.0", formula("node")),
        ];
        assert_eq!(
            deduplicated(components),
            [
                "3.14.6 [Homebrew formula python@3.14]",
                "24.1.0 [Homebrew formula node]",
            ]
        );
    }

    #[test]
    fn the_path_runtime_is_kept_when_version_or_product_differs() {
        let components = vec![
            at("python", "3.14.6", FoundIn::Python),
            at("python", "3.13.1", formula("python@3.13")),
            at("node.js", "3.14.6", formula("node")),
        ];
        assert_eq!(
            deduplicated(components),
            [
                "3.14.6 [the python3 on PATH]",
                "3.13.1 [Homebrew formula python@3.13]",
                "3.14.6 [Homebrew formula node]",
            ]
        );
    }

    #[test]
    fn absorb_keeps_components_and_problems() {
        let mut inventory = Inventory::default();
        let curl = Component {
            lookup: Lookup::Product("curl".parse().unwrap()),
            version: "8".into(),
            found_in: FoundIn::MacOs,
        };
        inventory.absorb(InventorySource::MacOs, Ok(vec![curl]));
        inventory.absorb(
            InventorySource::UvTool,
            Err(InventoryError::parse("x", &"y")),
        );
        assert_eq!(inventory.components.len(), 1);
        assert_eq!(inventory.problems.len(), 1);
        assert_eq!(inventory.failed, [InventorySource::UvTool].into());

        // A note about one item is a problem, but its source was still read.
        let note = InventoryError::NoProduct { name: "x".into() };
        inventory.absorb(InventorySource::Homebrew, Err(note));
        assert_eq!(inventory.problems.len(), 2);
        assert_eq!(inventory.failed, [InventorySource::UvTool].into());
    }

    #[test]
    fn a_failed_source_covers_only_its_own_places() {
        let lockfile = |path: &str| FoundIn::Lockfile { path: path.into() };
        let formula = FoundIn::HomebrewFormula {
            name: "curl".into(),
        };
        let cask = FoundIn::HomebrewCask {
            token: "docker".into(),
        };
        let homebrew = InventorySource::Homebrew;
        assert!(homebrew.covers(&formula) && homebrew.covers(&cask));
        assert!(!homebrew.covers(&lockfile("/a/Cargo.lock")));
        assert!(!homebrew.covers(&FoundIn::MacOs));

        let one = InventorySource::Lockfile {
            path: "/a/Cargo.lock".into(),
        };
        assert!(one.covers(&lockfile("/a/Cargo.lock")));
        assert!(!one.covers(&lockfile("/a/b/Cargo.lock")));
        assert!(!one.covers(&formula));

        let walk = InventorySource::LockfileWalk {
            root: "/a/b".into(),
        };
        assert!(walk.covers(&lockfile("/a/b/Cargo.lock")));
        assert!(walk.covers(&lockfile("/a/b/c/uv.lock")));
        assert!(
            !walk.covers(&lockfile("/a/bc/Cargo.lock")),
            "not a folder under it"
        );
        assert!(!walk.covers(&lockfile("/a/Cargo.lock")));
        assert!(!walk.covers(&formula));

        let app = |path: &str| FoundIn::Application {
            path: path.into(),
            source: AppSource::Direct,
        };
        let folder = InventorySource::ApplicationFolder {
            path: "/Applications".into(),
        };
        assert!(folder.covers(&app("/Applications/A.app")));
        assert!(folder.covers(&app("/Applications/Utilities/B.app")));
        assert!(!folder.covers(&app("/Applications2/A.app")));
        assert!(!folder.covers(&app("/Users/me/Applications/A.app")));
        assert!(!folder.covers(&formula) && !folder.covers(&cask));
        assert!(!homebrew.covers(&app("/Applications/A.app")));

        let places = [
            (InventorySource::MacOs, FoundIn::MacOs),
            (
                InventorySource::Rustup,
                FoundIn::Rustup {
                    toolchain: "stable".into(),
                },
            ),
            (InventorySource::CargoInstall, FoundIn::CargoInstall),
            (InventorySource::Node, FoundIn::Node),
            (InventorySource::NpmGlobal, FoundIn::NpmGlobal),
            (InventorySource::Python, FoundIn::Python),
            (InventorySource::UvTool, FoundIn::UvTool),
            (InventorySource::Pipx, FoundIn::Pipx),
            (
                InventorySource::VersionManagers,
                FoundIn::VersionManager {
                    manager: VersionManager::Nvm,
                    path: "/v".into(),
                },
            ),
            (
                InventorySource::OsPackages,
                FoundIn::OsPackage {
                    packages: vec!["libssl3".into()],
                },
            ),
            (
                InventorySource::DependencyGraph,
                FoundIn::DependencyGraph { repo: "o/r".into() },
            ),
        ];
        for (i, (source, _)) in places.iter().enumerate() {
            for (j, (_, place)) in places.iter().enumerate() {
                assert_eq!(source.covers(place), i == j, "{source} and {place}");
            }
            assert!(!source.covers(&formula) && !source.covers(&lockfile("/a/Cargo.lock")));
        }
    }

    #[test]
    fn inventory_sources_read_like_a_place_and_save_tagged() {
        let walk = InventorySource::LockfileWalk {
            root: "/Users/me/code".into(),
        };
        assert_eq!(walk.to_string(), "lockfiles under /Users/me/code");
        let one = InventorySource::Lockfile {
            path: "/a/uv.lock".into(),
        };
        assert_eq!(one.to_string(), "lockfile /a/uv.lock");
        assert_eq!(walk.counted_as(), Some("places with lockfiles"));
        assert_eq!(one.counted_as(), Some("places with lockfiles"));
        assert_eq!(InventorySource::Homebrew.counted_as(), None);
        assert_eq!(
            serde_json::to_value(&walk).unwrap(),
            serde_json::json!({"kind": "lockfile_walk", "root": "/Users/me/code"})
        );
        let apps = InventorySource::ApplicationFolder {
            path: "/Applications".into(),
        };
        assert_eq!(apps.to_string(), "app folder /Applications");
        assert_eq!(apps.counted_as(), Some("app folders"));
        assert_eq!(
            serde_json::to_value(&apps).unwrap(),
            serde_json::json!({"kind": "application_folder", "path": "/Applications"})
        );
        let names = [
            (InventorySource::MacOs, "macOS", "mac_os"),
            (InventorySource::Homebrew, "Homebrew", "homebrew"),
            (InventorySource::Rustup, "rustup", "rustup"),
            (
                InventorySource::CargoInstall,
                "cargo install",
                "cargo_install",
            ),
            (InventorySource::Node, "the node on PATH", "node"),
            (
                InventorySource::NpmGlobal,
                "npm global packages",
                "npm_global",
            ),
            (InventorySource::Python, "the python3 on PATH", "python"),
            (InventorySource::UvTool, "uv tools", "uv_tool"),
            (InventorySource::Pipx, "pipx", "pipx"),
            (
                InventorySource::VersionManagers,
                "version managers",
                "version_managers",
            ),
            (InventorySource::OsPackages, "OS packages", "os_packages"),
            (
                InventorySource::DependencyGraph,
                "the dependency graph",
                "dependency_graph",
            ),
            (
                InventorySource::Workflows,
                "the list of workflows",
                "workflows",
            ),
            (
                InventorySource::BackgroundItems,
                "login items",
                "background_items",
            ),
            (InventorySource::Account, "this user's account", "account"),
            (
                InventorySource::SystemExtensions,
                "system extensions",
                "system_extensions",
            ),
            (
                InventorySource::SafariExtensions,
                "Safari extensions",
                "safari_extensions",
            ),
            (
                InventorySource::KeyboardAccess,
                "the programs that can read the keyboard",
                "keyboard_access",
            ),
        ];
        for (source, text, kind) in names {
            assert_eq!(source.to_string(), text);
            let value = serde_json::to_value(&source).unwrap();
            assert_eq!(value, serde_json::json!({ "kind": kind }));
            assert_eq!(InventorySource::deserialize(&value).unwrap(), source);
        }
    }

    #[test]
    fn a_failed_keyboard_read_covers_only_keyboard_issues() {
        let keyboard = InventorySource::KeyboardAccess;
        let tap = Subject::Keyboard("/Applications/Tool.app".to_owned());
        assert!(keyboard.covers_issue(&tap));
        assert!(keyboard.covers_issue(&Subject::Keyboard("(unplaced) com.x".to_owned())));
        assert!(!keyboard.covers_issue(&Subject::Item("/Applications/Tool.app".to_owned())));
        let records = InventorySource::BackgroundItems;
        assert!(
            !records.covers_issue(&tap),
            "an app's keyboard access is not one of its login items"
        );
    }

    #[test]
    fn a_failed_database_covers_only_system_extensions() {
        let database = InventorySource::SystemExtensions;
        let item = |path: &str| Subject::Item(path.to_owned());
        let app = "/Applications/A.app/Contents/Library/SystemExtensions/x.systemextension";
        assert!(database.covers_issue(&item(app)));
        assert!(database.covers_issue(&item("/Library/SystemExtensions/U/x.systemextension")));
        assert!(database.covers_issue(&item("/Applications/D.app/Contents/Library/x.dext")));
        assert!(!database.covers_issue(&item("/Library/Extensions/x.kext")));
        assert!(!database.covers_issue(&item("/Applications/A.app")));
        assert!(!database.covers_issue(&Subject::File("x.systemextension".to_owned())));
    }

    #[test]
    fn failed_loaded_jobs_cover_only_loaded_jobs() {
        let item = |path: &str| Subject::Item(path.to_owned());
        let loaded = InventorySource::LoadedJobs;
        let job = item("launchd:gui/com.example.helper");
        assert!(loaded.covers_issue(&job));
        assert!(!loaded.covers_issue(&item("/Library/LaunchDaemons/x.plist")));
        assert!(!loaded.covers_issue(&item("(unplaced) com.x: y")));
        assert!(
            !InventorySource::BackgroundItems.covers_issue(&job),
            "a loaded job's name is not an absolute path, yet not a login item's"
        );
    }

    #[test]
    fn failed_browser_sources_cover_only_their_extensions() {
        let item = |path: &str| Subject::Item(path.to_owned());
        let safari = InventorySource::SafariExtensions;
        let appex = "/Applications/B.app/Contents/PlugIns/Block.appex";
        assert!(safari.covers_issue(&item(appex)));
        assert!(!safari.covers_issue(&item("/Applications/B.app")));
        assert!(
            !InventorySource::BackgroundItems.covers_issue(&item(appex)),
            "an app extension is listed by pluginkit, not the login item records"
        );

        let profile = "/Users/me/Library/Application Support/Google/Chrome/Default";
        let chrome = InventorySource::BrowserProfile {
            path: profile.to_owned(),
        };
        assert!(chrome.covers_issue(&item(&format!("{profile}/Extensions/abc"))));
        assert!(!chrome.covers_issue(&item(&format!("{profile} 2/Extensions/abc"))));
        assert!(!chrome.covers_issue(&item("/Users/me/dev/unpacked")));
        assert!(!chrome.covers_issue(&Subject::File(format!("{profile}/Extensions/abc"))));
        assert_eq!(chrome.to_string(), format!("browser profile {profile}"));
        assert_eq!(chrome.counted_as(), Some("browser profiles"));
    }

    #[test]
    fn a_failed_account_covers_what_it_decides() {
        let account = InventorySource::Account;
        let item = |path: &str| Subject::Item(path.to_owned());
        assert!(account.covers_issue(&item("/usr/lib/cron/tabs/me")));
        assert!(!account.covers_issue(&item("/Library/LaunchDaemons/a.plist")));
        assert!(!account.covers_issue(&item("/Library/LaunchAgents/a.plist")));
        assert!(!account.covers_issue(&Subject::Setting("etc".to_owned())));
    }

    #[test]
    fn a_program_or_app_folder_that_was_not_read_covers_its_dylib_issues() {
        let item = |path: &str| Subject::Item(path.into());
        let program = "/Applications/A.app/Contents/MacOS/A";
        let commands = InventorySource::LoadCommands {
            path: program.into(),
        };
        assert!(commands.covers_issue(&item(program)));
        assert!(!commands.covers_issue(&item("/Applications/B.app/Contents/MacOS/B")));
        assert!(!commands.covers(&FoundIn::MacOs));
        assert_eq!(
            commands.to_string(),
            format!("the load commands of {program}")
        );
        assert_eq!(commands.counted_as(), Some("programs"));

        let folder = InventorySource::ApplicationFolder {
            path: "/Applications".into(),
        };
        assert!(folder.covers_issue(&item(program)));
        assert!(!folder.covers_issue(&item("/Applications2/A.app/Contents/MacOS/A")));
        let login_item = "/Applications/A.app/Contents/Library/LoginItems/H.app";
        assert!(
            !folder.covers_issue(&item(login_item)),
            "read from its own records"
        );
        assert!(!folder.covers_issue(&Subject::Setting("gatekeeper".into())));
    }

    #[test]
    fn failed_records_cover_the_items_they_could_have_produced() {
        let records = InventorySource::BackgroundItems;
        let login_item =
            Subject::Item("/Applications/A.app/Contents/Library/LoginItems/H.app".into());
        assert!(records.covers_issue(&login_item));
        let extension = Subject::Item(
            "/Applications/A.app/Contents/Library/SystemExtensions/x.systemextension".into(),
        );
        assert!(
            !records.covers_issue(&extension),
            "a system extension is read from its own database"
        );
        assert!(records.covers_issue(&Subject::Item("/Applications/Gone.app".into())));
        let unplaced = Subject::Item("(unplaced) 4.d: (no location)".into());
        assert!(
            records.covers_issue(&unplaced),
            "an unplaced record's text is not absolute"
        );

        let item = Subject::Item("/Library/LaunchAgents/a.plist".to_owned());
        assert!(
            !records.covers_issue(&item),
            "a launch folder's item is read from the folder"
        );
        let named_app = Subject::Item("/Library/LaunchAgents/app".to_owned());
        assert!(
            !records.covers_issue(&named_app),
            "only an extension counts"
        );
        let file = Subject::File("A.app/x".to_owned());
        let setting = Subject::Setting("A.app".to_owned());
        assert!(!records.covers_issue(&file) && !records.covers_issue(&setting));
    }

    #[test]
    fn a_failed_source_covers_the_issues_it_could_have_produced() {
        let setting = |key: &str| Subject::Setting(key.to_owned());
        let file = |path: &str| Subject::File(path.to_owned());
        let item = Subject::Item("/Library/LaunchAgents/a.plist".to_owned());

        let firewall = InventorySource::Setting {
            key: "firewall".to_owned(),
        };
        assert!(firewall.covers_issue(&setting("firewall")));
        assert!(
            !firewall.covers_issue(&setting("filevault")),
            "only its own"
        );
        assert!(!firewall.covers_issue(&file("firewall")) && !firewall.covers_issue(&item));

        let folder = InventorySource::LaunchFolder {
            path: "/Library/LaunchAgents".into(),
        };
        assert!(folder.covers_issue(&item));
        let nested = Subject::Item("/Library/LaunchAgents/x/b.plist".to_owned());
        assert!(!folder.covers_issue(&nested), "launchd reads no subfolder");
        let other = Subject::Item("/Library/LaunchDaemons/a.plist".to_owned());
        assert!(!folder.covers_issue(&other));
        let agent = InventorySource::LaunchItem {
            path: "/Library/LaunchAgents/a.plist".into(),
        };
        assert!(agent.covers_issue(&item) && !agent.covers_issue(&other));
        assert!(!agent.covers_issue(&setting("/Library/LaunchAgents/a.plist")));

        let alerts = InventorySource::Alerts {
            name: "code-scanning".to_owned(),
        };
        assert!(alerts.covers_issue(&setting("code_scanning_alerts")));
        assert!(alerts.covers_issue(&file("github/code-scanning-alerts.json")));
        assert!(!alerts.covers_issue(&setting("dependabot_alerts")));
        assert!(!alerts.covers_issue(&file("github/dependabot-alerts.json")));
        assert!(!alerts.covers_issue(&item));

        let workflows = InventorySource::Workflows;
        assert!(workflows.covers_issue(&file("github/workflows/ci.yml")));
        assert!(!workflows.covers_issue(&file("github/settings.json")));
        let ci = InventorySource::Workflow {
            name: "ci.yml".to_owned(),
        };
        assert!(ci.covers_issue(&file("github/workflows/ci.yml")));
        assert!(!ci.covers_issue(&file("github/workflows/ci.yml.bak")));
        assert!(!ci.covers_issue(&file("ci.yml")));

        assert!(!InventorySource::Homebrew.covers_issue(&setting("firewall")));
        assert!(!InventorySource::Unknown.covers_issue(&item));

        // As a report saves them.
        for (source, saved, text) in [
            (
                firewall,
                serde_json::json!({"kind": "setting", "key": "firewall"}),
                "the setting firewall",
            ),
            (
                folder,
                serde_json::json!({"kind": "launch_folder", "path": "/Library/LaunchAgents"}),
                "startup folder /Library/LaunchAgents",
            ),
            (
                agent,
                serde_json::json!({"kind": "launch_item", "path": "/Library/LaunchAgents/a.plist"}),
                "startup item /Library/LaunchAgents/a.plist",
            ),
            (
                alerts,
                serde_json::json!({"kind": "alerts", "name": "code-scanning"}),
                "code-scanning alerts",
            ),
            (
                workflows,
                serde_json::json!({"kind": "workflows"}),
                "the list of workflows",
            ),
            (
                ci,
                serde_json::json!({"kind": "workflow", "name": "ci.yml"}),
                "workflow ci.yml",
            ),
        ] {
            assert_eq!(serde_json::to_value(&source).unwrap(), saved);
            assert_eq!(InventorySource::deserialize(&saved).unwrap(), source);
            assert_eq!(source.to_string(), text);
        }
        // A kind with fields from a later build reads as unknown, as a build from before these
        // reads these, so a report still parses after an upgrade or a downgrade.
        let later = serde_json::json!({"kind": "login_items", "folder": "/x"});
        assert_eq!(
            InventorySource::deserialize(&later).unwrap(),
            InventorySource::Unknown
        );
    }

    /// What source `i` of [`collect_out_of_order`] finds: a component, a failure, a note, a
    /// missing tool (one shared with another source) and an app.
    fn found_by(i: usize, part: &mut Inventory) {
        let sources = [
            InventorySource::MacOs,
            InventorySource::Homebrew,
            InventorySource::Rustup,
            InventorySource::Pipx,
        ];
        part.add(
            Lookup::Product("curl".parse().unwrap()),
            format!("{i}.0"),
            FoundIn::MacOs,
        );
        part.fail(
            sources[i].clone(),
            InventoryError::parse(format!("source {i}"), &"bad"),
        );
        part.problems.push(InventoryError::NpmTree {
            detail: format!("note {i}"),
        });
        part.missing(["uv", "npm", "pipx", "npm"][i]);
        part.apps
            .push(PathBuf::from(format!("/Applications/{i}.app")));
    }

    /// Runs the four sources of [`found_by`] through [`gather`], each finishing only after
    /// every later one has, so they finish last to first, and merges them in order.
    fn collect_out_of_order() -> Inventory {
        let finished = std::sync::Mutex::new(0);
        let changed = std::sync::Condvar::new();
        let source = |i: usize| {
            let (finished, changed) = (&finished, &changed);
            move |part: &mut Inventory, _: &Cancel| {
                let later = 3 - i;
                let guard = finished.lock().unwrap();
                // A generous limit, so a `gather` that runs sources in turn fails, not hangs.
                let limit = std::time::Duration::from_secs(30);
                let (mut guard, waited) = changed
                    .wait_timeout_while(guard, limit, |n| *n < later)
                    .unwrap();
                assert!(!waited.timed_out(), "source {i} waited for later sources");
                found_by(i, part);
                *guard += 1;
                changed.notify_all();
            }
        };
        let sources = [source(0), source(1), source(2), source(3)];
        let sources: Vec<&Source<'_>> = sources.iter().map(|s| s as &Source<'_>).collect();
        let mut inventory = Inventory::default();
        for part in gather(&sources, &Cancel::new()) {
            inventory.merge(part);
        }
        inventory
    }

    #[test]
    fn sources_gathered_side_by_side_add_up_as_if_read_in_turn() {
        let mut in_turn = Inventory::default();
        (0..4).for_each(|i| found_by(i, &mut in_turn));

        let side_by_side = collect_out_of_order();

        assert_eq!(format!("{side_by_side:?}"), format!("{in_turn:?}"));
        let versions: Vec<_> = side_by_side.components.iter().map(|c| &c.version).collect();
        assert_eq!(versions, ["0.0", "1.0", "2.0", "3.0"]);
        assert_eq!(side_by_side.not_installed, ["uv", "npm", "pipx"]);
        assert_eq!(side_by_side.problems.len(), 8);
        assert_eq!(side_by_side.failed.len(), 4);
    }

    #[test]
    fn each_gathered_source_is_given_the_cancel() {
        let cancel = Cancel::new();
        cancel.cancel();
        let source = |part: &mut Inventory, cancel: &Cancel| {
            if cancel.is_cancelled() {
                part.missing("brew");
            }
        };
        let parts = gather(&[&source, &source], &cancel);
        let missing: Vec<_> = parts.iter().map(|p| p.not_installed.clone()).collect();
        assert_eq!(missing, [["brew"], ["brew"]]);
    }

    #[test]
    #[should_panic(expected = "source failed")]
    fn a_source_that_panics_panics_the_gathering() {
        let fine = |_: &mut Inventory, _: &Cancel| {};
        let panics = |_: &mut Inventory, _: &Cancel| panic!("source failed");
        gather(&[&fine, &panics], &Cancel::new());
    }
}
