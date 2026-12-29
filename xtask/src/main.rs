mod adapters;
mod host;

use std::collections::BTreeSet;
use std::process::Command;

use cargo_metadata::{DependencyKind, MetadataCommand};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn forbidden(name: &str) -> bool {
    name == "arkret"
        || ["glory", "sapid", "dioxus", "inkson"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

fn check_tree(output: &str, history: bool) -> Result<()> {
    let packages: BTreeSet<_> = output
        .lines()
        .filter_map(|line| line.split_once(" v").map(|(name, _)| name))
        .collect();
    if !packages.contains("garth") {
        return Err("missing Garth root".into());
    }
    for name in &packages {
        if forbidden(name) || (!history && name.starts_with("openmls")) {
            return Err(format!("forbidden production dependency: {name}").into());
        }
    }
    if history && !packages.contains("arkret-mls") {
        return Err("missing public MLS history verifier".into());
    }
    Ok(())
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let usage = "cargo xtask check-layering [--inkson-root PATH]";
    match args.next().as_deref() {
        Some("--help" | "-h") => {
            println!("{usage}");
            return Ok(());
        }
        Some("check-layering") => (),
        _ => return Err(usage.into()),
    }
    if let Some(option) = args.next() {
        if option != "--inkson-root" {
            return Err(usage.into());
        }
        let path = args.next().ok_or(usage)?;
        if args.next().is_some() {
            return Err(usage.into());
        }
        let host_root = std::path::Path::new(&path);
        let host_data = MetadataCommand::new()
            .current_dir(host_root)
            .no_deps()
            .exec()?;
        for package in host_data.workspace_packages() {
            if package.dependencies.iter().any(|dep| {
                dep.name == "garth"
                    && dep.kind != DependencyKind::Development
                    && dep
                        .features
                        .iter()
                        .any(|feature| feature == "route-material-test-support")
            }) || package
                .features
                .values()
                .flatten()
                .any(|feature| feature.ends_with("/route-material-test-support"))
            {
                return Err(format!(
                    "{} exposes Garth test fixtures in a production dependency",
                    package.name
                )
                .into());
            }
        }
        host::check(host_root)?;
    }
    // Cargo resolves inherited, renamed and inactive target declarations.
    let data = MetadataCommand::new()
        .no_deps()
        .other_options(vec!["--locked".into()])
        .exec()?;
    let root = data
        .packages
        .iter()
        .find(|p| p.name == "garth")
        .ok_or("missing garth")?;
    for dep in &root.dependencies {
        if dep.kind == DependencyKind::Normal && forbidden(&dep.name) {
            return Err(format!("forbidden Garth dependency: {}", dep.name).into());
        }
    }
    for (target, profile) in [("all", "native"), ("wasm32-unknown-unknown", "wasm")] {
        for history in [false, true] {
            let features = if history {
                format!("{profile},public-mls-history")
            } else {
                profile.to_owned()
            };
            let tree = Command::new(env!("CARGO"))
                .args([
                    "tree",
                    "--locked",
                    "-p",
                    "garth",
                    "--color",
                    "never",
                    "--edges",
                    "normal",
                    "--prefix",
                    "none",
                    "--no-default-features",
                    "--features",
                    &features,
                    "--target",
                    target,
                ])
                .output()?;
            if !tree.status.success() {
                return Err(String::from_utf8_lossy(&tree.stderr).into_owned().into());
            }
            check_tree(&String::from_utf8(tree.stdout)?, history)
                .map_err(|e| format!("{target}/{features}: {e}"))?;
            println!("PASS Garth {target} / {features}");
        }
    }
    Ok(())
}

#[test]
fn production_profiles() {
    let base = "garth v1\narkret-wire v1";
    assert!(check_tree(base, false).is_ok());
    assert!(check_tree("", false).is_err());
    assert!(check_tree(base, true).is_err());
    let full = format!("{base}\narkret-mls v1\nopenmls v1");
    assert!(check_tree(&full, true).is_ok());
    assert!(check_tree(&full, false).is_err());
    for package in ["arkret", "glory-web", "sapid", "dioxus-core", "inkson"] {
        assert!(check_tree(&format!("{full}\n{package} v1 (*)"), true).is_err());
    }
}
