//! Host-only build and staging, following sandstorm-marketplace's xtask pattern.
use std::{
    env,
    error::Error,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};
type Result<T> = std::result::Result<T, Box<dyn Error>>;
const BINARY: &str = "opt/app/target/release/outbound-http-shim";
fn run(command: &mut Command) -> Result<()> {
    if !command.status()?.success() {
        return Err(format!("command failed: {command:?}").into());
    }
    Ok(())
}
fn output(command: &mut Command) -> Result<Output> {
    let result = command.output()?;
    if !result.status.success() {
        return Err(format!("{command:?}: {}", String::from_utf8_lossy(&result.stderr)).into());
    }
    Ok(result)
}
fn copy(stage: &Path, source: &Path, destination: &str) -> Result<()> {
    let destination = stage.join(destination.trim_start_matches('/'));
    fs::create_dir_all(destination.parent().unwrap())?;
    fs::copy(source, destination)?;
    Ok(())
}
fn stage_binary(stage: &Path, binary: &Path, destination: &str) -> Result<()> {
    copy(stage, binary, destination)?;
    let libraries = String::from_utf8(output(Command::new("ldd").arg(binary))?.stdout)?;
    if libraries.contains("not found") {
        return Err(format!("missing library: {libraries}").into());
    }
    for library in libraries.split_whitespace().filter(|s| s.starts_with('/')) {
        copy(stage, Path::new(library), library)?;
    }
    Ok(())
}
fn validate(root: &Path) -> Result<()> {
    let stage = root.join("build/package/stage");
    // The loader checks resolution inside the staged filesystem, without starting
    // the grain or granting it host filesystem/network access.
    let libraries = String::from_utf8(output(Command::new("ldd").arg(stage.join(BINARY)))?.stdout)?;
    let loader = libraries
        .split_whitespace()
        .find(|s| s.starts_with('/') && s.contains("ld-linux"))
        .ok_or("cannot find ELF interpreter")?;
    for binary in [format!("/{BINARY}"), "/bin/bash".into()] {
        run(Command::new("bwrap")
            .args(["--unshare-all", "--die-with-parent", "--ro-bind"])
            .arg(&stage)
            .arg("/")
            .args([loader, "--list", &binary]))?;
    }
    Ok(())
}
fn package(root: &Path, keyring: PathBuf) -> Result<()> {
    if !keyring.is_file() {
        return Err("signing keyring missing; supply --keyring PATH".into());
    }
    let target = root.join("target");
    run(Command::new("cargo")
        .args([
            "build",
            "--locked",
            "--release",
            "-p",
            "outbound-http-shim",
            "--target-dir",
        ])
        .arg(&target))?;
    let work = root.join("build/package");
    let stage = work.join("stage");
    if stage.exists() {
        fs::remove_dir_all(&stage)?;
    }
    fs::create_dir_all(&stage)?;
    stage_binary(&stage, &target.join("release/outbound-http-shim"), BINARY)?;
    stage_binary(&stage, Path::new("/bin/bash"), "bin/bash")?;
    copy(
        &stage,
        &root.join(".sandstorm/launcher.sh"),
        "opt/app/.sandstorm/launcher.sh",
    )?;
    for dir in ["var", "tmp", "dev", "proc", "etc"] {
        fs::create_dir_all(stage.join(dir))?;
    }
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(stage.join("tmp"), fs::Permissions::from_mode(0o1777))?;
    // Reuse the existing release manifest, including icons and author proof.
    // Only the source map changes: no files outside the staged tree are packaged.
    let definition = fs::read_to_string(root.join(".sandstorm/compat-pkgdef.capnp"))?;
    let prefix = definition
        .split("  sourceMap =")
        .next()
        .ok_or("missing source map")?;
    let command = definition
        .split("const command :")
        .nth(1)
        .ok_or("missing launch command")?;
    let definition = format!("{prefix}  sourceMap = (searchPath = [(sourcePath = \"stage\")]),\n  alwaysInclude = [\".\"],\n);\nconst command :{command}");
    fs::write(work.join("package.capnp"), definition)?;
    for name in [
        "metadata.capnp",
        "description.md",
        "changelog.md",
        "author-signature.pgp",
        "author-public-keyring.gpg",
    ] {
        fs::copy(root.join(".sandstorm").join(name), work.join(name))?;
    }
    let assets = work.join("assets");
    fs::create_dir_all(&assets)?;
    for entry in fs::read_dir(root.join(".sandstorm/assets"))? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            fs::copy(entry.path(), assets.join(entry.file_name()))?;
        }
    }
    validate(root)?;
    let temporary = root.join("build/outbound-http-shim.pending.spk");
    run(Command::new("spk")
        .arg("pack")
        .arg("--keyring")
        .arg(keyring)
        .arg("--pkg-def")
        .arg(format!("{}:pkgdef", work.join("package.capnp").display()))
        .arg(&temporary))?;
    run(Command::new("spk")
        .args(["verify", "--details"])
        .arg(&temporary))?;
    let artifact = root.join("build/outbound-http-shim.spk");
    fs::rename(temporary, &artifact)?;
    println!("Built and verified {}", artifact.display());
    Ok(())
}
fn main() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    env::set_current_dir(root)?;
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("package") => {
            let keyring = match args.next().as_deref() {
                Some("--keyring") => PathBuf::from(args.next().ok_or("--keyring needs a path")?),
                None => PathBuf::from(env::var_os("HOME").ok_or("HOME unset")?)
                    .join(".sandstorm/sandstorm-keyring"),
                _ => return Err("usage: cargo xtask package [--keyring PATH]".into()),
            };
            if args.next().is_some() {
                return Err("unexpected argument".into());
            }
            package(root, keyring)
        }
        Some("test-package") if args.next().is_none() => validate(root),
        _ => Err("usage: cargo xtask package [--keyring PATH] | test-package".into()),
    }
}
