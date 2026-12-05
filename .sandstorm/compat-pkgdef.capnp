# Isolated v310 tests only. Do not publish this variant.
@0xac9382bdfbb68da3;
using Spk = import "/sandstorm/package.capnp";
using Listing = import "metadata.capnp";
const pkgdef :Spk.PackageDefinition = (
  id = appId,
  manifest = appManifest,
  sourceMap = (searchPath = [
    (sourcePath = "."),
    (sourcePath = "/", hidePaths = ["home", "proc", "sys", "etc/passwd", "etc/hosts", "etc/resolv.conf"]),
  ]),
  fileList = "sandstorm-files.list",
  alwaysInclude = ["opt/app/target/release/outbound-http-shim", "opt/app/.sandstorm/launcher.sh"],
);
const command :Spk.Manifest.Command = (
  argv = ["/bin/bash", "/opt/app/.sandstorm/launcher.sh"],
  environ = [(key = "SHIM_ALLOW_UNVERIFIED_NETWORK", value = "1"),(key = "PATH", value = "/usr/bin:/bin")],
);

const appId :Text = "5ag1rj66rdy7s2s8jjja94tgdktr1ff7dwwmymw5g42pep7fq4kh";
const appManifest :Spk.Manifest = (
    appTitle = (defaultText = "Outbound HTTP shim"),
    appVersion = 3,
    appMarketingVersion = (defaultText = "0.1.0-dev.3"),
    metadata = Listing.metadata,
    actions = [(title = (defaultText = "New connector"), command = .command)],
    continueCommand = .command,
  );
