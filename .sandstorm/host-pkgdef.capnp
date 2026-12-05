@0xabea6ca47c530902;
using Spk = import "/sandstorm/package.capnp";
using Compat = import "compat-pkgdef.capnp";

const pkgdef :Spk.PackageDefinition = (
  id = Compat.appId,
  manifest = Compat.appManifest,
  sourceMap = (searchPath = [(sourcePath = "../build/package/stage")]),
  alwaysInclude = ["."],
);
