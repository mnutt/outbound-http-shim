@0xabea6ca47c530902;
using Spk = import "/sandstorm/package.capnp";
using Release = import "sandstorm-pkgdef.capnp";

const pkgdef :Spk.PackageDefinition = (
  id = Release.appId,
  manifest = Release.appManifest,
  sourceMap = (searchPath = [(sourcePath = "../build/package/stage")]),
  alwaysInclude = ["."],
);
