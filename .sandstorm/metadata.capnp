@0xe7940b0ea966c745;
using Spk = import "/sandstorm/package.capnp";
const metadata :Spk.Metadata = (
  icons = (
    appGrid = (png = (
      dpi1x = embed "assets/outbound-http-shim-icon-128.png",
      dpi2x = embed "assets/outbound-http-shim-icon-256.png",
    )),
    grain = (png = (
      dpi1x = embed "assets/outbound-http-shim-icon-24.png",
      dpi2x = embed "assets/outbound-http-shim-icon-48.png",
    )),
    market = (png = (
      dpi1x = embed "assets/outbound-http-shim-icon-150.png",
      dpi2x = embed "assets/outbound-http-shim-icon-300.png",
    )),
    marketBig = (png = (
      dpi1x = embed "assets/outbound-http-shim-icon-300.png",
      dpi2x = embed "assets/outbound-http-shim-icon-600.png",
    )),
  ),
  website = "https://github.com/mnutt/outbound-http-shim",
  codeUrl = "https://github.com/mnutt/outbound-http-shim",
  author = (
    contactEmail = "michael@nutt.im",
    pgpSignature = embed "author-signature.pgp",
  ),
  pgpKeyring = embed "author-public-keyring.gpg",
  license = (openSource = apache2),
  categories = [developerTools],
  shortDescription = (defaultText = "HTTPS API connector"),
  description = (defaultText = embed "description.md"),
  changeLog = (defaultText = embed "changelog.md"),
  screenshots = [(
    width = 965, height = 512,
    png = embed "assets/outbound-http-shim-connections-screenshot.png",
  )],
);
