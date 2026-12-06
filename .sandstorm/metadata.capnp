@0xe7940b0ea966c745;
using Spk = import "/sandstorm/package.capnp";
const metadata :Spk.Metadata = (
  # Grain and market views inherit the scalable app-grid artwork.
  icons = (appGrid = (svg = embed "../public/icon.svg")),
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
    width = 1280, height = 800,
    png = embed "assets/outbound-http-shim-connections-screenshot.png",
  )],
);
