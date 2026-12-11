# Remote Commander 0.12

Remote Commander 0.12 is one cross-platform product with one Core runtime,
one version identity and one supported native installation/update path.
Its internal compatibility components are not separate applications to install.

This repository is a development candidate. A source checkout, npm archive
or passing unit test is not an approved Stable release or an installed system.

- [Product architecture](COMMANDER_ARCHITECTURE.md) and [owner workflow roadmap](OWNER_ROADMAP.md)
- [Owner-machine source qualification](../README.md#validation)
- [Native installer and update architecture](UNIVERSAL_INSTALLER_V012.md)
- [Release admission and platform signature policy](RELEASE_0.12.0.md)
- [Release-train manifest](release-train-0.12.json) and [maintainers](PUBLISHER_AND_MAINTAINERS.md)

Verify installer bytes, build provenance, the applicable Windows signature policy,
OS and architecture support, runtime security and recovery evidence before use.

No secrets, account credentials or device-specific state belong in the
package. Do not promote or enable automatic updates while release gates remain
open.
