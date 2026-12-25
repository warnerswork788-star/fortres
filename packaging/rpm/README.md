# Building the .rpm
On Fedora/RHEL: `rpmbuild` against fortress.spec (set Version from your release tag). Installs the venv under
/opt/fortress and the systemd unit. Built on-platform, not in this repo's CI.
