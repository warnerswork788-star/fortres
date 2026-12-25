# Building the .deb
On a Debian/Ubuntu box: install `debhelper dpkg-dev python3-venv`, then from the repo root run
`dpkg-buildpackage -us -uc -b`. The package installs the venv under /opt/fortress and the systemd unit from
`deploy/systemd/`. This directory holds the packaging metadata; the actual build runs on the target platform
(not in this repo's CI, which ships the container image + Helm chart as the primary artifacts).
