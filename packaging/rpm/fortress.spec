Name:           fortress
Version:        0.0.0
Release:        1%{?dist}
Summary:        Hardened HTTP security gateway (reverse-proxy / forward-auth)
License:        Apache-2.0
URL:            https://github.com/warnerswork788-star/fortres
BuildArch:      noarch
Requires:       python3 >= 3.11

%description
Fortress sits in front of a web app and forwards only requests that pass its zero-trust checks. Installs a
Python venv under /opt/fortress and a systemd service (deploy/systemd/fortress.service).

%prep
# source is the repo; build on-platform. See packaging/rpm/README.md.

%install
mkdir -p %{buildroot}/opt/fortress %{buildroot}%{_unitdir}
cp -R fortress fortress_app.py requirements.txt %{buildroot}/opt/fortress/
install -m 0644 deploy/systemd/fortress.service %{buildroot}%{_unitdir}/fortress.service

%post
python3 -m venv /opt/fortress/venv && /opt/fortress/venv/bin/pip install -r /opt/fortress/requirements.txt
getent passwd fortress >/dev/null || useradd --system --no-create-home --shell /sbin/nologin fortress

%files
/opt/fortress
%{_unitdir}/fortress.service
