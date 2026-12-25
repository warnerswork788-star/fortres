# Homebrew formula (place in your tap, e.g. homebrew-fortress/Formula/fortress.rb). Installs the program into the
# Cellar with a venv and a `fortress` launcher; `brew services start fortress` runs it. Fill in url/sha256 for a
# tagged release tarball.
class Fortress < Formula
  desc "Hardened HTTP security gateway (reverse-proxy / forward-auth)"
  homepage "https://github.com/warnerswork788-star/fortres"
  url "https://github.com/warnerswork788-star/fortres/archive/refs/tags/vX.Y.Z.tar.gz"
  sha256 "REPLACE_WITH_TARBALL_SHA256"
  license "Apache-2.0"
  depends_on "python@3.12"

  def install
    venv = libexec/"venv"
    system Formula["python@3.12"].opt_bin/"python3", "-m", "venv", venv
    system venv/"bin/pip", "install", "-r", "requirements.txt"
    libexec.install "fortress", "fortress_app.py"
    (bin/"fortress").write <<~SH
      #!/bin/bash
      cd "#{libexec}" && exec "#{venv}/bin/uvicorn" fortress_app:app \
        --http fortress_app:GuardedH11Protocol --host 0.0.0.0 --port "${PORT:-8000}" \
        --no-proxy-headers --no-server-header
    SH
    chmod 0755, bin/"fortress"
  end

  service do
    run [opt_bin/"fortress"]
    keep_alive true
    environment_variables PORT: "8000"
  end

  test do
    assert_match "uvicorn", shell_output("cat #{bin}/fortress")
  end
end
