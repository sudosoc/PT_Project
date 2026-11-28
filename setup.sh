#!/usr/bin/env bash
# ReconKit setup for Kali / Debian / Ubuntu (also works on most Linux distributions).
#   chmod +x setup.sh && ./setup.sh
# Installs system tools (nmap, netcat, dnsutils, arp-scan), creates a Python virtual
# environment in .venv, installs the Python requirements and runs a health check.
set -euo pipefail
cd "$(dirname "$0")"

say()  { printf '\033[1;34m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

# --- Python -----------------------------------------------------------------
command -v python3 >/dev/null 2>&1 || die "python3 not found. Install it first (sudo apt install python3 python3-venv python3-pip)."
python3 - <<'PY' || die "Python 3.9 or newer is required."
import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)
PY
ok "Python $(python3 -c 'import platform;print(platform.python_version())')"

# --- system packages --------------------------------------------------------
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"
install_pkgs() {
  if command -v apt-get >/dev/null 2>&1; then
    say "Installing system packages with apt ..."
    $SUDO apt-get update -qq
    PKGS="nmap netcat-openbsd dnsutils arp-scan python3-venv python3-pip"
    # a failing mirror is common on Kali: if the install fails, refresh and retry once
    if ! $SUDO apt-get install -y $PKGS; then
      $SUDO apt-get update -qq
      $SUDO apt-get install -y --fix-missing $PKGS \
        || warn "Some packages failed to install; continue and check with: python recon.py doctor"
    fi
  elif command -v dnf >/dev/null 2>&1; then
    $SUDO dnf install -y nmap nmap-ncat bind-utils arp-scan python3-pip || warn "dnf install had problems"
  elif command -v pacman >/dev/null 2>&1; then
    $SUDO pacman -Sy --noconfirm nmap openbsd-netcat bind arp-scan python-pip || warn "pacman install had problems"
  elif command -v brew >/dev/null 2>&1; then
    brew install nmap netcat bind arp-scan || warn "brew install had problems"
  else
    warn "Unknown package manager. Install manually: nmap, netcat, dig (dnsutils), arp-scan."
  fi
}
if [ "${SKIP_SYSTEM:-0}" = "1" ]; then
  warn "SKIP_SYSTEM=1: skipping system packages"
else
  install_pkgs
fi

# --- virtual environment ----------------------------------------------------
if [ ! -d .venv ]; then
  say "Creating virtual environment (.venv) ..."
  python3 -m venv .venv || die "Could not create the virtual environment (install python3-venv)."
fi
# shellcheck disable=SC1091
source .venv/bin/activate
say "Installing Python requirements ..."
python -m pip install --quiet --upgrade pip
python -m pip install --quiet -r requirements.txt
ok "Python requirements installed"

# --- launcher ---------------------------------------------------------------
cat > reconkit.sh <<'LAUNCH'
#!/usr/bin/env bash
# Runs ReconKit inside its virtual environment. Use sudo for SYN/UDP/OS scans:
#   sudo ./reconkit.sh full
cd "$(dirname "$0")"
exec .venv/bin/python recon.py "$@"
LAUNCH
chmod +x reconkit.sh recon.py 2>/dev/null || true

say "Health check:"
python recon.py doctor || true

cat <<'DONE'

Setup finished.

Next steps:
  ./reconkit.sh        # finds the hosts on your network, you pick one, it scans and reports
  Run './reconkit.sh --help' to see every command (no setup of a scope file is needed).
Use only on systems you are authorized to test.
DONE
