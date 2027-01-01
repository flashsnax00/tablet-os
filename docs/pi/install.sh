#!/bin/bash
# Mutiny OS for Raspberry Pi: one-time setup.
#
# On the Pi (Raspberry Pi OS with desktop, signed in as your normal user, not root), in Terminal:
#   curl -fsSLO https://flashsnax00.github.io/tablet-os/pi/install.sh && bash install.sh
#
# It:
#   1. installs the Mutiny host (serves the dashboard, checks for updates, Wi-Fi) and starts it at every boot
#   2. downloads the newest dashboard and checks it against your signing key
#   3. makes the Pi sign in by itself and open the dashboard full-screen at boot
#   4. keeps the screen from going blank
#   5. puts a "Mutiny OS" icon on the desktop and in the menu, to start the dashboard again after leaving it
#   (kit 1.4 adds the recipe page viewer: nothing to install, it is part of mutiny_host.py)
#   6. music (kit 1.3): phones can play to "Mutiny" with AirPlay (Shairport Sync) or Bluetooth (BlueZ + PipeWire)
#   (kit 1.6 adds the weather station reader: nothing to install, it is part of mutiny_host.py)
#   (kit 1.7: the time zone follows the home address; allows exactly one command, timedatectl set-timezone, without a password)
#   7. thermostats (kit 1.5): Node.js (from nodejs.org, checked against its published checksum) and the open-source matter.js
#      server (Apache-2.0) in ~/mutiny, running on this Pi only (127.0.0.1:5580), to control thermostats over the home Wi-Fi (Matter)
# Running it again updates the host and keeps your settings.
set -euo pipefail

BASE="https://flashsnax00.github.io/tablet-os/pi"
M="$HOME/mutiny"
[ "$(id -u)" -ne 0 ] || { echo "Run this as your normal user, not with sudo."; exit 1; }
mkdir -p "$M"

echo "1/6  Downloading the Mutiny host"
curl -fsSL "$BASE/mutiny_host.py" -o "$M/mutiny_host.py"
curl -fsSL "$BASE/mutiny-kiosk.sh" -o "$M/mutiny-kiosk.sh"
curl -fsSL "$BASE/public_key.txt" -o "$M/public_key.txt"
chmod +x "$M/mutiny-kiosk.sh"
{ echo "-----BEGIN PUBLIC KEY-----"; fold -w 64 "$M/public_key.txt"; echo; echo "-----END PUBLIC KEY-----"; } | sed '/^$/d' > "$M/public_key.pem"

echo "2/6  Getting the newest dashboard (checked against your signing key)"
python3 "$M/mutiny_host.py" --install-latest

echo "3/6  Starting the host at every boot"
mkdir -p "$HOME/.config/systemd/user"
cat > "$HOME/.config/systemd/user/mutiny-host.service" <<EOF
[Unit]
Description=Mutiny OS host (dashboard, updates, Wi-Fi)
After=network-online.target

[Service]
ExecStart=/usr/bin/python3 $M/mutiny_host.py
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
EOF
sudo loginctl enable-linger "$USER"
systemctl --user daemon-reload
systemctl --user enable --now mutiny-host.service
systemctl --user restart mutiny-host.service

echo "4/6  Music: AirPlay and Bluetooth as “Mutiny”"
sudo apt-get update -qq || true
sudo apt-get install -y -qq shairport-sync bluez bluez-tools libspa-0.2-bluetooth pipewire-pulse wireplumber >/dev/null \
  || echo "  (couldn't install the music packages: check the internet connection and run this again)"
sudo usermod -aG bluetooth "$USER" || true
if command -v shairport-sync >/dev/null; then
  # the package starts its own system-wide AirPlay service; Mutiny runs it in your desktop session instead,
  # so the sound goes through PipeWire like everything else (HDMI now, the HiFiBerry board when it's fitted)
  sudo systemctl disable --now shairport-sync 2>/dev/null || true
  HELP=$(shairport-sync -h 2>&1 || true)
  BACKEND=alsa
  for b in pipewire pulseaudio pa; do
    if printf '%s\n' "$HELP" | grep -qw "$b"; then BACKEND=$b; break; fi
  done
  cat > "$M/shairport-sync.conf" <<CONF
// Mutiny OS AirPlay receiver (written by install.sh; running the installer again rewrites it)
general = {
  name = "Mutiny";
  output_backend = "$BACKEND";
  mpris_service_bus = "session";   // the Mutiny host reads what's playing here
};
metadata = {
  enabled = "yes";
  include_cover_art = "yes";
  cover_art_cache_directory = "/tmp/shairport-sync/.cache/coverart";
};
CONF
  cat > "$HOME/.config/systemd/user/mutiny-airplay.service" <<UNIT
[Unit]
Description=Mutiny OS AirPlay receiver ("Mutiny")
After=pipewire.service pipewire-pulse.service

[Service]
ExecStart=/usr/bin/shairport-sync -c $M/shairport-sync.conf
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
UNIT
  systemctl --user daemon-reload
  systemctl --user enable --now mutiny-airplay.service || echo "  (AirPlay didn't start: it will try again at the next boot)"
  echo "  AirPlay: shows up as “Mutiny” ($BACKEND audio, $(shairport-sync -V 2>/dev/null))"
fi
if command -v bluetoothctl >/dev/null; then
  bluetoothctl system-alias Mutiny >/dev/null 2>&1 || true
  bluetoothctl discoverable off >/dev/null 2>&1 || true
  echo "  Bluetooth: named “Mutiny”; pair a phone from Settings → Music → Pair a phone"
fi
echo "     Thermostats: Node.js and the Matter server (this takes a few minutes the first time)"
NODE_DIR="$M/node"
MATTER_VERSION="1.6.2"
if ! "$NODE_DIR/bin/node" -v 2>/dev/null | grep -qE '^v(2[2-9]|[3-9][0-9])\.'; then
  case "$(uname -m)" in aarch64|arm64) NARCH=arm64 ;; armv7l) NARCH=armv7l ;; x86_64) NARCH=x64 ;; *) NARCH="" ;; esac
  if [ -n "$NARCH" ] && SUMS=$(curl -fsSL https://nodejs.org/dist/latest-v24.x/SHASUMS256.txt); then
    FILE=$(echo "$SUMS" | grep -oE "node-v[0-9.]+-linux-$NARCH\.tar\.xz" | head -1)
    TMPD=$(mktemp -d)
    if [ -n "$FILE" ] && curl -fsSL "https://nodejs.org/dist/latest-v24.x/$FILE" -o "$TMPD/$FILE" \
       && (cd "$TMPD" && echo "$SUMS" | grep " $FILE\$" | sha256sum -c - >/dev/null); then
      rm -rf "$NODE_DIR"; mkdir -p "$NODE_DIR"
      tar -xJf "$TMPD/$FILE" -C "$NODE_DIR" --strip-components=1
    else
      echo "  (couldn't download Node.js: thermostats won't work until you run this again)"
    fi
    rm -rf "$TMPD"
  else
    echo "  (this Pi's processor isn't one Node.js supports: thermostats won't work)"
  fi
fi
if [ -x "$NODE_DIR/bin/node" ]; then
  mkdir -p "$M/matter" "$M/matter-data"
  PATH="$NODE_DIR/bin:$PATH" "$NODE_DIR/bin/npm" install --prefix "$M/matter" "matter-server@$MATTER_VERSION" --omit=dev --no-audit --no-fund --loglevel=error >/dev/null \
    || echo "  (couldn't install the Matter server: run this again later)"
  cat > "$HOME/.config/systemd/user/mutiny-matter.service" <<UNIT
[Unit]
Description=Mutiny OS thermostats (matter.js server, this Pi only)
After=network-online.target

[Service]
ExecStart=$NODE_DIR/bin/node $M/matter/node_modules/matter-server/dist/esm/bin.js --storage-path $M/matter-data --listen-address 127.0.0.1 --port 5580 --default-fabric-label Mutiny --disable-ota
Restart=always
RestartSec=10

[Install]
WantedBy=default.target
UNIT
  systemctl --user daemon-reload
  systemctl --user enable --now mutiny-matter.service || echo "  (the Matter server didn't start: it will try again at the next boot)"
  echo "  Thermostats: Matter server $MATTER_VERSION on this Pi only (Node.js $("$NODE_DIR/bin/node" -v))"
fi
systemctl --user restart mutiny-host.service || true

echo "5/6  Opening the dashboard at boot"
LAUNCH="$M/mutiny-kiosk.sh --boot"
# labwc (current Raspberry Pi OS): a user autostart file replaces the system one, so start from a copy of it
if [ -e /etc/xdg/labwc/autostart ] || [ -d "$HOME/.config/labwc" ]; then
  mkdir -p "$HOME/.config/labwc"
  [ -e "$HOME/.config/labwc/autostart" ] || { [ -e /etc/xdg/labwc/autostart ] && cp /etc/xdg/labwc/autostart "$HOME/.config/labwc/autostart"; } || true
  grep -q "mutiny-kiosk.sh" "$HOME/.config/labwc/autostart" 2>/dev/null || echo "$LAUNCH &" >> "$HOME/.config/labwc/autostart"
fi
# wayfire (earlier Raspberry Pi OS Bookworm)
if [ -e "$HOME/.config/wayfire.ini" ]; then
  python3 - "$HOME/.config/wayfire.ini" "$LAUNCH" <<'PY'
import sys, re
p, cmd = sys.argv[1], sys.argv[2]
s = open(p).read()
if 'mutiny-kiosk.sh' not in s:
    s = re.sub(r'(?m)^\[autostart\]\s*$', '[autostart]\nmutiny = ' + cmd, s, count=1) if re.search(r'(?m)^\[autostart\]', s) else s.rstrip() + '\n\n[autostart]\nmutiny = ' + cmd + '\n'
    open(p, 'w').write(s)
PY
fi
# X11 / LXDE (older Raspberry Pi OS)
if [ -e /etc/xdg/lxsession/LXDE-pi/autostart ]; then
  mkdir -p "$HOME/.config/lxsession/LXDE-pi"
  [ -e "$HOME/.config/lxsession/LXDE-pi/autostart" ] || cp /etc/xdg/lxsession/LXDE-pi/autostart "$HOME/.config/lxsession/LXDE-pi/autostart"
  grep -q "mutiny-kiosk.sh" "$HOME/.config/lxsession/LXDE-pi/autostart" || echo "@$LAUNCH" >> "$HOME/.config/lxsession/LXDE-pi/autostart"
fi

echo "6/6  Desktop sign-in, screen always on, and the Mutiny OS icon"
if command -v raspi-config >/dev/null; then
  sudo raspi-config nonint do_boot_behaviour B4 || echo "  (couldn't set automatic desktop sign-in: set it in Raspberry Pi Configuration)"
  sudo raspi-config nonint do_blanking 1 || echo "  (couldn't turn off screen blanking: turn it off in Raspberry Pi Configuration → Display)"
fi
# The time zone follows the home address (kit 1.7): allow exactly this one command without a password, nothing else.
# The rule is checked with visudo before it's put in place, so a mistake can't lock sudo.
SUDO_TZ="$(mktemp)"
printf '%s ALL=(root) NOPASSWD: /usr/bin/timedatectl set-timezone *\n' "$USER" > "$SUDO_TZ"
if sudo visudo -cf "$SUDO_TZ" >/dev/null; then
  sudo install -m 0440 -o root -g root "$SUDO_TZ" /etc/sudoers.d/mutiny-timezone
else
  echo "  (couldn't allow time zone changes: set the time zone in Raspberry Pi Configuration instead)"
fi
rm -f "$SUDO_TZ"
mkdir -p "$HOME/.local/share/applications" "$HOME/Desktop"
cat > "$HOME/.local/share/applications/mutiny-os.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Mutiny OS
Comment=Open the dashboard full-screen
Exec=$M/mutiny-kiosk.sh
Icon=applications-other
Terminal=false
Categories=Utility;
EOF
cp "$HOME/.local/share/applications/mutiny-os.desktop" "$HOME/Desktop/mutiny-os.desktop"
chmod +x "$HOME/Desktop/mutiny-os.desktop"

echo
echo "Done. Restart the Pi (sudo reboot) and it opens straight into Mutiny OS."
echo "To get back to the desktop: Settings → Wi-Fi & updates → Exit to Raspberry Pi desktop."
