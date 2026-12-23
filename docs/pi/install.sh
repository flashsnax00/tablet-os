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
# Running it again updates the host and keeps your settings.
set -euo pipefail

BASE="https://flashsnax00.github.io/tablet-os/pi"
M="$HOME/mutiny"
[ "$(id -u)" -ne 0 ] || { echo "Run this as your normal user, not with sudo."; exit 1; }
mkdir -p "$M"

echo "1/5  Downloading the Mutiny host"
curl -fsSL "$BASE/mutiny_host.py" -o "$M/mutiny_host.py"
curl -fsSL "$BASE/mutiny-kiosk.sh" -o "$M/mutiny-kiosk.sh"
curl -fsSL "$BASE/public_key.txt" -o "$M/public_key.txt"
chmod +x "$M/mutiny-kiosk.sh"
{ echo "-----BEGIN PUBLIC KEY-----"; fold -w 64 "$M/public_key.txt"; echo; echo "-----END PUBLIC KEY-----"; } | sed '/^$/d' > "$M/public_key.pem"

echo "2/5  Getting the newest dashboard (checked against your signing key)"
python3 "$M/mutiny_host.py" --install-latest

echo "3/5  Starting the host at every boot"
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

echo "4/5  Opening the dashboard at boot"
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

echo "5/5  Desktop sign-in, screen always on, and the Mutiny OS icon"
if command -v raspi-config >/dev/null; then
  sudo raspi-config nonint do_boot_behaviour B4 || echo "  (couldn't set automatic desktop sign-in: set it in Raspberry Pi Configuration)"
  sudo raspi-config nonint do_blanking 1 || echo "  (couldn't turn off screen blanking: turn it off in Raspberry Pi Configuration → Display)"
fi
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
