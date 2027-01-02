#!/usr/bin/env python3
"""Mutiny OS host for Raspberry Pi.

Runs in the background on the Pi and does what the Android app used to:
  * serves the dashboard to the kiosk browser at http://127.0.0.1:8737 (this Pi only)
  * looks for a new dashboard when it starts and every 6 hours, downloads it, and checks it against
    the release signing key (the same check the Android app made) before it can ever run
  * waits to be asked ("Update now" on the dashboard), keeps the old version, and goes back to it
    if the new one doesn't report in within 3 minutes
  * reports Wi-Fi and joins networks (through NetworkManager's nmcli)
  * closes the kiosk when asked, leaving the Raspberry Pi desktop
  * reads calendar links (Google, iCloud, Outlook .ics) for the calendar screens, with no Google script needed,
    and opens a small "add a calendar" page on your Wi-Fi only while the QR code is on screen
  * recipe pages (kit 1.4): fetches a shared recipe's page and serves it sandboxed on port 8739 (local only), so the dashboard can
    show it under its Timer bar. Only public web addresses; nothing on the home network.
  * time zone and erase (kit 1.7): sets the Pi's time zone from the home address; erases this screen's calendar links
  * Google sign-in (kit 1.8): this screen signs in to its own Google account (kept in google.json on this Pi only) and reads
    and changes its calendars with Google directly, adding events only to the one calendar chosen for new events
  * To Do (kit 1.8): keeps this screen's To Do list on the Pi (todo.json); "Add from your phone" also takes the setup text
    that connects a screen to its Google script, and the address a phone lands on after signing in to Google
  * thermostats (kit 1.5): talks to the matter.js server on this Pi (127.0.0.1:5580) to read and change thermostats over
    the home Wi-Fi (Matter), and pairs one from an 11-digit code
  * logo boxes (kit 1.7): where the art sits in a team logo from ESPN, so the dashboard can cut off its empty border
  * weather station (kit 1.6): reads your own Ecowitt or Davis WeatherLink Live station on the home Wi-Fi (its local
    connection, no account or key) and finds one on the Pi's own network
  * music (kit 1.3): reports what phones are playing to "Mutiny" over AirPlay or Bluetooth, takes play/pause/skip and
    volume, opens Bluetooth pairing for 2 minutes, and looks up missing album covers (artist and album name only)

Only Python's standard library and commands that come with Raspberry Pi OS or the installer: openssl, nmcli,
busctl, wpctl, bluetoothctl, bt-agent (bluez-tools) and shairport-sync.
"""
import base64, hashlib, http.server, json, os, re, shutil, socketserver, subprocess, sys, tempfile, threading, time, urllib.error, urllib.parse, urllib.request

VERSION = '1.8'
HOME = os.path.expanduser(os.environ.get('MUTINY_HOME', '~/mutiny'))
PORT = int(os.environ.get('MUTINY_PORT', '8737'))
MANIFEST_URL = os.environ.get('MUTINY_MANIFEST', 'https://flashsnax00.github.io/tablet-os/manifest.json')
CHECK_EVERY = 6 * 3600
TRIAL_SECONDS = int(os.environ.get('MUTINY_TRIAL', '180'))

CURRENT = os.path.join(HOME, 'dashboard.html')        # what the kiosk shows
PREVIOUS = os.path.join(HOME, 'dashboard-previous.html')
STAGED = os.path.join(HOME, 'dashboard-next.html')     # downloaded, checked, waiting for "Update now"
STATE = os.path.join(HOME, 'state.json')
PUBKEY_PEM = os.path.join(HOME, 'public_key.pem')       # written by the installer from tools/public_key.txt
RESTART_FLAG = os.path.join(HOME, 'restart-kiosk')      # tells the kiosk launcher to start the browser again
DEBUG_FLAG = os.path.join(HOME, 'debug-mode')           # debug mode: the dashboard runs in a normal window on the desktop

lock = threading.Lock()
state = {'lastCheck': 0, 'error': '', 'latest': 0, 'ready': 0, 'notes': '', 'rolledBack': 0, 'skip': [], 'trial': None, 'checking': False}


def log(*a):
    print(time.strftime('%Y-%m-%d %H:%M:%S'), *a, flush=True)


def load_state():
    try:
        state.update(json.load(open(STATE)))
    except Exception:
        pass
    state['checking'] = False


def save_state():
    tmp = STATE + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(state, f)
    os.replace(tmp, STATE)


def version_of(path):
    try:
        with open(path, 'rb') as f:
            m = re.search(rb'const APP_VERSION = (\d+);', f.read())
        return int(m.group(1)) if m else 0
    except Exception:
        return 0


def fetch(url, limit=40_000_000):
    req = urllib.request.Request(url + ('&' if '?' in url else '?') + 't=%d' % time.time(), headers={'User-Agent': 'MutinyHost/' + VERSION})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise ValueError('download too big')
    return data


def signature_ok(data, sig_b64):
    """ECDSA P-256 / SHA-256 over the file, checked with openssl against the public key."""
    with tempfile.TemporaryDirectory() as d:
        f, s = os.path.join(d, 'file'), os.path.join(d, 'sig')
        open(f, 'wb').write(data)
        open(s, 'wb').write(base64.b64decode(sig_b64))
        r = subprocess.run(['openssl', 'dgst', '-sha256', '-verify', PUBKEY_PEM, '-signature', s, f], capture_output=True, text=True)
        return r.returncode == 0 and 'Verified OK' in r.stdout


def check_for_update():
    with lock:
        if state['checking']:
            return
        state['checking'] = True
    try:
        man = json.loads(fetch(MANIFEST_URL, 200_000))
        v = int(man['version'])
        state['latest'] = v
        have = version_of(CURRENT)
        if v > have and v not in state['skip'] and v != state['ready']:
            url = MANIFEST_URL.rsplit('/', 1)[0] + '/' + man['file']
            data = fetch(url)
            if len(data) != int(man['size']) or hashlib.sha256(data).hexdigest() != man['sha256']:
                raise ValueError('the download was damaged; will try again later')
            if not signature_ok(data, man['sig']):
                raise ValueError(f'v{v} is not signed with your key, so it was not installed')
            if version_of_bytes(data) != v:
                raise ValueError('version number mismatch in the download')
            tmp = STAGED + '.tmp'
            open(tmp, 'wb').write(data)
            os.replace(tmp, STAGED)
            state['ready'], state['notes'] = v, str(man.get('notes', ''))[:600]
            log(f'v{v} downloaded and checked; waiting for "Update now"')
        state['error'] = ''
    except Exception as e:
        state['error'] = f'Update check failed: {e}'[:300]
        log(state['error'])
    finally:
        state['lastCheck'] = int(time.time() * 1000)
        state['checking'] = False
        save_state()


def version_of_bytes(data):
    m = re.search(rb'const APP_VERSION = (\d+);', data)
    return int(m.group(1)) if m else 0


def apply_update():
    with lock:
        v = state['ready']
        if not v or not os.path.exists(STAGED):
            return False
        if os.path.exists(CURRENT):
            shutil.copyfile(CURRENT, PREVIOUS)
        os.replace(STAGED, CURRENT)
        state['ready'], state['trial'] = 0, {'version': v, 'since': time.time()}
        save_state()
    log(f'switched to v{v}; on trial for {TRIAL_SECONDS} s')
    return True


def watch_trial():
    """A new version has 3 minutes to report in (the dashboard calls /api/ready); if it doesn't, go back."""
    while True:
        time.sleep(10)
        t = state.get('trial')
        if t and time.time() - t['since'] > TRIAL_SECONDS:
            with lock:
                if os.path.exists(PREVIOUS):
                    os.replace(PREVIOUS, CURRENT)
                state['rolledBack'] = t['version']
                state['skip'] = sorted(set(state['skip'] + [t['version']]))[-10:]
                state['trial'] = None
                save_state()
            log(f'v{t["version"]} did not start properly; went back to v{version_of(CURRENT)}')
            restart_kiosk()


def restart_kiosk():
    open(RESTART_FLAG, 'w').close()
    subprocess.run(['pkill', '-f', 'mutiny-chromium'], capture_output=True)


def exit_kiosk():
    """Close the kiosk browser for good (until the desktop icon or a restart brings it back)."""
    try:
        os.remove(RESTART_FLAG)
    except FileNotFoundError:
        pass
    open(os.path.join(HOME, 'stay-on-desktop'), 'w').close()
    subprocess.run(['pkill', '-f', 'mutiny-chromium'], capture_output=True)


def nm(*args, timeout=30):
    try:
        r = subprocess.run(['nmcli', *args], capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr.strip()
    except FileNotFoundError:
        return 1, '', 'NetworkManager (nmcli) is not available on this Pi'
    except subprocess.TimeoutExpired:
        return 1, '', 'Wi-Fi took too long to answer'


def split_terse(line):
    # nmcli -t escapes ':' inside fields as '\:'
    return [p.replace('\\:', ':') for p in re.split(r'(?<!\\):', line)]


def wifi_status():
    try:
        online = subprocess.run(['nmcli', '-t', '-f', 'CONNECTIVITY', 'general'], capture_output=True, text=True, timeout=5).stdout.strip()
        code, out, _ = nm('-t', '-f', 'ACTIVE,SSID,SIGNAL', 'device', 'wifi', 'list', '--rescan', 'no', timeout=8)
        active = next((split_terse(l) for l in out.splitlines() if l.startswith('yes:')), None)
        connected = online in ('full', 'limited', 'portal')
        if active:
            return {'connected': connected, 'wifi': True, 'ssid': active[1], 'rssi': round(int(active[2] or 0) / 2 - 100), 'locationAllowed': True}
        return {'connected': connected, 'wifi': False, 'locationAllowed': True}
    except Exception:
        return {'connected': True, 'locationAllowed': True}


def wifi_scan():
    code, out, err = nm('-t', '-f', 'IN-USE,SSID,SIGNAL,SECURITY', 'device', 'wifi', 'list', '--rescan', 'yes', timeout=30)
    if code:
        return {'networks': [], 'error': err or 'Wi-Fi scan failed'}
    best = {}
    for line in out.splitlines():
        use, ssid, sig, sec = (split_terse(line) + ['', '', '', ''])[:4]
        if not ssid:
            continue
        n = {'ssid': ssid, 'signal': int(sig or 0), 'secure': bool(sec and sec != '--'), 'active': use.strip() == '*'}
        if ssid not in best or n['signal'] > best[ssid]['signal'] or n['active']:
            best[ssid] = n
    nets = sorted(best.values(), key=lambda n: (not n['active'], -n['signal']))[:20]
    return {'networks': nets}


def wifi_connect(ssid, password):
    if not ssid or len(ssid) > 64 or len(password) > 128:
        return {'ok': False, 'error': 'That network name or password is not valid.'}
    args = ['device', 'wifi', 'connect', ssid] + (['password', password] if password else [])
    code, out, err = nm(*args, timeout=45)
    if code:
        msg = 'Wrong password, or the network refused the connection.' if re.search(r'secret|password|802-1x|auth', err, re.I) else (err or 'Could not join.')
        return {'ok': False, 'error': msg[:200]}
    return {'ok': True}


# ---------------------------------------------------------------------------------------------------------
# Calendar links (iCal / .ics): Google "Secret address in iCal format", iCloud public calendars, Outlook ICS.
# Read on the Pi so no Google script is needed. Recurring events (RRULE) are expanded here.
# ---------------------------------------------------------------------------------------------------------
import datetime as dt
try:
    from zoneinfo import ZoneInfo
except ImportError:  # very old Python: times without a known zone are read as local time
    ZoneInfo = None

UTC = dt.timezone.utc
# Outlook writes Windows time zone names
WINDOWS_TZ = {
    'Pacific Standard Time': 'America/Los_Angeles', 'Mountain Standard Time': 'America/Denver', 'US Mountain Standard Time': 'America/Phoenix',
    'Central Standard Time': 'America/Chicago', 'Eastern Standard Time': 'America/New_York', 'Alaskan Standard Time': 'America/Anchorage',
    'Hawaiian Standard Time': 'Pacific/Honolulu', 'Atlantic Standard Time': 'America/Halifax', 'GMT Standard Time': 'Europe/London',
    'W. Europe Standard Time': 'Europe/Berlin', 'Romance Standard Time': 'Europe/Paris', 'Central Europe Standard Time': 'Europe/Budapest',
    'Central European Standard Time': 'Europe/Warsaw', 'E. Europe Standard Time': 'Europe/Bucharest', 'UTC': 'UTC', 'Coordinated Universal Time': 'UTC',
    'AUS Eastern Standard Time': 'Australia/Sydney', 'Tokyo Standard Time': 'Asia/Tokyo', 'China Standard Time': 'Asia/Shanghai', 'India Standard Time': 'Asia/Kolkata',
}
DAYS = ['MO', 'TU', 'WE', 'TH', 'FR', 'SA', 'SU']


def ics_unfold(text):
    lines = []
    for raw in text.replace('\r\n', '\n').replace('\r', '\n').split('\n'):
        if raw[:1] in (' ', '\t') and lines:
            lines[-1] += raw[1:]
        else:
            lines.append(raw)
    return lines


def ics_prop(line):
    """'DTSTART;TZID=America/New_York:20261220T090000' -> ('DTSTART', {'TZID': ...}, '20261220T090000')"""
    head, sep, value = line.partition(':')
    # a parameter value can be quoted and contain ':' (e.g. TZID="(UTC-08:00) Pacific Time")
    if '"' in head:
        q, i, out = False, 0, None
        for i, ch in enumerate(line):
            if ch == '"':
                q = not q
            elif ch == ':' and not q:
                out = i
                break
        if out is not None:
            head, value = line[:out], line[out + 1:]
    parts = head.split(';')
    params = {}
    for p in parts[1:]:
        k, _, v = p.partition('=')
        params[k.upper()] = v.strip('"')
    return parts[0].upper(), params, value


def ics_text(v):
    return v.replace('\\n', '\n').replace('\\N', '\n').replace('\\,', ',').replace('\\;', ';').replace('\\\\', '\\')


def zone(name, local):
    if not name:
        return local
    name = WINDOWS_TZ.get(name, name)
    if ZoneInfo:
        try:
            return ZoneInfo(name)
        except Exception:
            pass
        # "(UTC-08:00) Pacific Time (US & Canada)"-style names: look for a Windows name inside
        for k, v in WINDOWS_TZ.items():
            if k.split(' Standard')[0] in name:
                try:
                    return ZoneInfo(v)
                except Exception:
                    pass
    return local


def ics_time(value, params, local):
    """-> (datetime, all_day). All-day values come back as naive dates at midnight."""
    v = value.strip()
    if params.get('VALUE') == 'DATE' or (len(v) == 8 and v.isdigit()):
        return dt.datetime(int(v[:4]), int(v[4:6]), int(v[6:8])), True
    d = dt.datetime(int(v[:4]), int(v[4:6]), int(v[6:8]), int(v[9:11] or 0), int(v[11:13] or 0), int(v[13:15] or 0))
    if v.endswith('Z'):
        return d.replace(tzinfo=UTC), False
    return d.replace(tzinfo=zone(params.get('TZID'), local)), False


def ics_duration(v):
    sign = -1 if v.startswith('-') else 1
    v = v.lstrip('+-').lstrip('P')
    days = secs = 0
    num = ''
    in_time = False
    for ch in v:
        if ch == 'T':
            in_time = True
        elif ch.isdigit():
            num += ch
        else:
            n = int(num or 0); num = ''
            if ch == 'W': days += 7 * n
            elif ch == 'D': days += n
            elif ch == 'H': secs += 3600 * n
            elif ch == 'M' and in_time: secs += 60 * n
            elif ch == 'S': secs += n
    return sign * dt.timedelta(days=days, seconds=secs)


def parse_ics(text, local):
    """-> (calendar name or '', [events]); each event a dict of raw parsed fields."""
    name, events, cur, depth = '', [], None, []
    for line in ics_unfold(text):
        if not line:
            continue
        key, params, value = ics_prop(line)
        if key == 'BEGIN':
            depth.append(value.upper())
            if value.upper() == 'VEVENT' and depth[:-1] == ['VCALENDAR']:
                cur = {'exdates': [], 'rdates': []}
            continue
        if key == 'END':
            if value.upper() == 'VEVENT' and cur is not None and depth[-2:-1] == ['VCALENDAR']:
                if 'start' in cur:
                    events.append(cur)
                cur = None
            if depth:
                depth.pop()
            continue
        if depth == ['VCALENDAR'] and key == 'X-WR-CALNAME':
            name = ics_text(value)
        if cur is None or depth[-1:] != ['VEVENT']:
            continue
        try:
            if key == 'DTSTART':
                cur['start'], cur['allDay'] = ics_time(value, params, local)
            elif key == 'DTEND':
                cur['end'], _ = ics_time(value, params, local)
            elif key == 'DURATION':
                cur['duration'] = ics_duration(value)
            elif key == 'SUMMARY':
                cur['title'] = ics_text(value)
            elif key == 'LOCATION':
                cur['location'] = ics_text(value)
            elif key == 'DESCRIPTION':
                cur['notes'] = ics_text(value)[:1500]
            elif key == 'UID':
                cur['uid'] = value
            elif key == 'STATUS':
                cur['status'] = value.upper()
            elif key == 'RRULE':
                cur['rrule'] = dict(p.split('=', 1) for p in value.split(';') if '=' in p)
            elif key == 'EXDATE':
                for v in value.split(','):
                    cur['exdates'].append(ics_time(v, params, local)[0])
            elif key == 'RDATE' and params.get('VALUE') != 'PERIOD':
                for v in value.split(','):
                    cur['rdates'].append(ics_time(v, params, local)[0])
            elif key == 'RECURRENCE-ID':
                cur['recurrenceId'], _ = ics_time(value, params, local)
        except (ValueError, IndexError):
            continue
    return name, events


def _same(a, b):
    """Compare two event times (all-day naive, or aware)."""
    if (a.tzinfo is None) != (b.tzinfo is None):
        return a.replace(tzinfo=None) == b.replace(tzinfo=None)
    return a == b


def _nth_weekdays(year, month, byday):
    """BYDAY like ['1MO', '-1FR', 'TU'] within a month -> sorted day numbers."""
    import calendar
    last = calendar.monthrange(year, month)[1]
    out = set()
    for spec in byday:
        n, wd = (spec[:-2], spec[-2:])
        if wd not in DAYS:
            continue
        w = DAYS.index(wd)
        days = [d for d in range(1, last + 1) if dt.date(year, month, d).weekday() == w]
        if n in ('', '+'):
            out.update(days)
        else:
            k = int(n)
            if 1 <= abs(k) <= len(days):
                out.add(days[k - 1] if k > 0 else days[k])
    return sorted(out)


def expand(ev, win_start, win_end, cap=800):
    """Start times of an event (and its repeats) that could overlap [win_start, win_end)."""
    start = ev['start']
    rule = ev.get('rrule')
    starts = []
    if not rule:
        starts = [start]
    else:
        freq = rule.get('FREQ', '').upper()
        interval = max(1, int(rule.get('INTERVAL', '1') or 1))
        count = int(rule['COUNT']) if rule.get('COUNT', '').isdigit() else None
        until = None
        if rule.get('UNTIL'):
            try:
                until, _ = ics_time(rule['UNTIL'], {}, start.tzinfo or UTC)
                if start.tzinfo is None:
                    until = until.replace(tzinfo=None)
                elif until.tzinfo is None:
                    until = until.replace(tzinfo=start.tzinfo)
            except (ValueError, IndexError):
                until = None
        byday = [d.strip().upper() for d in rule.get('BYDAY', '').split(',') if d.strip()]
        bymonthday = [int(x) for x in rule.get('BYMONTHDAY', '').split(',') if x.strip().lstrip('-').isdigit()]
        bymonth = [int(x) for x in rule.get('BYMONTH', '').split(',') if x.strip().isdigit()]
        bysetpos = [int(x) for x in rule.get('BYSETPOS', '').split(',') if x.strip().lstrip('-').isdigit()]
        n_made = 0
        # local wall-clock arithmetic: repeat in the event's own zone, so 9:00 stays 9:00 across DST
        tz = start.tzinfo
        base = start.replace(tzinfo=None)
        hard_end = win_end.replace(tzinfo=None) if win_end.tzinfo is None else win_end.astimezone(tz).replace(tzinfo=None) if tz else win_end.replace(tzinfo=None)

        def emit(d):
            nonlocal n_made
            if d < base:
                return True
            if until is not None and (d.replace(tzinfo=tz) if tz else d) > until:
                return False
            if count is not None and n_made >= count:
                return False
            n_made += 1
            starts.append(d.replace(tzinfo=tz) if tz else d)
            return len(starts) < cap

        import calendar
        period = 0
        while True:
            if freq == 'DAILY':
                d = base + dt.timedelta(days=period * interval)
                if d > hard_end:
                    break
                cands = [d] if (not bymonth or d.month in bymonth) and (not byday or DAYS[d.weekday()] in [b[-2:] for b in byday]) else []
            elif freq == 'WEEKLY':
                wk0 = base - dt.timedelta(days=base.weekday())   # Monday of the first week (WKST=MO)
                wk = wk0 + dt.timedelta(weeks=period * interval)
                if wk > hard_end:
                    break
                days = [DAYS.index(b[-2:]) for b in byday if b[-2:] in DAYS] or [base.weekday()]
                cands = sorted(wk + dt.timedelta(days=w) for w in set(days))
                cands = [c.replace(hour=base.hour, minute=base.minute, second=base.second) for c in cands]
            elif freq == 'MONTHLY':
                m = base.month - 1 + period * interval
                y, mo = base.year + m // 12, m % 12 + 1
                if dt.datetime(y, mo, 1) > hard_end:
                    break
                last = calendar.monthrange(y, mo)[1]
                if bymonth and mo not in bymonth:
                    cands = []
                elif byday:
                    ds = _nth_weekdays(y, mo, byday)
                    if bymonthday:
                        ds = [d for d in ds if d in [x if x > 0 else last + 1 + x for x in bymonthday]]
                    if bysetpos:
                        ds = [ds[p - 1 if p > 0 else p] for p in bysetpos if 1 <= abs(p) <= len(ds)]
                    cands = [base.replace(year=y, month=mo, day=d) for d in sorted(set(ds))]
                else:
                    md = bymonthday or [base.day]
                    ds = sorted(set(x if x > 0 else last + 1 + x for x in md))
                    cands = [base.replace(year=y, month=mo, day=d) for d in ds if 1 <= d <= last]
            elif freq == 'YEARLY':
                y = base.year + period * interval
                if dt.datetime(y, 1, 1) > hard_end:
                    break
                months = bymonth or [base.month]
                cands = []
                for mo in months:
                    last = calendar.monthrange(y, mo)[1]
                    if byday:
                        ds = _nth_weekdays(y, mo, byday)
                    else:
                        ds = [x if x > 0 else last + 1 + x for x in (bymonthday or [base.day])]
                    cands += [base.replace(year=y, month=mo, day=d) for d in ds if 1 <= d <= last]
                cands.sort()
            else:   # HOURLY/MINUTELY and the like: just the first one
                cands = [base] if period == 0 else []
                if period > 0:
                    break
            stop = False
            for c in cands:
                if not emit(c):
                    stop = True
                    break
            if stop:
                break
            period += 1
            if period > 5000:
                break
    starts += ev.get('rdates', [])
    ex = ev.get('exdates', [])
    return [s for s in starts if not any(_same(s, e) for e in ex)]


def events_in(parsed, win_start, win_end, local):
    """Turn parsed VEVENTs into the dashboard's event shape for [win_start, win_end) (aware datetimes)."""
    by_uid = {}
    overrides = []
    for ev in parsed:
        (overrides if 'recurrenceId' in ev else by_uid.setdefault(ev.get('uid', id(ev)), [])).append(ev)
    moved = {}
    for o in overrides:
        moved.setdefault(o.get('uid'), []).append(o)
    out = []

    def add(ev, s):
        if ev.get('status') == 'CANCELLED':
            return
        all_day = ev.get('allDay', False)
        if 'end' in ev:
            length = ev['end'] - ev['start']
        elif 'duration' in ev:
            length = ev['duration']
        else:
            length = dt.timedelta(days=1) if all_day else dt.timedelta(0)
        e = s + length
        if all_day:
            a = dt.datetime(s.year, s.month, s.day, tzinfo=local); b = dt.datetime(e.year, e.month, e.day, tzinfo=local)
            if b <= win_start or a >= win_end:
                return
            start_s, end_s = s.strftime('%Y-%m-%d'), (e if e > s else s + dt.timedelta(days=1)).strftime('%Y-%m-%d')
        else:
            if (e if e > s else s + dt.timedelta(minutes=1)) <= win_start or s >= win_end:
                return
            start_s, end_s = s.astimezone(UTC).strftime('%Y-%m-%dT%H:%M:%SZ'), e.astimezone(UTC).strftime('%Y-%m-%dT%H:%M:%SZ')
        out.append({'title': ev.get('title') or '(No title)', 'allDay': all_day, 'start': start_s, 'end': end_s,
                    'location': ev.get('location', ''), 'notes': ev.get('notes', ''), 'recurring': bool(ev.get('rrule')),
                    'uid': (ev.get('uid') or '') + '@' + start_s})

    for uid, evs in by_uid.items():
        for ev in evs:
            ovs = moved.get(ev.get('uid'), [])
            for s in expand(ev, win_start, win_end):
                ov = next((o for o in ovs if _same(o['recurrenceId'], s)), None)
                if ov is None:
                    add(ev, s)
            for o in ovs:   # a moved or edited single occurrence
                add({**ev, **o, 'rrule': None}, o['start'])
    out.sort(key=lambda x: x['start'])
    return out[:600]


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = 'MutinyHost/' + VERSION

    def log_message(self, *a):
        pass

    def send(self, code, body, ctype='application/json'):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)

    def local_only(self):
        if self.client_address[0] not in ('127.0.0.1', '::1'):
            self.send(403, {'error': 'this Pi only'})
            return False
        return True

    def body(self, limit=10_000):
        n = min(int(self.headers.get('Content-Length') or 0), limit)
        try:
            return json.loads(self.rfile.read(n) or b'{}')
        except Exception:
            return {}

    def do_GET(self):
        if not self.local_only():
            return
        path = self.path.split('?')[0]
        if path in ('/', '/index.html'):
            try:
                return self.send(200, open(CURRENT, 'rb').read(), 'text/html; charset=utf-8')
            except FileNotFoundError:
                return self.send(503, b'<h1>Mutiny OS is not installed yet</h1>', 'text/html')
        if path == '/api/status':
            return self.send(200, {'update': {
                'shell': f'Mutiny host {VERSION} (Raspberry Pi)', 'source': MANIFEST_URL, 'lastCheck': state['lastCheck'],
                'latest': state['latest'], 'ready': state['ready'], 'notes': state['notes'], 'error': state['error'],
                'checking': state['checking'], 'rolledBack': state['rolledBack'], 'current': version_of(CURRENT)},
                'wifi': wifi_status(), 'debug': os.path.exists(DEBUG_FLAG), 'calendarLinks': True, 'pair': pair_status(), 'timezone': current_tz(), 'kit17': True, 'kit18': True, 'google': g_status()})
        if path == '/api/wifi/scan':
            return self.send(200, wifi_scan())
        if path == '/api/recipes/viewer':
            return self.send(200, {'port': VIEW_PORT})
        if path == '/api/music':
            return self.send(200, music_status())
        if path == '/api/thermostats':
            return self.send(200, thermo_list())
        if path == '/api/logo-box':
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            return self.send(200, logo_box((q.get('url') or [''])[0]))
        if path in ('/api/station', '/api/station/find'):
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            brand = (q.get('brand') or [''])[0]
            if path == '/api/station/find':
                return self.send(200, station_find(brand))
            return self.send(200, station_read(brand, (q.get('host') or [''])[0]))
        if path == '/api/music/art':
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            data, ctype = music_art((q.get('k') or [''])[0])
            return self.send(200, data, ctype) if data else self.send(404, {'error': 'no cover'})
        if path == '/oauth/callback':
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            if (q.get('error') or [''])[0]:
                r = {'ok': False, 'error': 'The sign-in was cancelled.'}
            else:
                r = g_finish((q.get('code') or [''])[0], (q.get('state') or [''])[0])
            g_note['error'] = '' if r.get('ok') else r.get('error', '')
            self.send_response(302)
            self.send_header('Location', '/?google=' + ('signedin' if r.get('ok') else 'error'))
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        if path == '/api/google':
            return self.send(200, g_status())
        if path in ('/api/google/calendars', '/api/google/events'):
            try:
                if path == '/api/google/calendars':
                    return self.send(200, g_calendars())
                q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                try:
                    frm = dt.datetime.fromisoformat(q['from'][0].replace('Z', '+00:00'))
                    to = dt.datetime.fromisoformat(q['to'][0].replace('Z', '+00:00'))
                    if not (dt.timedelta(0) < to - frm <= dt.timedelta(days=62)):
                        raise ValueError
                except (KeyError, ValueError, IndexError):
                    return self.send(400, {'error': 'bad date range'})
                return self.send(200, g_events((q.get('ids') or [''])[0].split(','), frm, to))
            except PermissionError as e:
                return self.send(401, {'ok': False, 'error': str(e), 'signedOut': True})
            except Exception as e:
                return self.send(502, {'ok': False, 'error': str(e)[:200]})
        if path == '/api/todo':
            return self.send(200, todo_read())
        if path == '/api/pair/connect':
            text, pair['connect'] = pair.get('connect', ''), ''
            return self.send(200, {'text': text})
        if path == '/api/calendars':
            with cal_lock:
                return self.send(200, {'calendars': [cal_meta(c) for c in cals]})
        if path == '/api/calendar/events':
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            try:
                frm = dt.datetime.fromisoformat(q['from'][0].replace('Z', '+00:00'))
                to = dt.datetime.fromisoformat(q['to'][0].replace('Z', '+00:00'))
                if not (dt.timedelta(0) < to - frm <= dt.timedelta(days=62)):
                    raise ValueError
            except (KeyError, ValueError, IndexError):
                return self.send(400, {'error': 'bad date range'})
            return self.send(200, cal_events(frm, to))
        self.send(404, {'error': 'not found'})

    def do_POST(self):
        if not self.local_only():
            return
        path = self.path.split('?')[0]
        b = self.body(TODO_MAX_BYTES + 1000 if path == '/api/todo' else 10_000)
        # a page from elsewhere can't post here (the browser sends its Origin); only the dashboard itself can
        origin = self.headers.get('Origin')
        if origin and origin not in (f'http://127.0.0.1:{PORT}', f'http://localhost:{PORT}'):
            return self.send(403, {'error': 'not from the dashboard'})
        if path == '/api/check':
            threading.Thread(target=check_for_update, daemon=True).start()
            return self.send(200, {'ok': True})
        if path == '/api/apply':
            return self.send(200, {'ok': apply_update()})
        if path == '/api/ready':
            t = state.get('trial')
            if t and int(b.get('version') or 0) == t['version']:
                state['trial'] = None
                save_state()
                log(f'v{t["version"]} started properly')
            return self.send(200, {'ok': True})
        if path == '/api/wifi/connect':
            return self.send(200, wifi_connect(str(b.get('ssid', '')), str(b.get('password', ''))))
        if path == '/api/debug':
            # switch debug mode on or off, then restart the browser in the new mode
            if b.get('on'):
                open(DEBUG_FLAG, 'w').close()
            else:
                try:
                    os.remove(DEBUG_FLAG)
                except FileNotFoundError:
                    pass
            log('debug mode ' + ('on' if b.get('on') else 'off'))
            self.send(200, {'ok': True, 'debug': os.path.exists(DEBUG_FLAG)})
            threading.Timer(0.8, restart_kiosk).start()
            return
        if path == '/api/calendars/add':
            return self.send(200, add_calendar(b.get('url', ''), b.get('name', ''), b.get('color', '')))
        if path == '/api/calendars/update':
            return self.send(200, update_calendar(str(b.get('id', '')), b.get('name'), b.get('color')))
        if path == '/api/calendars/remove':
            return self.send(200, remove_calendar(str(b.get('id', ''))))
        if path == '/api/calendars/erase':
            r = erase_calendars()
            if b.get('all'):            # "Erase everything": the Google sign-in and the To Do list go too
                g_erase()
                todo_erase()
            return self.send(200, r)
        if path == '/api/google/client':
            return self.send(200, g_set_client(b.get('clientId'), b.get('clientSecret')))
        if path == '/api/google/start':
            return self.send(200, g_start())
        if path == '/api/google/phone':
            r = g_start()
            if not r.get('ok'):
                return self.send(200, r)
            p = start_pair('google')
            return self.send(200, p if not p.get('ok') else {**p, 'signIn': r['url']})
        if path == '/api/google/writeto':
            try:
                return self.send(200, g_set_write(b.get('id')))
            except Exception as e:
                return self.send(200, {'ok': False, 'error': str(e)[:200]})
        if path == '/api/google/event':
            try:
                return self.send(200, g_change(str(b.get('op', '')), b.get('event'), b.get('changes')))
            except PermissionError as e:
                return self.send(200, {'ok': False, 'error': str(e), 'signedOut': True})
            except Exception as e:
                return self.send(200, {'ok': False, 'error': str(e)[:200]})
        if path == '/api/google/signout':
            return self.send(200, g_signout())
        if path == '/api/todo':
            return self.send(200, todo_write(b.get('todo')))
        if path == '/api/timezone':
            return self.send(200, set_timezone(b.get('tz', '')))
        if path == '/api/pair/start':
            return self.send(200, start_pair(str(b.get('purpose') or 'calendar')))
        if path == '/api/pair/stop':
            return self.send(200, stop_pair())
        if path == '/api/thermostats/set':
            return self.send(200, thermo_set(b.get('id'), str(b.get('field', '')), b.get('value')))
        if path == '/api/thermostats/pair':
            return self.send(200, thermo_pair(b.get('code', ''), b.get('name', '')))
        if path == '/api/thermostats/rename':
            return self.send(200, thermo_rename(b.get('id'), b.get('name')))
        if path == '/api/thermostats/remove':
            return self.send(200, thermo_remove(b.get('id')))
        if path == '/api/music/control':
            return self.send(200, music_control(str(b.get('action', ''))))
        if path == '/api/music/volume':
            return self.send(200, music_set_volume(b.get('value')))
        if path == '/api/music/pair':
            return self.send(200, music_pair(bool(b.get('on'))))
        if path == '/api/music/forget':
            return self.send(200, music_forget(b.get('mac')))
        if path == '/api/music/airplay':
            return self.send(200, music_airplay(bool(b.get('on'))))
        if path == '/api/music/test':
            return self.send(200, music_test())
        if path == '/api/music/settings':
            return self.send(200, music_settings(b))
        if path == '/api/exit':
            self.send(200, {'ok': True})
            threading.Timer(0.5, exit_kiosk).start()
            return
        self.send(404, {'error': 'not found'})


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


# ---- calendar links: stored on this Pi only (never in the GitHub repo), read here every 5 minutes ----
import secrets, socket
CALS_FILE = os.path.join(HOME, 'calendars.json')
PAIR_PORT = int(os.environ.get('MUTINY_PAIR_PORT', '8738'))
ALLOW_HTTP = os.environ.get('MUTINY_ALLOW_HTTP') == '1'   # tests only: real calendar links are https
COLORS = [('blue', '#60a5fa'), ('emerald', '#34d399'), ('amber', '#fbbf24'), ('purple', '#c084fc'), ('rose', '#fb7185'),
          ('sky', '#38bdf8'), ('cyan', '#22d3ee'), ('orange', '#fb923c'), ('lime', '#a3e635'), ('fuchsia', '#e879f9')]
CAL_FRESH = 5 * 60
VIDEO_LINK = re.compile(r'https?://[^\s<>"]*(meet\.google\.com|zoom\.us|teams\.microsoft\.com|teams\.live\.com|webex\.com)[^\s<>"]*', re.I)
cal_lock = threading.Lock()
cals = []        # [{id, url, name, color, kind, added}]
cal_cache = {}   # id -> {at, name, parsed, error}


def local_zone():
    name = os.environ.get('TZ', '')
    if not name:
        try:
            p = os.path.realpath('/etc/localtime')
            name = p.split('zoneinfo/', 1)[1] if 'zoneinfo/' in p else ''
        except OSError:
            name = ''
    if name and ZoneInfo:
        try:
            return ZoneInfo(name)
        except Exception:
            pass
    return dt.datetime.now().astimezone().tzinfo


def load_cals():
    global cals
    try:
        cals = json.load(open(CALS_FILE))
    except Exception:
        cals = []


def save_cals():
    tmp = CALS_FILE + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(cals, f, indent=1)
    os.chmod(tmp, 0o600)   # the links are secret: only this Pi user can read them
    os.replace(tmp, CALS_FILE)


def kind_of(url):
    h = urllib.parse.urlparse(url).hostname or ''
    if h.endswith('google.com'): return 'Google'
    if h.endswith('icloud.com'): return 'iCloud'
    if 'outlook' in h or h.endswith('office365.com') or h.endswith('live.com'): return 'Outlook'
    return 'Link'


def normal_url(u):
    u = str(u or '').strip().strip('<>"\'')
    if u.lower().startswith('webcal://'):
        u = 'https://' + u[9:]
    ok = u.lower().startswith('https://') or (ALLOW_HTTP and u.lower().startswith('http://'))
    if not ok or len(u) > 2000 or not urllib.parse.urlparse(u).hostname:
        raise ValueError('That doesn’t look like a calendar link. It should start with https:// (or webcal://) and usually ends in .ics.')
    return u


def fetch_ics(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'MutinyHost/' + VERSION, 'Accept': 'text/calendar, */*'})
    host = urllib.parse.urlparse(url).hostname
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            data = r.read(8_000_001)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise ValueError('Can’t read this link: the calendar may have been deleted, or its secret address reset. Copy the link again and paste it.')
        if e.code in (401, 403):
            raise ValueError('This link is private, or sharing is switched off for this calendar (on work or school accounts, by the admin).')
        raise ValueError(f'{host} answered with an error ({e.code}). Try again in a few minutes.')
    except (urllib.error.URLError, socket.timeout, OSError):
        raise ValueError(f'Couldn’t reach {host}. Check the Wi-Fi, then try again.')
    if len(data) > 8_000_000:
        raise ValueError('That calendar is too big to show (over 8 MB).')
    text = data.decode('utf-8', 'replace')
    if 'BEGIN:VCALENDAR' not in text[:2000].upper():
        raise ValueError('That link opened a web page, not a calendar file. For Google, copy the “Secret address in iCal format”.')
    return text


def cal_load(c, force=False):
    cc = cal_cache.get(c['id'])
    if cc and not force and time.time() - cc['at'] < CAL_FRESH:
        return cc
    try:
        name, parsed = parse_ics(fetch_ics(c['url']), local_zone())
        cc = {'at': time.time(), 'name': name, 'parsed': parsed, 'error': ''}
    except Exception as e:
        cc = {**(cc or {'parsed': [], 'name': ''}), 'at': time.time(), 'error': str(e)}
    cal_cache[c['id']] = cc
    return cc


def cal_meta(c):
    cc = cal_cache.get(c['id']) or {}
    return {'id': c['id'], 'name': c['name'], 'color': c['color'], 'kind': c.get('kind') or kind_of(c['url']),
            'updated': cc.get('at'), 'error': cc.get('error', ''), 'count': cc.get('count')}


def cal_events(frm, to):
    with cal_lock:
        todo = list(cals)
    threads = [threading.Thread(target=cal_load, args=(c,)) for c in todo]
    [t.start() for t in threads]
    [t.join(40) for t in threads]
    local = local_zone()
    events = []
    for c in todo:
        cc = cal_cache.get(c['id']) or {}
        evs = events_in(cc.get('parsed') or [], frm, to, local)
        cc['count'] = len(evs)
        for e in evs:
            m = VIDEO_LINK.search(e.get('location', '')) or VIDEO_LINK.search(e.get('notes', ''))
            events.append({**e, 'calId': c['id'], 'video': m.group(0) if m else ''})
    return {'calendars': [cal_meta(c) for c in todo], 'events': events, 'fetchedAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}


def add_calendar(url, name='', color=''):
    try:
        url = normal_url(url)
    except ValueError as e:
        return {'ok': False, 'error': str(e)}
    with cal_lock:
        same = next((c for c in cals if c['url'] == url), None)
    if same:
        return {'ok': True, 'calendar': cal_meta(same), 'already': True}
    cid = hashlib.sha1(url.encode()).hexdigest()[:10]
    probe = {'id': cid, 'url': url}
    cc = cal_load(probe, force=True)
    if cc['error']:
        cal_cache.pop(cid, None)
        return {'ok': False, 'error': cc['error']}
    with cal_lock:
        used = {c['color'] for c in cals}
        if color not in dict(COLORS):
            color = next((k for k, _ in COLORS if k not in used), 'blue')
        kind = kind_of(url)
        c = {'id': cid, 'url': url, 'name': (str(name).strip() or cc['name'] or f'{kind} calendar')[:40], 'color': color, 'kind': kind, 'added': time.time()}
        cals.append(c)
        save_cals()
    now = dt.datetime.now(UTC)
    cc['count'] = len(events_in(cc['parsed'], now, now + dt.timedelta(days=30), local_zone()))
    log(f'calendar added: {c["name"]} ({kind})')
    return {'ok': True, 'calendar': cal_meta(c)}


def update_calendar(cid, name=None, color=None):
    with cal_lock:
        c = next((c for c in cals if c['id'] == cid), None)
        if not c:
            return {'ok': False, 'error': 'not found'}
        if name is not None and str(name).strip():
            c['name'] = str(name).strip()[:40]
        if color in dict(COLORS):
            c['color'] = color
        save_cals()
        return {'ok': True, 'calendar': cal_meta(c)}


# ---- The time zone (kit 1.7): the dashboard works it out from the home address; the Pi's own clock is switched to it ----
ZONEINFO = '/usr/share/zoneinfo'


def current_tz():
    try:
        r = subprocess.run(['timedatectl', 'show', '-p', 'Timezone', '--value'], capture_output=True, text=True, timeout=10)
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    except Exception:
        pass
    try:
        with open('/etc/timezone') as f:
            return f.read().strip()
    except Exception:
        return ''


def set_timezone(tz):
    """Switch the Pi to a time zone (a name like Pacific/Honolulu, checked against the system's own list). The installer
    allows exactly this one command without a password (/etc/sudoers.d/mutiny-timezone). The kiosk browser restarts so
    every clock on screen follows."""
    tz = str(tz or '').strip()
    if not re.fullmatch(r'[A-Za-z]+(?:/[A-Za-z0-9_+\-]+){0,2}', tz) or not os.path.isfile(os.path.join(ZONEINFO, tz)):
        return {'ok': False, 'error': 'unknown time zone'}
    if current_tz() == tz:
        return {'ok': True, 'changed': False, 'tz': tz}
    try:
        r = subprocess.run(['sudo', '-n', '/usr/bin/timedatectl', 'set-timezone', tz], capture_output=True, text=True, timeout=20)
    except Exception as e:
        return {'ok': False, 'error': str(e)[:200]}
    if r.returncode != 0:
        return {'ok': False, 'error': (r.stderr or r.stdout or 'could not change the time zone').strip()[:200]}
    threading.Timer(1.5, restart_kiosk).start()
    return {'ok': True, 'changed': True, 'tz': tz}


# ---- Erase everything (kit 1.7): this screen's calendar links go; Wi-Fi, Bluetooth and thermostat pairings stay ----
def erase_calendars():
    with cal_lock:
        n = len(cals)
        cals[:] = []
        save_cals()
    cal_cache.clear()
    return {'ok': True, 'removed': n}


def remove_calendar(cid):
    with cal_lock:
        before = len(cals)
        cals[:] = [c for c in cals if c['id'] != cid]
        save_cals()
    cal_cache.pop(cid, None)
    return {'ok': len(cals) < before}


# ---- "Add from your phone": a page on your Wi-Fi, only while the QR code is up, with a one-time code ----
pair = {'active': False, 'code': '', 'expires': 0, 'tries': 0, 'added': [], 'server': None, 'url': '', 'purpose': 'calendar', 'signIn': '', 'connect': '', 'google': ''}
PAIR_PATHS = {'calendar': '/add', 'connect': '/connect', 'google': '/google'}
PAIR_SECONDS = 600


def lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('10.255.255.255', 1))   # no packet is sent: this only picks the interface
        return s.getsockname()[0]
    except OSError:
        return ''
    finally:
        s.close()


def start_pair(purpose='calendar'):
    purpose = purpose if purpose in PAIR_PATHS else 'calendar'
    if pair['active'] and time.time() < pair['expires']:
        pair['expires'] = time.time() + PAIR_SECONDS
        if pair['purpose'] != purpose:
            ip = pair['url'].split('//')[1].split(':')[0]
            pair.update(purpose=purpose, url=f'http://{ip}:{PAIR_PORT}{PAIR_PATHS[purpose]}?code={pair["code"]}')
        if purpose == 'google':
            pair['signIn'] = g_start().get('url', '')
        return {'ok': True, 'url': pair['url'], 'code': pair['code'], 'expires': pair['expires']}
    ip = lan_ip()
    if not ip or ip.startswith('127.'):
        return {'ok': False, 'error': 'The Pi isn’t on a Wi-Fi network, so a phone can’t reach it. Use “Paste a link here” instead.'}
    srv = None
    for _ in range(12):            # a page that just closed can take a moment to let go of its port
        try:
            srv = Server(('0.0.0.0', PAIR_PORT), PairHandler)
            break
        except OSError as e:
            err = e
            time.sleep(0.25)
    if not srv:
        return {'ok': False, 'error': f'Couldn’t open the phone page ({err}).'}
    code = f'{secrets.randbelow(1_000_000):06d}'
    pair.update(active=True, code=code, expires=time.time() + PAIR_SECONDS, tries=0, added=[], server=srv, purpose=purpose, google='', connect='',
                signIn=g_start().get('url', '') if purpose == 'google' else '', url=f'http://{ip}:{PAIR_PORT}{PAIR_PATHS[purpose]}?code={code}')
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    threading.Thread(target=_pair_timeout, args=(srv,), daemon=True).start()
    log('phone page open on your Wi-Fi for 10 minutes')
    return {'ok': True, 'url': pair['url'], 'code': code, 'expires': pair['expires']}


def _pair_timeout(srv):
    while pair['server'] is srv and time.time() < pair['expires']:
        time.sleep(2)
    if pair['server'] is srv:
        stop_pair()


def stop_pair():
    srv = pair['server']
    pair.update(active=False, code='', server=None, url='')
    if srv:
        threading.Thread(target=lambda: (srv.shutdown(), srv.server_close()), daemon=True).start()
        log('phone page closed')
    return {'ok': True}


def pair_status():
    return {'active': pair['active'], 'expires': pair['expires'], 'added': pair['added'], 'purpose': pair['purpose'],
            'connect': bool(pair.get('connect')), 'google': pair.get('google', '')}


PHONE_PAGE = r'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Add a calendar · Mutiny OS</title><meta name="robots" content="noindex">
<style>
*{box-sizing:border-box}body{margin:0;background:#f3f1ec;color:#1c1917;font:16px/1.4 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,system-ui,sans-serif}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}.k{font-size:11px;font-weight:800;letter-spacing:.14em;color:#57534e}
header{padding:22px 22px 10px;display:flex;gap:10px;align-items:center}header i{width:6px;height:40px;border-radius:4px;background:#ea580c}
h1{margin:0;font-size:26px;font-weight:900;letter-spacing:-.02em;line-height:1.1}
.card{margin:10px 22px 0;padding:18px;border-radius:20px;background:#fff}
textarea,input{width:100%;border-radius:12px;border:2px solid #d6d3d1;margin-top:8px;font:inherit}
textarea{height:96px;padding:10px 12px;font-family:ui-monospace,Menlo,monospace;font-size:13px;resize:none}textarea:focus,input:focus{outline:none;border-color:#ea580c}
input{height:50px;padding:0 12px;font-size:17px;font-weight:700}
.sw{display:flex;gap:10px;flex-wrap:wrap;margin-top:10px}.sw b{width:38px;height:38px;border-radius:99px;cursor:pointer}.sw b.on{box-shadow:0 0 0 3px #fff,0 0 0 5px #1c1917}
button{margin-top:22px;height:56px;width:100%;border-radius:14px;background:#ea580c;color:#fff;border:0;font-size:18px;font-weight:900}
button:disabled{opacity:.55}.msg{font-size:14px;font-weight:700;margin-top:10px;min-height:20px}.err{color:#e11d48}.ok{color:#15803d}
.help{margin:14px 22px;padding:16px 18px;border-radius:16px;background:#e7e5e4;font-size:14px;color:#44403c}.help b{color:#1c1917}
.done{text-align:center;padding:26px 20px}.tick{width:64px;height:64px;border-radius:99px;background:rgba(22,163,74,.14);color:#15803d;font-size:34px;font-weight:900;display:flex;align-items:center;justify-content:center;margin:0 auto}
.btn2{background:#fff;color:#1c1917;border:2px solid #d6d3d1;font-size:16px;height:52px}
footer{text-align:center;font-size:11px;letter-spacing:.12em;color:#78716c;padding:6px 0 26px}
</style></head><body>
<header><i></i><div><div class="k mono">MUTINY OS</div><h1>Add a calendar</h1></div></header>
<div id="form"><div class="card">
<div class="k mono">CALENDAR LINK</div><textarea id="url" placeholder="Paste the calendar’s private link (https://… or webcal://…)" autocapitalize="off" autocorrect="off" spellcheck="false"></textarea>
<div class="k mono" style="margin-top:16px">NAME (OPTIONAL)</div><input id="name" maxlength="40" placeholder="e.g. Family">
<div class="k mono" style="margin-top:16px">COLOUR</div><div class="sw" id="sw"></div>
<button id="go">Add to Mutiny</button><div class="msg" id="msg"></div></div>
<div class="help"><div style="font-weight:800;color:#1c1917;margin-bottom:4px">Where do I find the link?</div>
<b>Google:</b> on a computer, calendar.google.com → ⋮ next to the calendar → Settings and sharing → Integrate calendar → “Secret address in iCal format”.<br>
<b>iCloud:</b> Calendar app → Calendars → ⓘ next to the calendar → Public Calendar → Share Link.<br>
<b>Outlook:</b> outlook.com → Settings → Calendar → Shared calendars → Publish a calendar → copy the ICS link.<br>
Keep these links private: anyone with one can read that calendar.</div></div>
<div id="done" class="card done" style="display:none"><div class="tick">✓</div><div id="dt" style="font-size:22px;font-weight:900;margin-top:14px"></div>
<div style="font-size:15px;color:#57534e;margin-top:6px">It’s on the 7-day and 30-day screens now.</div><button class="btn2" onclick="again()">Add another calendar</button></div>
<footer class="mono">HOME WI-FI ONLY • CODE __CODE__</footer>
<script>
const COLORS=__COLORS__;let pick=COLORS[1][0];const code=new URLSearchParams(location.search).get('code')||'';
const sw=document.getElementById('sw');COLORS.forEach(([k,h])=>{const b=document.createElement('b');b.style.background=h;b.onclick=()=>{pick=k;[...sw.children].forEach(x=>x.classList.toggle('on',x===b))};if(k===pick)b.classList.add('on');sw.appendChild(b)});
const msg=(t,c)=>{const m=document.getElementById('msg');m.textContent=t;m.className='msg '+(c||'')};
document.getElementById('go').onclick=async()=>{const url=document.getElementById('url').value.trim();if(!url)return msg('Paste the link first.','err');
 const b=document.getElementById('go');b.disabled=true;msg('Checking the link…');
 try{const r=await fetch('/add',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code,url,name:document.getElementById('name').value,color:pick})});
  const j=await r.json();if(!j.ok)throw new Error(j.error||'Something went wrong');
  document.getElementById('dt').textContent='“'+j.calendar.name+'” is on Mutiny';document.getElementById('form').style.display='none';document.getElementById('done').style.display='block';}
 catch(e){msg(e.message==='Failed to fetch'?'Mutiny isn’t answering. Is the QR code still on its screen?':e.message,'err')}b.disabled=false};
function again(){document.getElementById('url').value='';document.getElementById('name').value='';msg('');document.getElementById('form').style.display='block';document.getElementById('done').style.display='none'}
</script></body></html>'''


def html_attr(v):
    return str(v or '').replace('&', '&amp;').replace('"', '&quot;').replace('<', '&lt;').replace('>', '&gt;')


PHONE_STYLE = PHONE_PAGE[PHONE_PAGE.index('<style>'):PHONE_PAGE.index('</style>') + 8]
CONNECT_PAGE = r'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Connect this screen · Mutiny OS</title><meta name="robots" content="noindex">__STYLE__</head><body>
<header><i></i><div><div class="k mono">MUTINY OS</div><h1>Connect this screen</h1></div></header>
<div id="form"><div class="card"><div class="k mono">SETUP TEXT</div>
<textarea id="t" placeholder="Paste the setup text from the person who set up this screen (it starts with MUTINY1)" autocapitalize="off" autocorrect="off" spellcheck="false"></textarea>
<button id="go">Connect</button><div class="msg" id="msg"></div></div>
<div class="help">The setup text is in <b>Settings → Screens</b> on the screen that set this one up: scan its QR code with your phone’s camera and copy the text.</div></div>
<div id="done" class="card done" style="display:none"><div class="tick">✓</div><div style="font-size:22px;font-weight:900;margin-top:14px">Sent to the screen</div>
<div style="font-size:15px;color:#57534e;margin-top:6px">Look at the screen to finish.</div></div>
<footer class="mono">HOME WI-FI ONLY • CODE __CODE__</footer>
<script>const code=new URLSearchParams(location.search).get('code')||'';const msg=(t,c)=>{const m=document.getElementById('msg');m.textContent=t;m.className='msg '+(c||'')};
document.getElementById('go').onclick=async()=>{const text=document.getElementById('t').value.trim();if(!text)return msg('Paste the setup text first.','err');
 try{const r=await fetch('/connect',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code,text})});const j=await r.json();if(!j.ok)throw new Error(j.error||'Something went wrong');
 document.getElementById('form').style.display='none';document.getElementById('done').style.display='block';}catch(e){msg(e.message==='Failed to fetch'?'Mutiny isn’t answering. Is the QR code still on its screen?':e.message,'err')}};
</script></body></html>'''
GOOGLE_PAGE = r'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in to Google · Mutiny OS</title><meta name="robots" content="noindex">__STYLE__</head><body>
<header><i></i><div><div class="k mono">MUTINY OS</div><h1>Sign in to Google</h1></div></header>
<div id="form"><div class="card"><div class="k mono">1 · SIGN IN</div>
<a href="__SIGNIN__" target="_blank" rel="noopener"><button type="button">Sign in with Google</button></a>
<div class="help" style="margin:14px 0 0">Google will say <b>“Google hasn’t verified this app.”</b> That’s expected: Google hasn’t reviewed Mutiny yet, and that review is coming. Tap <b>Advanced</b>, then <b>Go to Mutiny Tablet OS</b>, and allow calendar access.</div></div>
<div class="card"><div class="k mono">2 · PASTE THE ADDRESS</div>
<div style="font-size:14px;color:#44403c;margin-top:6px">At the end, the page won’t load. That’s expected. Copy that page’s whole address (tap the address bar, then Copy), come back to this tab and paste it here.</div>
<textarea id="t" placeholder="http://127.0.0.1:8737/oauth/callback?…" autocapitalize="off" autocorrect="off" spellcheck="false"></textarea>
<button id="go">Finish signing in</button><div class="msg" id="msg"></div></div></div>
<div id="done" class="card done" style="display:none"><div class="tick">✓</div><div style="font-size:22px;font-weight:900;margin-top:14px">Signed in</div>
<div style="font-size:15px;color:#57534e;margin-top:6px">The screen shows your calendars now.</div></div>
<footer class="mono">HOME WI-FI ONLY • CODE __CODE__</footer>
<script>const code=new URLSearchParams(location.search).get('code')||'';const msg=(t,c)=>{const m=document.getElementById('msg');m.textContent=t;m.className='msg '+(c||'')};
document.getElementById('go').onclick=async()=>{const url=document.getElementById('t').value.trim();if(!url)return msg('Paste the address first.','err');msg('Finishing…');
 try{const r=await fetch('/google',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code,url})});const j=await r.json();if(!j.ok)throw new Error(j.error||'Something went wrong');
 document.getElementById('form').style.display='none';document.getElementById('done').style.display='block';}catch(e){msg(e.message==='Failed to fetch'?'Mutiny isn’t answering. Is the QR code still on its screen?':e.message,'err')}};
</script></body></html>'''
CONNECT_TEXT = re.compile(r'MUTINY1\s+(https://script\.google\.com/macros/s/[\w-]{10,120}/exec)\s+([A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4})(?:\s+(\S+@\S+\.\S+))?\s*')


class PairHandler(http.server.BaseHTTPRequestHandler):
    """Answers on your Wi-Fi only while the QR code is up. It can only add a calendar link: it lists nothing, shows nothing back."""
    server_version = 'MutinyHost'

    def log_message(self, *a):
        pass

    def send(self, code, body, ctype='application/json'):
        Handler.send(self, code, body, ctype)

    def do_GET(self):
        if not pair['active'] or time.time() > pair['expires']:
            return self.send(410, b'<h1>This page has closed.</h1><p>Tap \xe2\x80\x9cAdd from your phone\xe2\x80\x9d on Mutiny again.</p>', 'text/html; charset=utf-8')
        where, shown = self.path.split('?')[0], pair['code'][:3] + ' ' + pair['code'][3:]
        if where in ('/', PAIR_PATHS[pair['purpose']]):
            if pair['purpose'] == 'connect':
                page = CONNECT_PAGE.replace('__STYLE__', PHONE_STYLE).replace('__CODE__', shown)
            elif pair['purpose'] == 'google':
                page = GOOGLE_PAGE.replace('__STYLE__', PHONE_STYLE).replace('__SIGNIN__', html_attr(pair['signIn'])).replace('__CODE__', shown)
            else:
                page = PHONE_PAGE.replace('__COLORS__', json.dumps(COLORS)).replace('__CODE__', shown)
            return self.send(200, page.encode(), 'text/html; charset=utf-8')
        self.send(404, {'error': 'not found'})

    def do_POST(self):
        where = self.path.split('?')[0]
        if where != PAIR_PATHS[pair['purpose']]:
            return self.send(404, {'error': 'not found'})
        if not pair['active'] or time.time() > pair['expires']:
            return self.send(410, {'ok': False, 'error': 'This page has closed. Tap “Add from your phone” on Mutiny again.'})
        n = min(int(self.headers.get('Content-Length') or 0), 10_000)
        try:
            b = json.loads(self.rfile.read(n) or b'{}')
        except Exception:
            b = {}
        if not secrets.compare_digest(str(b.get('code', '')), pair['code']):
            pair['tries'] += 1
            if pair['tries'] >= 5:
                stop_pair()
                return self.send(403, {'ok': False, 'error': 'Too many wrong codes: the phone page has closed.'})
            return self.send(403, {'ok': False, 'error': 'Wrong code. Scan the QR code on Mutiny’s screen again.'})
        if pair['purpose'] == 'connect':
            m = CONNECT_TEXT.fullmatch(str(b.get('text', '')).strip())
            if not m:
                return self.send(400, {'ok': False, 'error': 'That isn’t a Mutiny setup text. Copy all of it: it starts with MUTINY1.'})
            pair['connect'] = m.group(0).strip()
            threading.Timer(1.0, stop_pair).start()
            return self.send(200, {'ok': True})
        if pair['purpose'] == 'google':
            r = g_paste(b.get('url', ''))
            pair['google'] = 'signedin' if r.get('ok') else ''
            if r.get('ok'):
                threading.Timer(1.0, stop_pair).start()
            return self.send(200 if r.get('ok') else 400, r)
        r = add_calendar(b.get('url', ''), b.get('name', ''), b.get('color', ''))
        if r.get('ok'):
            pair['added'].append(r['calendar']['name'])
            pair['expires'] = max(pair['expires'], time.time() + 120)   # time to add another
        return self.send(200 if r.get('ok') else 400, r)



def checker():
    time.sleep(45)   # let the network come up after boot
    while True:
        check_for_update()
        time.sleep(CHECK_EVERY)


# ---- music: phones play to this Pi as "Mutiny" over AirPlay (Shairport Sync) or Bluetooth (BlueZ + PipeWire) ----
# What is playing comes from D-Bus, read with the busctl command (part of systemd):
#   AirPlay   -> Shairport Sync's MPRIS interface on the session bus (org.mpris.MediaPlayer2.ShairportSync)
#   Bluetooth -> BlueZ's MediaPlayer1 objects on the system bus (the phone's track, play state and position)
# Volume and the speaker name come from PipeWire's wpctl. Pairing opens for 2 minutes with bt-agent (bluez-tools).
# Covers that Bluetooth doesn't send are looked up on MusicBrainz / Cover Art Archive (artist + album only), kept in ~/mutiny/covers.
MUSIC_FILE = os.path.join(HOME, 'music.json')
COVERS_DIR = os.path.join(HOME, 'covers')
COVER_INDEX = os.path.join(COVERS_DIR, 'index.json')
AIRPLAY_UNIT = 'mutiny-airplay.service'
SPS = 'org.mpris.MediaPlayer2.ShairportSync'
MPRIS_PATH = '/org/mpris/MediaPlayer2'
ART_DIRS = ('/tmp/shairport-sync/', '/tmp/shairport-sync-', COVERS_DIR + '/')   # the only places cover art is served from
MB_UA = f'MutinyOS/{VERSION} ( https://github.com/flashsnax00/tablet-os )'
PAIR_SECONDS_BT = 120
MAC_RE = re.compile(r'^[0-9A-F]{2}(:[0-9A-F]{2}){5}$')

music_cfg = {'coverLookup': True}
music_lock = threading.Lock()
pairing_bt = {'until': 0, 'proc': None}
art_keys = {}                  # short key -> file path, for /api/music/art?k=
cover_index = {}               # "artist|album" -> {'file': name or '', 'at': time}
cover_queue = []
cover_fail = {}               # "artist|album" -> time of a failed lookup (no retry for 10 minutes)
cover_wake = threading.Event()
last_bt = {'now': None}        # the last Bluetooth track seen, so a paused phone keeps its card
_mcache = {'at': 0, 'data': None}


def music_load():
    try:
        music_cfg.update(json.load(open(MUSIC_FILE)))
    except Exception:
        pass
    try:
        cover_index.update(json.load(open(COVER_INDEX)))
    except Exception:
        pass


def music_save():
    tmp = MUSIC_FILE + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(music_cfg, f)
    os.replace(tmp, MUSIC_FILE)


def sh(args, timeout=4):
    """Run a command; (exit code, stdout). Missing commands and timeouts come back as failures, never exceptions."""
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return 127, ''


def _bus(user):
    # tests point these at private buses; on the Pi they are the normal session (user) and system buses
    addr = os.environ.get('MUTINY_SESSION_BUS' if user else 'MUTINY_SYSTEM_BUS')
    return [f'--address={addr}'] if addr else (['--user'] if user else [])


def uv(x):
    """busctl --json values come wrapped as {"type": t, "data": d}; unwrap them all the way down."""
    if isinstance(x, dict):
        if set(x) == {'type', 'data'}:
            return uv(x['data'])
        return {k: uv(v) for k, v in x.items()}
    if isinstance(x, list):
        return [uv(v) for v in x]
    return x


def busctl(user, *args, timeout=3):
    code, out = sh(['busctl', *_bus(user), '--json=short', *args], timeout)
    if code != 0 or not out.strip():
        return None
    try:
        return uv(json.loads(out.splitlines()[0]))
    except ValueError:
        return None


def art_key(path):
    k = hashlib.sha1(path.encode()).hexdigest()[:16]
    if len(art_keys) > 300:
        art_keys.clear()
    art_keys[k] = path
    return f'/api/music/art?k={k}'


def airplay_installed():
    return bool(shutil.which('shairport-sync')) and os.path.exists(os.path.expanduser(f'~/.config/systemd/user/{AIRPLAY_UNIT}'))


def airplay_on():
    return sh(['systemctl', '--user', 'is-active', AIRPLAY_UNIT])[1].strip() == 'active'


_sps_v = {'v': None}
def airplay_controls():
    # pause / skip reach the phone only on classic AirPlay; a Shairport Sync built for AirPlay 2 can't send them back
    if _sps_v['v'] is None:
        _sps_v['v'] = sh(['shairport-sync', '-V'])[1]
    return 'AirPlay2' not in _sps_v['v']


def airplay_now():
    status = busctl(True, 'get-property', SPS, MPRIS_PATH, 'org.mpris.MediaPlayer2.Player', 'PlaybackStatus')
    if status not in ('Playing', 'Paused'):
        return None
    meta = busctl(True, 'get-property', SPS, MPRIS_PATH, 'org.mpris.MediaPlayer2.Player', 'Metadata') or {}
    pos = busctl(True, 'get-property', SPS, MPRIS_PATH, 'org.mpris.MediaPlayer2.Player', 'Position')
    artist = meta.get('xesam:artist')
    art = str(meta.get('mpris:artUrl') or '')
    path = urllib.parse.unquote(art[7:]) if art.startswith('file://') else ''
    now = {'source': 'airplay', 'device': '', 'title': str(meta.get('xesam:title') or ''),
           'artist': ', '.join(artist) if isinstance(artist, list) else str(artist or ''), 'album': str(meta.get('xesam:album') or ''),
           'durationMs': int(meta['mpris:length']) // 1000 if meta.get('mpris:length') else None,
           'positionMs': int(pos) // 1000 if isinstance(pos, (int, float)) and pos >= 0 else None,
           'status': 'playing' if status == 'Playing' else 'paused', 'controls': airplay_controls(), 'art': '', 'artSource': ''}
    if path and os.path.isfile(path) and path.startswith(ART_DIRS):
        now['art'], now['artSource'] = art_key(path), 'phone'
    if now['positionMs'] is None:
        now['durationMs'] = None    # without a position the progress bar would be wrong, so leave it off
    return now


def bt_objects():
    r = busctl(False, 'call', 'org.bluez', '/', 'org.freedesktop.DBus.ObjectManager', 'GetManagedObjects', timeout=4)
    return r[0] if isinstance(r, list) and r and isinstance(r[0], dict) else None


def bt_state(objs):
    """Adapter present?, paired phones, and the phone that's playing (or paused) with its player path."""
    if objs is None:
        return False, [], None
    adapter = any('org.bluez.Adapter1' in ifs for ifs in objs.values())
    paired, best = [], None
    for path, ifs in objs.items():
        d = ifs.get('org.bluez.Device1')
        if d and d.get('Paired'):
            paired.append({'mac': d.get('Address', ''), 'name': d.get('Alias') or d.get('Name') or d.get('Address', ''), 'connected': bool(d.get('Connected')), 'trusted': bool(d.get('Trusted'))})
        p = ifs.get('org.bluez.MediaPlayer1')
        if p and p.get('Status') in ('playing', 'paused'):
            dev = objs.get(p.get('Device') or path.rsplit('/', 1)[0], {}).get('org.bluez.Device1', {})
            t = p.get('Track') or {}
            now = {'source': 'bluetooth', 'device': dev.get('Alias') or dev.get('Name') or 'Phone', 'title': str(t.get('Title') or ''),
                   'artist': str(t.get('Artist') or ''), 'album': str(t.get('Album') or ''),
                   'durationMs': int(t['Duration']) if t.get('Duration') else None, 'positionMs': int(p['Position']) if p.get('Position') is not None else None,
                   'status': p['Status'], 'controls': True, 'art': '', 'artSource': '', '_player': path}
            if best is None or (now['status'] == 'playing' and best['status'] != 'playing'):
                best = now
    return adapter, paired, best


def bt_cover(now):
    key = f"{now['artist'].strip().lower()}|{(now['album'] or now['title']).strip().lower()}"
    if not now['artist'] or key.endswith('|'):
        return
    hit = cover_index.get(key)
    if hit and hit.get('file'):
        p = os.path.join(COVERS_DIR, hit['file'])
        if os.path.isfile(p):
            now['art'], now['artSource'] = art_key(p), 'musicbrainz'
            return
    if time.time() - cover_fail.get(key, 0) < 600:
        return
    if music_cfg.get('coverLookup') and (not hit or time.time() - hit.get('at', 0) > 7 * 86400):
        with music_lock:
            if key not in [q[0] for q in cover_queue]:
                cover_queue.append((key, now['artist'], now['album'], now['title']))
        cover_wake.set()


def volume_now():
    code, out = sh(['wpctl', 'get-volume', '@DEFAULT_AUDIO_SINK@'])
    m = re.search(r'Volume:\s*([\d.]+)', out) if code == 0 else None
    return round(min(1.0, float(m.group(1))) * 100) if m else None


def output_name():
    code, out = sh(['wpctl', 'inspect', '@DEFAULT_AUDIO_SINK@'])
    m = re.search(r'node\.description\s*=\s*"([^"]*)"', out) if code == 0 else None
    name = m.group(1) if m else ''
    if re.search(r'hifiberry', name, re.I):
        return 'HiFiBerry speakers'
    if re.search(r'hdmi', name, re.I):
        return 'Monitor (HDMI)'
    return name or 'No speakers found'


def music_status(force=False):
    if not force and _mcache['data'] and time.time() - _mcache['at'] < 0.8:
        return _mcache['data']
    objs = bt_objects()
    bt_ok, paired, bt_now = bt_state(objs)
    if bt_now:
        bt_cover(bt_now)
        last_bt['now'] = bt_now
    ap_now = airplay_now() if shutil.which('shairport-sync') else None
    now = next((n for n in (bt_now, ap_now) if n and n['status'] == 'playing'), None) or ap_now or bt_now
    if now:
        now = {k: v for k, v in now.items() if not k.startswith('_')}
    data = {'available': {'airplay': airplay_installed(), 'bluetooth': bt_ok, 'airplayControls': airplay_controls() if shutil.which('shairport-sync') else None},
            'airplayOn': airplay_on() if airplay_installed() else False, 'now': now, 'volume': volume_now(), 'output': output_name(),
            'pairing': {'active': pairing_bt['until'] > time.time(), 'endsAt': int(pairing_bt['until'] * 1000) if pairing_bt['until'] > time.time() else 0},
            'paired': [{k: d[k] for k in ('mac', 'name', 'connected')} for d in paired], 'coverLookup': bool(music_cfg.get('coverLookup'))}
    _mcache.update(at=time.time(), data=data)
    return data


def music_control(action):
    if action not in ('play', 'pause', 'next', 'previous'):
        return {'ok': False, 'error': 'unknown action'}
    st = music_status(force=True)
    now = st.get('now')
    if not now:
        return {'ok': False, 'error': 'nothing playing'}
    if now['source'] == 'bluetooth':
        _, _, bt_now = bt_state(bt_objects())
        if not bt_now:
            return {'ok': False, 'error': 'the phone went away'}
        method = {'play': 'Play', 'pause': 'Pause', 'next': 'Next', 'previous': 'Previous'}[action]
        ok = sh(['busctl', *_bus(False), 'call', 'org.bluez', bt_now['_player'], 'org.bluez.MediaPlayer1', method])[0] == 0
    else:
        method = {'play': 'Play', 'pause': 'Pause', 'next': 'Next', 'previous': 'Previous'}[action]
        ok = sh(['busctl', *_bus(True), 'call', SPS, MPRIS_PATH, 'org.mpris.MediaPlayer2.Player', method])[0] == 0
    _mcache['at'] = 0
    return {'ok': ok}


def music_set_volume(v):
    try:
        v = max(0, min(100, int(v)))
    except (TypeError, ValueError):
        return {'ok': False}
    ok = sh(['wpctl', 'set-volume', '@DEFAULT_AUDIO_SINK@', f'{v / 100:.2f}'])[0] == 0
    _mcache['at'] = 0
    return {'ok': ok, 'volume': v}


def _bt(*cmd):
    return sh(['bluetoothctl', *cmd], timeout=6)[0] == 0


def music_pair(on):
    if on:
        stop_bt_pairing()
        _bt('system-alias', 'Mutiny')
        _bt('pairable', 'on')
        _bt('discoverable-timeout', str(PAIR_SECONDS_BT))
        _bt('discoverable', 'on')
        try:
            # bt-agent accepts the phone's pairing request without a PIN (a speaker has no screen to show one)
            pairing_bt['proc'] = subprocess.Popen(['bt-agent', '-c', 'NoInputNoOutput'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            pairing_bt['proc'] = None
        pairing_bt['until'] = time.time() + PAIR_SECONDS_BT
        threading.Thread(target=_pair_watch, daemon=True).start()
        log('Bluetooth pairing open for 2 minutes')
    else:
        stop_bt_pairing()
    _mcache['at'] = 0
    return {'ok': True, 'pairing': pairing_bt['until'] > time.time()}


def _trust_new():
    # a phone that has paired is trusted, so it can reconnect later without the pairing window
    _, paired, _ = bt_state(bt_objects())
    for d in paired:
        if not d.get('trusted') and MAC_RE.match(d['mac'] or ''):
            _bt('trust', d['mac'])


def _pair_watch():
    while pairing_bt['until'] > time.time():
        _trust_new()
        time.sleep(3)
    stop_bt_pairing()


def stop_bt_pairing():
    p = pairing_bt.get('proc')
    if p and p.poll() is None:
        p.terminate()
    pairing_bt['proc'] = None
    if pairing_bt['until']:
        _trust_new()
        _bt('discoverable', 'off')
        _bt('pairable', 'off')
    pairing_bt['until'] = 0


def music_forget(mac):
    mac = str(mac or '').upper()
    if not MAC_RE.match(mac):
        return {'ok': False, 'error': 'not a Bluetooth address'}
    ok = _bt('remove', mac)
    _mcache['at'] = 0
    return {'ok': ok}


def music_airplay(on):
    if not airplay_installed():
        return {'ok': False, 'error': 'AirPlay is not installed: run the Pi installer again'}
    ok = sh(['systemctl', '--user', 'enable' if on else 'disable', '--now', AIRPLAY_UNIT], timeout=15)[0] == 0
    _mcache['at'] = 0
    return {'ok': ok}


def music_test():
    # a short two-note chime, made here (no sound files), on whatever speakers are the default
    import math, struct, wave
    path = os.path.join(HOME, 'test-sound.wav')
    rate, frames = 44100, bytearray()
    for f, dur in ((660, 0.35), (880, 0.55)):
        for i in range(int(rate * dur)):
            env = min(1, i / 400) * math.exp(-3.2 * i / (rate * dur))
            frames += struct.pack('<h', int(9000 * env * math.sin(2 * math.pi * f * i / rate)))
    with wave.open(path, 'wb') as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(rate); w.writeframes(bytes(frames))
    for player in ('pw-play', 'paplay', 'aplay'):
        if shutil.which(player):
            subprocess.Popen([player, path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return {'ok': True, 'player': player}
    return {'ok': False, 'error': 'no audio player found'}


def music_settings(b):
    if 'coverLookup' in b:
        music_cfg['coverLookup'] = bool(b['coverLookup'])
        music_save()
    _mcache['at'] = 0
    return {'ok': True, 'coverLookup': music_cfg['coverLookup']}


def _mb_get(url, last=[0.0]):
    wait = 1.1 - (time.time() - last[0])     # MusicBrainz asks for at most one request a second
    if wait > 0:
        time.sleep(wait)
    last[0] = time.time()
    req = urllib.request.Request(url, headers={'User-Agent': MB_UA, 'Accept': 'application/json'})
    with urllib.request.urlopen(req, timeout=15) as r:
        return r.read()


def _lucene(s):
    return re.sub(r'["\\]', ' ', s).strip()


def cover_lookup(artist, album, title):
    """MusicBrainz release ids for this artist + album (or song), best first; then the first front cover found."""
    if album:
        q = f'release:"{_lucene(album)}" AND artist:"{_lucene(artist)}"'
        d = json.loads(_mb_get('https://musicbrainz.org/ws/2/release/?' + urllib.parse.urlencode({'query': q, 'fmt': 'json', 'limit': '5'})))
        ids = [r['id'] for r in d.get('releases', []) if int(r.get('score', 0)) >= 85]
    else:
        q = f'recording:"{_lucene(title)}" AND artist:"{_lucene(artist)}"'
        d = json.loads(_mb_get('https://musicbrainz.org/ws/2/recording/?' + urllib.parse.urlencode({'query': q, 'fmt': 'json', 'limit': '3'})))
        ids = [rel['id'] for rec in d.get('recordings', []) if int(rec.get('score', 0)) >= 85 for rel in rec.get('releases', [])]
    for rid in ids[:3]:
        try:
            return _mb_get(f'https://coverartarchive.org/release/{rid}/front-500')
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
    return None


def cover_worker():
    while True:
        cover_wake.wait(60)
        cover_wake.clear()
        while True:
            with music_lock:
                if not cover_queue:
                    break
                key, artist, album, title = cover_queue.pop(0)
            if not music_cfg.get('coverLookup'):
                continue
            name = ''
            try:
                img = cover_lookup(artist, album, title)
                if img:
                    os.makedirs(COVERS_DIR, exist_ok=True)
                    name = hashlib.sha1(key.encode()).hexdigest()[:20] + '.jpg'
                    with open(os.path.join(COVERS_DIR, name), 'wb') as f:
                        f.write(img)
            except Exception as e:
                log('cover lookup failed:', str(e)[:120])
                cover_fail[key] = time.time()   # try again in 10 minutes, not on every poll
                continue
            cover_index[key] = {'file': name, 'at': time.time()}
            os.makedirs(COVERS_DIR, exist_ok=True)
            with open(COVER_INDEX + '.tmp', 'w') as f:
                json.dump(cover_index, f)
            os.replace(COVER_INDEX + '.tmp', COVER_INDEX)
            _mcache['at'] = 0


def music_art(k):
    p = art_keys.get(str(k))
    if not p or not p.startswith(ART_DIRS) or not os.path.isfile(p):
        return None, None
    with open(p, 'rb') as f:
        data = f.read()
    ctype = 'image/png' if data[:4] == b'\x89PNG' else 'image/jpeg'
    return data, ctype


# ---------------------------------------------------------------------------------------------------------------------
# Thermostats (kit 1.5)
# Control goes over the home Wi-Fi with Matter. The installer adds the open-source matter.js server (Apache-2.0), which runs
# on this Pi at 127.0.0.1:5580 (local only) and does the Matter part. This helper talks to it over its WebSocket API and
# gives the dashboard a short, plain list of thermostats, and takes its changes (set temperature, mode, fan, preset).
# Pairing: the user gets a one-time 11-digit code from the app they already use (Google Home, Apple Home or the maker's app)
# and types it on the dashboard; the thermostat then answers both. Nothing here touches a company's cloud.
# Names the user gives are kept on this Pi in thermostats.json.
# ---------------------------------------------------------------------------------------------------------------------
import secrets, struct

MATTER_HOST = os.environ.get('MUTINY_MATTER_HOST', '127.0.0.1')
MATTER_PORT = int(os.environ.get('MUTINY_MATTER_PORT', '5580'))
THERMO_FILE = os.path.join(HOME, 'thermostats.json')
THERMO_MAX = 4

mt_lock = threading.Lock()
mt = {'connected': False, 'error': '', 'nodes': {}, 'sock': None, 'waiters': {}, 'pair': {'busy': False, 'error': '', 'done': 0, 'id': ''}}
thermo_names = {}          # "node:endpoint" -> name the user gave
thermo_order = []          # ids in the order they were added


def thermo_load():
    global thermo_names, thermo_order
    try:
        d = json.load(open(THERMO_FILE))
        thermo_names, thermo_order = dict(d.get('names') or {}), list(d.get('order') or [])
    except Exception:
        pass


def thermo_save():
    tmp = THERMO_FILE + '.tmp'
    with open(tmp, 'w') as f:
        json.dump({'names': thermo_names, 'order': thermo_order}, f)
    os.replace(tmp, THERMO_FILE)


# ---- a small WebSocket client (only Python's standard library is used on the Pi) ----
class MiniWS:
    def __init__(self, host, port, path='/ws', timeout=10):
        self.s = socket.create_connection((host, port), timeout=timeout)
        key = base64.b64encode(secrets.token_bytes(16)).decode()
        self.s.sendall((f'GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                        f'Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n').encode())
        head = b''
        while b'\r\n\r\n' not in head:
            chunk = self.s.recv(4096)
            if not chunk:
                raise OSError('closed during handshake')
            head += chunk
        head, self.buf = head.split(b'\r\n\r\n', 1)
        accept = base64.b64encode(hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
        if b' 101 ' not in head.split(b'\r\n')[0] or accept.encode() not in head:
            raise OSError('not a WebSocket server')
        self.s.settimeout(None)
        self.wlock = threading.Lock()

    def _read(self, n):
        while len(self.buf) < n:
            chunk = self.s.recv(65536)
            if not chunk:
                raise OSError('closed')
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _send_frame(self, op, data):
        mask = secrets.token_bytes(4)
        n = len(data)
        hdr = bytes([0x80 | op]) + (bytes([0x80 | n]) if n < 126 else bytes([0x80 | 126]) + struct.pack('!H', n) if n < 65536 else bytes([0x80 | 127]) + struct.pack('!Q', n))
        with self.wlock:
            self.s.sendall(hdr + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def send(self, text):
        self._send_frame(0x1, text.encode())

    def recv(self):
        """The next text message (pings are answered here)."""
        parts = []
        while True:
            b1, b2 = self._read(2)
            op, n = b1 & 0x0F, b2 & 0x7F
            if n == 126:
                n = struct.unpack('!H', self._read(2))[0]
            elif n == 127:
                n = struct.unpack('!Q', self._read(8))[0]
            mask = self._read(4) if b2 & 0x80 else None
            data = self._read(n)
            if mask:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if op == 0x9:
                self._send_frame(0xA, data)
                continue
            if op == 0xA:
                continue
            if op == 0x8:
                raise OSError('closed by server')
            parts.append(data)
            if b1 & 0x80:
                return b''.join(parts).decode('utf-8', 'replace')

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


def mt_call(command, timeout=20, **args):
    """Send a command to the Matter server and wait for its answer: (ok, result or error text)."""
    with mt_lock:
        ws = mt['sock']
        if not ws or not mt['connected']:
            return False, 'The thermostat service on this Pi isn’t running'
        mid = secrets.token_hex(8)
        ev = threading.Event()
        mt['waiters'][mid] = [ev, None]
    try:
        ws.send(json.dumps({'message_id': mid, 'command': command, 'args': args}))
    except OSError as e:
        mt['waiters'].pop(mid, None)
        return False, str(e)
    if not ev.wait(timeout):
        mt['waiters'].pop(mid, None)
        return False, 'No answer from the thermostat service'
    _, msg = mt['waiters'].pop(mid)
    if 'error_code' in msg:
        return False, msg.get('details') or f'error {msg["error_code"]}'
    return True, msg.get('result')


def mt_reader():
    """Keeps a connection to the Matter server and a copy of every node's attributes, updated as they change."""
    wait = 2
    while True:
        try:
            ws = MiniWS(MATTER_HOST, MATTER_PORT)
            info = json.loads(ws.recv())                       # the server sends its info first
            with mt_lock:
                mt['sock'], mt['connected'], mt['error'] = ws, True, ''
            mid = secrets.token_hex(8)
            ws.send(json.dumps({'message_id': mid, 'command': 'start_listening'}))
            log(f'thermostats: Matter server connected (schema {info.get("schema_version")})')
            wait = 2
            while True:
                msg = json.loads(ws.recv())
                if msg.get('message_id') == mid and 'result' in msg:
                    with mt_lock:
                        mt['nodes'] = {str(n['node_id']): n for n in (msg['result'] or [])}
                    continue
                if 'message_id' in msg:
                    w = mt['waiters'].get(msg['message_id'])
                    if w:
                        w[1] = msg
                        w[0].set()
                    continue
                ev, data = msg.get('event'), msg.get('data')
                with mt_lock:
                    if ev in ('node_added', 'node_updated') and isinstance(data, dict):
                        mt['nodes'][str(data['node_id'])] = data
                    elif ev == 'node_removed':
                        mt['nodes'].pop(str(data), None)
                    elif ev == 'attribute_updated' and isinstance(data, list) and len(data) == 3:
                        n = mt['nodes'].get(str(data[0]))
                        if n is not None:
                            n.setdefault('attributes', {})[data[1]] = data[2]
                    elif ev == 'node_available' or ev == 'node_unavailable':
                        n = mt['nodes'].get(str(data))
                        if n is not None:
                            n['available'] = ev == 'node_available'
        except (OSError, ValueError) as e:
            with mt_lock:
                was = mt['connected']
                mt['connected'], mt['sock'], mt['error'] = False, None, str(e)
                for w in mt['waiters'].values():
                    w[1] = {'error_code': -1, 'details': 'The thermostat service restarted'}
                    w[0].set()
            if was:
                log(f'thermostats: Matter server connection lost: {e}')
            time.sleep(wait)
            wait = min(wait * 2, 60)


# ---- turning Matter attributes into a plain thermostat ----
TH, FAN, HUM, BASIC = 513, 514, 1029, 40
SCENARIOS = {1: 'Home', 2: 'Away', 3: 'Sleep', 4: 'Wake', 5: 'Vacation', 6: 'Going to sleep'}


def _field(struct_, key, idx):
    """A struct field from the Matter server, which may key fields by name or by number."""
    if not isinstance(struct_, dict):
        return None
    for k in (key, key[0].upper() + key[1:], str(idx)):
        if k in struct_:
            return struct_[k]
    return None


def thermo_from_node(node):
    out = []
    a = node.get('attributes') or {}
    eps = sorted({int(k.split('/')[0]) for k in a if k.split('/')[1:2] == [str(TH)]})
    for ep in eps:
        g = lambda attr, cl=TH, e=ep: a.get(f'{e}/{cl}/{attr}')
        fm = g(65532) or 0
        seq = g(27)
        heat_ok = bool(fm & 0x1) and seq not in (0, 1)
        cool_ok = bool(fm & 0x2) and seq not in (2, 3)
        if not fm and seq is None:
            heat_ok = cool_ok = True
        modes = (['heat'] if heat_ok else []) + (['cool'] if cool_ok else []) + (['heatcool'] if fm & 0x20 and heat_ok and cool_ok else []) + ['off']
        sm = g(28)
        mode = {0: 'off', 1: 'heatcool', 3: 'cool', 4: 'heat', 5: 'heat'}.get(sm, 'other')
        rs = g(41)
        running = 'heating' if (rs or 0) & 0x9 else 'cooling' if (rs or 0) & 0x12 else 'fan' if (rs or 0) & 0x4 else 'idle'
        if rs is None:                                         # no running state: guess from the temperatures
            t, h, c = g(0), g(18), g(17)
            running = 'heating' if mode in ('heat', 'heatcool') and t is not None and h is not None and t < h - 30 else \
                      'cooling' if mode in ('cool', 'heatcool') and t is not None and c is not None and t > c + 30 else 'idle'
        hum = next((v for k, v in a.items() if k.endswith(f'/{HUM}/0') and v is not None), None)
        fan = None
        if f'{ep}/{FAN}/0' in a:
            fmode, fseq = a.get(f'{ep}/{FAN}/0'), a.get(f'{ep}/{FAN}/1')
            if fseq in (2, 3, 4, 6) or fseq is None:           # sequences that include Auto
                fan = {'mode': {5: 'auto', 0: 'auto'}.get(fmode, 'on'), 'options': ['auto', 'on']}
        presets = []
        for p in (g(80) or []):
            handle, scen, name = _field(p, 'presetHandle', 0), _field(p, 'presetScenario', 1), _field(p, 'name', 2)
            if handle is not None:
                presets.append({'handle': handle, 'scenario': scen, 'name': (name or SCENARIOS.get(scen) or 'Preset')})
        nid = str(node['node_id'])
        tid = f'{nid}:{ep}'
        label = a.get(f'0/{BASIC}/5') or ''
        out.append({
            'id': tid, 'name': thermo_names.get(tid) or label or a.get(f'0/{BASIC}/3') or 'Thermostat',
            'vendor': a.get(f'0/{BASIC}/1') or '', 'product': a.get(f'0/{BASIC}/3') or '',
            'available': bool(node.get('available', True)),
            'tempC': None if g(0) is None else g(0) / 100, 'heatC': None if g(18) is None else g(18) / 100, 'coolC': None if g(17) is None else g(17) / 100,
            'limits': {k: (None if g(v) is None else g(v) / 100) for k, v in (('heatMin', 21), ('heatMax', 22), ('coolMin', 23), ('coolMax', 24))},
            'deadbandC': None if g(25) is None else g(25) / 10,
            'modes': modes, 'mode': mode, 'running': running,
            'humidity': None if hum is None else round(hum / 100), 'fan': fan,
            'presets': presets, 'activePreset': g(78) if presets else None,
        })
    return out


def thermo_list():
    with mt_lock:   # copies, so the reader thread can keep updating while we look
        nodes = [dict(n, attributes=dict(n.get('attributes') or {})) for n in mt['nodes'].values()]
        st = {'running': mt['connected'], 'error': '' if mt['connected'] else mt['error'], 'pair': dict(mt['pair'])}
    items = [t for n in sorted(nodes, key=lambda n: int(n['node_id'])) for t in thermo_from_node(n)]
    new_ids = [t['id'] for t in items if t['id'] not in thermo_order]   # paired before Mutiny kept an order: they go after the others
    if new_ids:
        thermo_order.extend(new_ids)
        thermo_save()
    rank = {t: i for i, t in enumerate(thermo_order)}
    items.sort(key=lambda t: (rank.get(t['id'], 999), t['id']))
    return {**st, 'thermostats': items[:THERMO_MAX], 'max': THERMO_MAX}


def _ep(tid):
    try:
        nid, ep = str(tid).split(':')
        return int(nid), int(ep)
    except ValueError:
        return None, None


def thermo_set(tid, field, value):
    nid, ep = _ep(tid)
    if nid is None:
        return {'ok': False, 'error': 'Unknown thermostat'}
    try:
        if field in ('heat', 'cool'):
            c = round(float(value) * 100)
            if not -1000 <= c <= 5000:
                raise ValueError
            ok, r = mt_call('write_attribute', node_id=nid, attribute_path=f'{ep}/{TH}/{18 if field == "heat" else 17}', value=c)
        elif field == 'mode':
            sm = {'off': 0, 'heatcool': 1, 'cool': 3, 'heat': 4}[value]
            ok, r = mt_call('write_attribute', node_id=nid, attribute_path=f'{ep}/{TH}/28', value=sm)
        elif field == 'fan':
            ok, r = mt_call('write_attribute', node_id=nid, attribute_path=f'{ep}/{FAN}/0', value={'auto': 5, 'on': 4}[value])
        elif field == 'preset':
            ok, r = mt_call('device_command', node_id=nid, endpoint_id=ep, cluster_id=TH, command_name='SetActivePresetRequest', payload={'presetHandle': value})
        else:
            return {'ok': False, 'error': 'Unknown setting'}
    except (KeyError, ValueError, TypeError):
        return {'ok': False, 'error': 'That value isn’t allowed'}
    if ok and isinstance(r, list) and r and isinstance(r[0], dict) and r[0].get('Status') not in (None, 0):
        ok, r = False, f'The thermostat said no (status {r[0].get("Status")})'
    return {'ok': True} if ok else {'ok': False, 'error': str(r)}


def thermo_pair(code, name):
    code = re.sub(r'\D', '', str(code))
    if len(code) not in (11, 21):
        return {'ok': False, 'error': 'The code has 11 digits'}
    with mt_lock:
        if mt['pair']['busy']:
            return {'ok': False, 'error': 'Already connecting one'}
        if len([1 for n in mt['nodes'].values() for _ in thermo_from_node(n)]) >= THERMO_MAX:
            return {'ok': False, 'error': f'Mutiny shows up to {THERMO_MAX} thermostats'}
        mt['pair'] = {'busy': True, 'error': '', 'done': 0, 'id': ''}
    name = re.sub(r'\s+', ' ', str(name or ''))[:24].strip()

    def run():
        ok, r = mt_call('commission_with_code', timeout=180, code=code, network_only=True)
        pair = {'busy': False, 'error': '', 'done': int(time.time()), 'id': ''}
        if ok and isinstance(r, dict):
            with mt_lock:
                mt['nodes'][str(r['node_id'])] = r
            ts = thermo_from_node(r)
            if not ts:
                pair['error'] = 'That device isn’t a thermostat'
                mt_call('remove_node', node_id=r['node_id'])
            else:
                for t in ts:
                    if t['id'] not in thermo_order:
                        thermo_order.append(t['id'])
                if name:
                    thermo_names[ts[0]['id']] = name
                thermo_save()
                pair['id'] = ts[0]['id']
                log(f'thermostats: connected {ts[0]["vendor"]} {ts[0]["product"]}')
        else:
            pair['error'] = 'Couldn’t connect. Check the code is new (they last 15 minutes) and the thermostat is on this Wi-Fi.'
            log(f'thermostats: pairing failed: {r}')
        with mt_lock:
            mt['pair'] = pair
    threading.Thread(target=run, daemon=True).start()
    return {'ok': True}


def thermo_rename(tid, name):
    name = re.sub(r'\s+', ' ', str(name or ''))[:24].strip()
    if not name:
        return {'ok': False, 'error': 'Give it a name'}
    thermo_names[str(tid)] = name
    thermo_save()
    return {'ok': True}


def thermo_remove(tid):
    nid, ep = _ep(tid)
    if nid is None:
        return {'ok': False, 'error': 'Unknown thermostat'}
    ok, r = mt_call('remove_node', timeout=60, node_id=nid)    # takes Mutiny off the thermostat; your own app keeps it
    if not ok:
        with mt_lock:
            gone = str(nid) not in mt['nodes']
        if not gone:
            return {'ok': False, 'error': str(r)}
    for t in [t for t in thermo_order if t.startswith(f'{nid}:')]:
        thermo_order.remove(t)
        thermo_names.pop(t, None)
    thermo_save()
    return {'ok': True}


# ---------------------------------------------------------------------------------------------------------------------
# Weather station (kit 1.6)
# Your own Ecowitt or Davis WeatherLink Live station, read over the home Wi-Fi with no account or key:
#   Ecowitt gateways and Wi-Fi consoles answer GET http://<ip>/get_livedata_info
#   a Davis WeatherLink Live answers GET http://<ip>/v1/current_conditions
# The dashboard says which station (brand + address, kept in its settings) and gets back a plain reading.
# Only addresses on the home network are asked. "Find" asks every address on the Pi's own Wi-Fi (a /24).
# ---------------------------------------------------------------------------------------------------------------------
import concurrent.futures, ipaddress, socket

STATION_PATHS = {'ecowitt': '/get_livedata_info', 'davis': '/v1/current_conditions'}
STATION_PORT = int(os.environ.get('MUTINY_STATION_PORT', '80'))          # tests use another port
STATION_TEST_SUBNET = os.environ.get('MUTINY_STATION_SUBNET', '')        # tests: e.g. '127.0.0'


def station_host_ok(host):
    try:
        ip = ipaddress.ip_address(str(host).strip())
    except ValueError:
        return False
    if ip.version != 4:
        return False
    if ip.is_loopback:
        return bool(STATION_TEST_SUBNET) and str(ip).startswith(STATION_TEST_SUBNET + '.')
    return ip.is_private and not ip.is_unspecified and not ip.is_multicast


def _num(s):
    m = re.search(r'-?\d+(?:\.\d+)?', str(s if s is not None else ''))
    return float(m.group()) if m else None


def _f(v, unit):
    """a temperature in the station's unit -> °F"""
    if v is None:
        return None
    return v * 9 / 5 + 32 if 'C' in str(unit or '').upper() else v


def _mph(v, unit):
    """a wind speed in the station's unit -> mph"""
    if v is None:
        return None
    u = str(unit or '').lower().replace(' ', '')
    if 'km/h' in u or 'kmh' in u or 'kph' in u:
        return v * 0.621371
    if 'm/s' in u:
        return v * 2.23694
    if 'knot' in u or 'kn' in u or 'kt' in u:
        return v * 1.15078
    if 'ft/s' in u:
        return v * 0.681818
    return v   # mph


def _r(v):
    return None if v is None else int(round(v))


def ecowitt_reading(j):
    items = {str(x.get('id', '')).lower(): x for x in (j.get('common_list') or []) if isinstance(x, dict)}
    def temp(i):
        x = items.get(i)
        if not x:
            return None
        return _f(_num(x.get('val')), x.get('unit') or x.get('val'))
    def speed(i):
        x = items.get(i)
        if not x:
            return None
        return _mph(_num(x.get('val')), (x.get('unit') or '') + ' ' + str(x.get('val') or ''))
    hum = items.get('0x07')
    obs = {'tempF': _r(temp('0x02')), 'humidity': _r(_num(hum.get('val'))) if hum else None, 'dewF': _r(temp('0x03')),
           'windMph': _r(speed('0x0b')), 'gustMph': _r(speed('0x0c')),
           'windDeg': _r(_num((items.get('0x0a') or {}).get('val'))), 'windChillF': None, 'heatIndexF': None}
    if obs['tempF'] is None:
        raise ValueError('no outdoor temperature in the answer')
    return obs


def davis_reading(j):
    data = (j or {}).get('data') or {}
    iss = next((c for c in data.get('conditions') or [] if isinstance(c, dict) and c.get('data_structure_type') == 1 and c.get('temp') is not None), None)
    if not iss:
        raise ValueError('no outdoor sensor (ISS) in the answer')
    pick = lambda *ks: next((iss.get(k) for k in ks if isinstance(iss.get(k), (int, float))), None)
    obs = {'tempF': _r(pick('temp')), 'humidity': _r(pick('hum')), 'dewF': _r(pick('dew_point')),
           'windMph': _r(pick('wind_speed_avg_last_1_min', 'wind_speed_last')), 'gustMph': _r(pick('wind_speed_hi_last_10_min', 'wind_speed_hi_last_2_min')),
           'windDeg': _r(pick('wind_dir_scalar_avg_last_1_min', 'wind_dir_last')), 'windChillF': _r(pick('wind_chill')), 'heatIndexF': _r(pick('heat_index'))}
    ts = data.get('ts')
    return obs, (dt.datetime.fromtimestamp(ts, dt.timezone.utc) if isinstance(ts, (int, float)) and ts > 0 else None)


def _station_get(host, path, timeout):
    with urllib.request.urlopen(f'http://{host}:{STATION_PORT}{path}', timeout=timeout) as r:
        return json.loads(r.read(200_000) or b'{}')


def station_model(brand, host):
    if brand == 'davis':
        return 'Davis WeatherLink Live'
    try:   # newer Ecowitt firmware says its model here, e.g. "Version: GW2000A_V3.1.1"
        v = _station_get(host, '/get_version', 2)
        m = re.search(r'\b((?:GW|HP|WN|WS)\d{3,4}[A-Z]?)', json.dumps(v))
        if m:
            return 'Ecowitt ' + m.group(1)
    except Exception:
        pass
    return 'Ecowitt gateway'


def station_read(brand, host, timeout=5):
    if brand not in STATION_PATHS:
        return {'ok': False, 'error': 'Unknown station type'}
    if not station_host_ok(host):
        return {'ok': False, 'error': 'That isn’t an address on your home network'}
    try:
        j = _station_get(host, STATION_PATHS[brand], timeout)
        if brand == 'ecowitt':
            obs, at = ecowitt_reading(j), None
        else:
            obs, at = davis_reading(j)
        at = at or dt.datetime.now(dt.timezone.utc)
        return {'ok': True, 'at': at.isoformat().replace('+00:00', 'Z'), 'obs': obs}
    except urllib.error.HTTPError:
        return {'ok': False, 'error': f'Something answered at that address, but it isn’t {"an Ecowitt" if brand == "ecowitt" else "a WeatherLink Live"}'}
    except (urllib.error.URLError, socket.timeout, OSError):
        return {'ok': False, 'error': 'The station didn’t answer'}
    except (ValueError, KeyError, TypeError) as e:
        return {'ok': False, 'error': f'The station answered, but not as expected ({e})'}


def _own_prefixes():
    if STATION_TEST_SUBNET:
        return [STATION_TEST_SUBNET]
    out = set()
    try:
        ips = subprocess.run(['hostname', '-I'], capture_output=True, text=True, timeout=5).stdout.split()
    except Exception:
        ips = []
    for ip in ips:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a.version == 4 and a.is_private and not a.is_loopback:
            out.add('.'.join(ip.split('.')[:3]))
    return sorted(out)


def station_find(brand):
    """every station of this type on the Pi's own network(s)"""
    if brand not in STATION_PATHS:
        return {'ok': False, 'error': 'Unknown station type', 'found': []}
    prefixes = _own_prefixes()
    if not prefixes:
        return {'ok': False, 'error': 'The Pi isn’t on a home network right now', 'found': []}
    hosts = [f'{p}.{i}' for p in prefixes for i in range(1, 255)]

    def probe(h):
        try:
            j = _station_get(h, STATION_PATHS[brand], 1.2)
            obs = ecowitt_reading(j) if brand == 'ecowitt' else davis_reading(j)[0]
            return {'host': h, 'tempF': obs.get('tempF')}
        except Exception:
            return None
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        found = [r for r in ex.map(probe, hosts) if r]
    for f in found:
        f['model'] = station_model(brand, f['host'])
    return {'ok': True, 'found': found}


# ---------------------------------------------------------------------------------------------------------------------
# Logo boxes (kit 1.7)
# Where the art sits inside a team logo image, so the dashboard can cut off its empty border and every logo fills the same
# space. The Pi fetches the PNG once (only from ESPN's logo server), finds the visible part from its transparency, and keeps
# the answer in ~/mutiny/logo-boxes.json. Pure standard library: a small PNG reader (8-bit, not interlaced).
# ---------------------------------------------------------------------------------------------------------------------
import struct, zlib

LOGO_FILE = os.path.join(HOME, 'logo-boxes.json')
LOGO_HOSTS = tuple(h for h in os.environ.get('MUTINY_LOGO_HOSTS', 'a.espncdn.com').split(',') if h)
LOGO_LOCK = threading.Lock()
LOGO_BOXES = {}


def logo_load():
    global LOGO_BOXES
    try:
        with open(LOGO_FILE) as f:
            LOGO_BOXES = json.load(f)
    except Exception:
        LOGO_BOXES = {}


def logo_save():
    try:
        tmp = LOGO_FILE + '.tmp'
        with open(tmp, 'w') as f:
            json.dump(LOGO_BOXES, f)
        os.replace(tmp, LOGO_FILE)
    except Exception:
        pass


def png_alpha_box(data, threshold=20):
    """[left, top, right, bottom] as fractions of the image, for the pixels you can see; None if it can't tell"""
    if data[:8] != b'\x89PNG\r\n\x1a\n':
        return None
    pos, idat, plte, trns, ihdr = 8, [], None, None, None
    while pos + 8 <= len(data):
        n, kind = struct.unpack('>I4s', data[pos:pos + 8])
        body = data[pos + 8:pos + 8 + n]
        pos += 12 + n
        if kind == b'IHDR':
            ihdr = struct.unpack('>IIBBBBB', body)
        elif kind == b'PLTE':
            plte = body
        elif kind == b'tRNS':
            trns = body
        elif kind == b'IDAT':
            idat.append(body)
        elif kind == b'IEND':
            break
    if not ihdr:
        return None
    w, h, depth, ctype, _, _, interlace = ihdr
    if depth != 8 or interlace != 0 or ctype not in (0, 2, 3, 4, 6):
        return None
    if ctype in (0, 2) and not trns:
        return [0, 0, 1, 1]   # no transparency: the whole image is the logo
    bpp = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[ctype]
    raw = zlib.decompress(b''.join(idat))
    stride = w * bpp
    prev = bytearray(stride)
    x0, y0, x1, y1 = w, h, -1, -1
    alpha_of = None
    if ctype == 3:
        table = bytes(trns or b'') + b'\xff' * 256
        alpha_of = lambda row, x: table[row[x]]
    i = 0
    for y in range(h):
        f = raw[i]; line = bytearray(raw[i + 1:i + 1 + stride]); i += 1 + stride
        if f == 1:
            for k in range(bpp, stride):
                line[k] = (line[k] + line[k - bpp]) & 255
        elif f == 2:
            for k in range(stride):
                line[k] = (line[k] + prev[k]) & 255
        elif f == 3:
            for k in range(stride):
                a = line[k - bpp] if k >= bpp else 0
                line[k] = (line[k] + ((a + prev[k]) >> 1)) & 255
        elif f == 4:
            for k in range(stride):
                a = line[k - bpp] if k >= bpp else 0
                b = prev[k]; c = prev[k - bpp] if k >= bpp else 0
                p = a + b - c; pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                line[k] = (line[k] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        prev = line
        if ctype in (4, 6):
            al = line[bpp - 1::bpp]
        elif ctype == 3:
            al = bytes(alpha_of(line, x) for x in range(w))
        else:   # gray / RGB with a transparent colour key
            key = trns[1::2][:bpp] if len(trns) >= 2 * bpp else b''
            al = bytes(0 if bytes(line[x * bpp:(x + 1) * bpp]) == key else 255 for x in range(w))
        seen = [x for x in range(w) if al[x] > threshold]
        if seen:
            y0 = min(y0, y); y1 = y
            x0 = min(x0, seen[0]); x1 = max(x1, seen[-1])
    if x1 < 0:
        return None
    return [round(x0 / w, 3), round(y0 / h, 3), round((x1 + 1) / w, 3), round((y1 + 1) / h, 3)]


def logo_box(url):
    try:
        u = urllib.parse.urlparse(url)
    except Exception:
        return {'ok': False, 'error': 'bad address'}
    if u.scheme not in ('https', 'http') or u.hostname not in LOGO_HOSTS or not u.path.lower().endswith('.png'):
        return {'ok': False, 'error': 'not a team logo'}
    with LOGO_LOCK:
        if url in LOGO_BOXES:
            return {'ok': True, 'box': LOGO_BOXES[url]}
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': f'Mutiny/{VERSION}'}), timeout=15) as r:
            data = r.read(3_000_000)
        box = png_alpha_box(data)
    except Exception as e:
        return {'ok': False, 'error': 'couldn’t read the logo'}
    with LOGO_LOCK:
        LOGO_BOXES[url] = box
        if len(LOGO_BOXES) > 3000:   # keep it small
            for k in list(LOGO_BOXES)[:1000]:
                LOGO_BOXES.pop(k, None)
        logo_save()
    return {'ok': True, 'box': box}


# ---------------------------------------------------------------------------------------------------------------------
# Recipe pages (kit 1.4)
# The dashboard shows a shared recipe's website under its Timer bar. Most sites refuse to be shown inside another page,
# so the helper fetches the page itself and serves it from its own local port (8739, local only), with a <base> pointing back at
# the real site so pictures and styles load from there. The page runs sandboxed (no access to the dashboard, its
# settings or this helper), and links inside it open through here too.
# Only public web addresses are fetched: nothing on the home network or on this Pi.
# ---------------------------------------------------------------------------------------------------------------------
import ipaddress, socket

VIEW_PORT = int(os.environ.get('MUTINY_VIEW_PORT', '8739'))   # 8738 is the add-a-calendar page
VIEW_ALLOW_LOCAL = os.environ.get('MUTINY_VIEW_ALLOW_LOCAL') == '1'   # tests only: lets the test serve a fake site on this machine
VIEW_MAX = 6_000_000
VIEW_UA = 'Mozilla/5.0 (X11; Linux aarch64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36'


def view_url_ok(u):
    try:
        p = urllib.parse.urlsplit(u)
    except ValueError:
        return False
    if p.scheme not in ('http', 'https') or not p.hostname or p.username or p.password:
        return False
    if VIEW_ALLOW_LOCAL:
        return True
    try:
        infos = socket.getaddrinfo(p.hostname, p.port or (443 if p.scheme == 'https' else 80), proto=socket.IPPROTO_TCP)
    except (OSError, ValueError):
        return False
    return bool(infos) and all(ipaddress.ip_address(i[4][0].split('%')[0]).is_global for i in infos)


class _CheckedRedirect(urllib.request.HTTPRedirectHandler):
    # a redirect to the home network or this Pi is refused, like the first address
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not view_url_ok(newurl):
            raise urllib.error.HTTPError(newurl, 403, 'redirect to a local address', headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_view_opener = urllib.request.build_opener(_CheckedRedirect)


def view_page_html(msg, url=''):
    site = (urllib.parse.urlsplit(url).hostname or '') if url else ''
    return ('<!doctype html><meta charset="utf-8"><body style="margin:0;height:100vh;display:flex;align-items:center;justify-content:center;'
            'font-family:system-ui,sans-serif;background:#f6f4ef;color:#222;text-align:center"><div style="max-width:640px;padding:24px">'
            f'<div style="font-size:30px;font-weight:800">{html_escape(msg)}</div>'
            f'<div style="font-size:18px;color:#666;margin-top:10px">{html_escape(site)}</div></div></body>')


def html_escape(s):
    return str(s).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace('"', '&quot;')


def view_inject(final_url):
    proxy = f'http://127.0.0.1:{VIEW_PORT}/view?u='
    # links inside the page open through the helper too; "Jump to recipe" style links just scroll
    script = ('(function(){var P=%s;'
              'document.addEventListener("click",function(e){var a=e.target&&e.target.closest&&e.target.closest("a[href]");if(!a)return;'
              'var h=a.getAttribute("href");if(!h||/^(javascript|mailto|tel|sms):/i.test(h))return;var u;try{u=new URL(h,document.baseURI)}catch(x){return}'
              'if(!/^https?:$/.test(u.protocol))return;var b=new URL(document.baseURI);e.preventDefault();'
              'if(u.hash&&u.origin+u.pathname+u.search===b.origin+b.pathname+b.search){var id=decodeURIComponent(u.hash.slice(1));'
              'var el=document.getElementById(id)||document.getElementsByName(id)[0];if(el)el.scrollIntoView({behavior:"smooth"});return}'
              'location.href=P+encodeURIComponent(u.href)},true);window.open=function(){return null}})();') % json.dumps(proxy)
    return f'<base href="{html_escape(final_url)}"><script>{script}</script>'


def view_fetch(url):
    """-> (status, html bytes). Never raises."""
    if not view_url_ok(url):
        return 400, view_page_html('This link can’t be opened here', url).encode()
    req = urllib.request.Request(url, headers={'User-Agent': VIEW_UA, 'Accept': 'text/html,application/xhtml+xml', 'Accept-Language': 'en-US,en;q=0.9'})
    try:
        with _view_opener.open(req, timeout=15) as r:
            final = r.geturl()
            ctype = r.headers.get('Content-Type', '')
            data = r.read(VIEW_MAX + 1)
    except urllib.error.HTTPError as e:
        msg = 'This site won’t show its page here' if e.code in (401, 403, 429, 503) else f'The site answered with an error ({e.code})'
        return 200, view_page_html(msg, url).encode()
    except Exception:
        return 200, view_page_html('Couldn’t reach this site', url).encode()
    if 'html' not in ctype.lower():
        return 200, view_page_html('This link isn’t a web page', url).encode()
    if len(data) > VIEW_MAX:
        return 200, view_page_html('This page is too big to show here', url).encode()
    m = re.search(r'charset=["\']?([\w-]+)', ctype, re.I) or re.search(rb'<meta[^>]+charset=["\']?([\w-]+)', data[:4000], re.I)
    enc = (m.group(1).decode() if isinstance(m.group(1), bytes) else m.group(1)) if m else 'utf-8'
    try:
        text = data.decode(enc, errors='replace')
    except LookupError:
        text = data.decode('utf-8', errors='replace')
    text = re.sub(r'<base\b[^>]*>', '', text, flags=re.I)
    text = re.sub(r'<meta[^>]+http-equiv=["\']?(content-security-policy|refresh)[^>]*>', '', text, flags=re.I)
    text = re.sub(r'<meta[^>]+charset=[^>]*>', '', text, flags=re.I)
    inject = '<meta charset="utf-8">' + view_inject(final)
    m = re.search(r'<head\b[^>]*>', text, re.I)
    text = text[:m.end()] + inject + text[m.end():] if m else inject + text
    return 200, text.encode('utf-8')


class ViewHandler(http.server.BaseHTTPRequestHandler):
    server_version = 'MutinyView/' + VERSION

    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.client_address[0] not in ('127.0.0.1', '::1'):
            return self.reply(403, view_page_html('This Pi only').encode())
        p = urllib.parse.urlsplit(self.path)
        if p.path != '/view':
            return self.reply(404, view_page_html('Not found').encode())
        url = (urllib.parse.parse_qs(p.query).get('u') or [''])[0]
        code, body = view_fetch(url)
        self.reply(code, body)

    def reply(self, code, body):
        self.send_response(code)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Referrer-Policy', 'no-referrer')
        # sandboxed even if opened on its own; only the dashboard may show it
        self.send_header('Content-Security-Policy', f'sandbox allow-scripts; frame-ancestors http://127.0.0.1:{PORT} http://localhost:{PORT}')
        self.end_headers()
        self.wfile.write(body)


def view_server():
    try:
        Server(('127.0.0.1', VIEW_PORT), ViewHandler).serve_forever()
    except OSError as e:
        log(f'recipe page viewer could not start on port {VIEW_PORT}: {e}')


# ---- Google sign-in (kit 1.8): this screen signs in to its own Google account and talks to Google Calendar directly ----
# The sign-in is kept in google.json on this Pi only (readable by this user only). Nothing about the calendars is stored.
# Sign-in happens in a browser: on this screen (with a keyboard plugged in for typing), or on a phone that then pastes the
# address it ends on through the "Add from your phone" page. Google doesn't allow calendars with its TV-style code sign-in.
GOOGLE_FILE = os.path.join(HOME, 'google.json')
TODO_FILE = os.path.join(HOME, 'todo.json')
G_AUTH = os.environ.get('MUTINY_G_AUTH', 'https://accounts.google.com/o/oauth2/v2/auth')
G_TOKEN = os.environ.get('MUTINY_G_TOKEN', 'https://oauth2.googleapis.com/token')
G_REVOKE = os.environ.get('MUTINY_G_REVOKE', 'https://oauth2.googleapis.com/revoke')
G_API = os.environ.get('MUTINY_G_API', 'https://www.googleapis.com/calendar/v3')
G_SCOPES = 'https://www.googleapis.com/auth/calendar.events https://www.googleapis.com/auth/calendar.calendarlist.readonly'
G_PENDING_SECONDS = 15 * 60
g_lock = threading.Lock()
g = {}                 # clientId, clientSecret, refresh, access, expiry, email, writeTo
g_pending = {}         # state -> {verifier, redirect, at}
g_note = {'error': ''}


def g_load():
    try:
        g.update(json.load(open(GOOGLE_FILE)))
    except Exception:
        pass


def g_save():
    tmp = GOOGLE_FILE + '.tmp'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(g, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, GOOGLE_FILE)


def g_status():
    return {'kit18': True, 'client': bool(g.get('clientId')), 'signedIn': bool(g.get('refresh')), 'email': g.get('email', ''),
            'writeTo': g.get('writeTo', ''), 'error': g_note['error']}


def g_set_client(cid, secret):
    cid, secret = str(cid or '').strip(), str(secret or '').strip()
    if not re.fullmatch(r'[\w.-]+\.apps\.googleusercontent\.com', cid) or not re.fullmatch(r'[\w-]{8,100}', secret):
        return {'ok': False, 'error': 'That isn’t a Google sign-in ID.'}
    with g_lock:
        if g.get('clientId') != cid:          # a different app: the old sign-in belongs to the old one
            for k in ('refresh', 'access', 'expiry', 'email'):
                g.pop(k, None)
        g.update(clientId=cid, clientSecret=secret)
        g_save()
    return {'ok': True}


def _b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode()


def g_start():
    """The Google sign-in address for this screen, with a one-time state and PKCE check."""
    if not g.get('clientId'):
        return {'ok': False, 'error': 'Google sign-in isn’t set up yet. Connect this screen to its Google script first.'}
    now = time.time()
    for k in [k for k, v in g_pending.items() if now - v['at'] > G_PENDING_SECONDS]:
        g_pending.pop(k, None)
    verifier = _b64url(secrets.token_bytes(48))
    st = _b64url(secrets.token_bytes(24))
    redirect = f'http://127.0.0.1:{PORT}/oauth/callback'
    g_pending[st] = {'verifier': verifier, 'redirect': redirect, 'at': now}
    q = urllib.parse.urlencode({
        'client_id': g['clientId'], 'redirect_uri': redirect, 'response_type': 'code', 'scope': G_SCOPES,
        'code_challenge': _b64url(hashlib.sha256(verifier.encode()).digest()), 'code_challenge_method': 'S256',
        'state': st, 'access_type': 'offline', 'prompt': 'consent', 'include_granted_scopes': 'false'})
    return {'ok': True, 'url': f'{G_AUTH}?{q}'}


def _post_form(url, fields):
    req = urllib.request.Request(url, data=urllib.parse.urlencode(fields).encode(), headers={'Content-Type': 'application/x-www-form-urlencoded', 'User-Agent': 'MutinyHost/' + VERSION})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.loads(r.read(200_000) or b'{}')
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read(20_000) or b'{}') | {'_status': e.code}
        except Exception:
            return {'error': f'HTTP {e.code}', '_status': e.code}


def g_finish(code, st):
    """Swap the one-time code Google sent back for this screen's sign-in."""
    p = g_pending.pop(str(st or ''), None)
    if not p or time.time() - p['at'] > G_PENDING_SECONDS:
        return {'ok': False, 'error': 'That sign-in has run out or was already used. Start again with “Sign in with Google”.'}
    if not re.fullmatch(r'[\w./~-]{10,512}', str(code or '')):
        return {'ok': False, 'error': 'Google didn’t send back a sign-in code.'}
    t = _post_form(G_TOKEN, {'code': code, 'client_id': g['clientId'], 'client_secret': g.get('clientSecret', ''),
                             'redirect_uri': p['redirect'], 'grant_type': 'authorization_code', 'code_verifier': p['verifier']})
    if not t.get('refresh_token') or not t.get('access_token'):
        return {'ok': False, 'error': 'Google didn’t finish the sign-in (' + str(t.get('error_description') or t.get('error') or 'no answer') + ').'}
    granted = set(str(t.get('scope', '')).split())
    if 'https://www.googleapis.com/auth/calendar.events' not in granted:
        return {'ok': False, 'error': 'Mutiny needs permission to see and add calendar events. Sign in again and tick the calendar box.'}
    with g_lock:
        g.update(refresh=t['refresh_token'], access=t['access_token'], expiry=time.time() + int(t.get('expires_in') or 3600) - 60)
        g_save()
    email = ''
    try:
        for c in g_api('GET', '/users/me/calendarList', {'minAccessRole': 'owner', 'maxResults': '50'}).get('items', []):
            if c.get('primary'):
                email = c.get('id', '')         # your main calendar's ID is your email address
    except Exception:
        pass
    with g_lock:
        g['email'] = email[:120]
        g_save()
    g_note['error'] = ''
    log('signed in to Google')
    return {'ok': True, 'email': email}


def g_paste(text):
    """A phone signed in and landed on an address this Pi can't serve to it: that address holds the code."""
    text = str(text or '').strip()
    try:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(text).query)
    except Exception:
        q = {}
    if (q.get('error') or [''])[0]:
        return {'ok': False, 'error': 'Google says the sign-in was cancelled (' + q['error'][0][:60] + ').'}
    if not q.get('code') or not q.get('state'):
        return {'ok': False, 'error': 'That doesn’t look like the address from the sign-in. Copy the whole address from the page that didn’t load.'}
    return g_finish(q['code'][0], q['state'][0])


def g_token():
    with g_lock:
        if g.get('access') and time.time() < float(g.get('expiry') or 0):
            return g['access']
        if not g.get('refresh'):
            raise PermissionError('This screen isn’t signed in to Google.')
        refresh, cid, secret = g['refresh'], g.get('clientId', ''), g.get('clientSecret', '')
    t = _post_form(G_TOKEN, {'refresh_token': refresh, 'client_id': cid, 'client_secret': secret, 'grant_type': 'refresh_token'})
    if not t.get('access_token'):
        if t.get('error') == 'invalid_grant':     # revoked, or the password changed: sign in again
            with g_lock:
                for k in ('refresh', 'access', 'expiry'):
                    g.pop(k, None)
                g_save()
            g_note['error'] = 'Google signed this screen out. Sign in again in Settings → Calendars.'
            raise PermissionError(g_note['error'])
        raise RuntimeError('Couldn’t reach Google (' + str(t.get('error') or 'no answer') + ').')
    with g_lock:
        g.update(access=t['access_token'], expiry=time.time() + int(t.get('expires_in') or 3600) - 60)
        g_save()
    return g['access']


def g_api(method, path, query=None, body=None):
    url = G_API + path + ('?' + urllib.parse.urlencode(query) if query else '')
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={'Authorization': 'Bearer ' + g_token(), 'Content-Type': 'application/json', 'User-Agent': 'MutinyHost/' + VERSION})
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            raw = r.read(8_000_000)
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read(20_000)).get('error', {}).get('message', '')
        except Exception:
            msg = ''
        raise RuntimeError(f'Google Calendar said no (HTTP {e.code}{": " + msg[:120] if msg else ""}).')


def g_calendars():
    items = g_api('GET', '/users/me/calendarList', {'minAccessRole': 'reader', 'maxResults': '100'}).get('items', [])
    return {'ok': True, 'email': g.get('email', ''), 'writeTo': g.get('writeTo', ''), 'calendars': [{
        'id': c.get('id', ''), 'name': (c.get('summaryOverride') or c.get('summary') or 'Calendar')[:60], 'color': c.get('backgroundColor', ''),
        'primary': bool(c.get('primary')), 'canWrite': c.get('accessRole') in ('owner', 'writer'), 'timeZone': c.get('timeZone', '')} for c in items[:100]]}


def g_set_write(cid):
    cid = str(cid or '')
    if cid and not any(c['id'] == cid and c['canWrite'] for c in g_calendars()['calendars']):
        return {'ok': False, 'error': 'New events can only go to a calendar you can edit.'}
    with g_lock:
        g['writeTo'] = cid
        g_save()
    return {'ok': True, 'writeTo': cid}


def g_events(ids, frm, to):
    ids = [i for i in ids if i][:15]
    out, cals = [], []
    for idx, cid in enumerate(ids):
        try:
            meta = g_api('GET', '/calendars/' + urllib.parse.quote(cid, safe='') + '/events', {
                'timeMin': frm.isoformat(), 'timeMax': to.isoformat(), 'singleEvents': 'true', 'orderBy': 'startTime', 'maxResults': '400'})
        except RuntimeError as e:
            cals.append({'id': cid, 'found': False, 'error': str(e)})
            continue
        cals.append({'id': cid, 'found': True, 'name': meta.get('summary', ''), 'timeZone': meta.get('timeZone', ''), 'writable': cid == g.get('writeTo')})
        for ev in meta.get('items', [])[:400]:
            if ev.get('status') == 'cancelled':
                continue
            s, e = ev.get('start', {}), ev.get('end', {})
            all_day = 'date' in s
            location = (ev.get('location') or '')[:300]
            notes = (ev.get('description') or '')[:1500]
            m = VIDEO_LINK.search(location) or VIDEO_LINK.search(notes) or VIDEO_LINK.search(ev.get('hangoutLink') or '')
            out.append({'cal': idx, 'uid': ev.get('iCalUID', ''), 'gid': ev.get('id', ''), 'series': ev.get('recurringEventId', ''),
                        'title': (ev.get('summary') or '(No title)')[:200], 'allDay': all_day,
                        'start': s.get('date') if all_day else s.get('dateTime', ''), 'end': e.get('date') if all_day else e.get('dateTime', ''),
                        'location': location, 'notes': notes, 'video': m.group(0) if m else '', 'recurring': bool(ev.get('recurringEventId'))})
    return {'ok': True, 'events': out, 'calendars': cals}


G_RULES = {'daily': 'RRULE:FREQ=DAILY', 'weekdays': 'RRULE:FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR', 'yearly': 'RRULE:FREQ=YEARLY'}
G_DAY = ['MO', 'TU', 'WE', 'TH', 'FR', 'SA', 'SU']
TZ_NAME = re.compile(r'[A-Za-z_]+(/[A-Za-z0-9_+\-]+){0,2}')


def g_rule(repeat, first_ymd):
    d = dt.date.fromisoformat(first_ymd)
    if repeat == 'weekly':
        return 'RRULE:FREQ=WEEKLY;BYDAY=' + G_DAY[d.weekday()]
    if repeat == 'monthly':
        return 'RRULE:FREQ=MONTHLY;BYMONTHDAY=' + str(d.day)
    return G_RULES.get(repeat, '')


def _times(x, tz):
    ok_date = lambda v: bool(re.fullmatch(r'\d{4}-\d{2}-\d{2}', str(v)))
    ok_time = lambda v: bool(re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}', str(v)))
    if x.get('allDay'):
        if not ok_date(x.get('start')) or not ok_date(x.get('end')) or x['end'] <= x['start']:
            return None
        return {'date': x['start']}, {'date': x['end']}
    if not ok_time(x.get('start')) or not ok_time(x.get('end')) or x['end'] <= x['start']:
        return None
    return {'dateTime': x['start'], 'timeZone': tz}, {'dateTime': x['end'], 'timeZone': tz}


def g_find(cal, ev):
    """The event the dashboard means: the Google IDs it was given, checked against this calendar."""
    gid, series = str(ev.get('gid') or ''), str(ev.get('series') or '')
    if not re.fullmatch(r'[\w-]{1,200}', gid):
        return None, 'This event can’t be changed from here.'
    q = urllib.parse.quote(cal, safe='')
    try:
        cur = g_api('GET', f'/calendars/{q}/events/{gid}')
    except RuntimeError:
        return None, 'That event is no longer on the calendar.'
    if ev.get('scope') == 'series' and series and re.fullmatch(r'[\w-]{1,200}', series):
        return {'id': series, 'series': True, 'repeating': True}, ''
    return {'id': gid, 'series': False, 'repeating': bool(cur.get('recurringEventId') or cur.get('recurrence'))}, ''


def g_change(op, ev, changes=None):
    ev, changes = ev or {}, changes or {}
    cal = str(ev.get('calendarId') or '')
    if cal.startswith('g:'):
        cal = cal[2:]
    if not cal or cal != g.get('writeTo'):
        return {'ok': False, 'error': 'Events can only be changed on the calendar chosen for new events.'}
    q = urllib.parse.quote(cal, safe='')
    if op == 'add':
        title = str(ev.get('title') or '').strip()[:200]
        if not title:
            return {'ok': False, 'error': 'The event needs a title.'}
        tz = str(ev.get('timeZone') or '') if TZ_NAME.fullmatch(str(ev.get('timeZone') or '')) else current_tz()
        t = _times(ev, tz)
        if not t:
            return {'ok': False, 'error': 'Check the start and end.'}
        body = {'summary': title, 'location': str(ev.get('location') or '')[:300], 'description': str(ev.get('description') or '')[:4000], 'start': t[0], 'end': t[1]}
        rule = g_rule(str(ev.get('repeat') or ''), str(ev['start'])[:10])
        if rule:
            body['recurrence'] = [rule]
        made = g_api('POST', f'/calendars/{q}/events', body=body)
        return {'ok': True, 'id': made.get('id', '')}
    found, err = g_find(cal, ev)
    if err:
        return {'ok': False, 'error': err}
    if op == 'delete':
        g_api('DELETE', f'/calendars/{q}/events/{found["id"]}')
        return {'ok': True, 'deleted': 'series' if found['series'] else 'occurrence' if found['repeating'] else 'event'}
    if op == 'update':
        cur = g_api('GET', f'/calendars/{q}/events/{found["id"]}')
        tz = str(changes.get('timeZone') or '') if TZ_NAME.fullmatch(str(changes.get('timeZone') or '')) else current_tz()
        if 'title' in changes:
            title = str(changes.get('title') or '').strip()[:200]
            if not title:
                return {'ok': False, 'error': 'The event needs a title.'}
            cur['summary'] = title
        if 'location' in changes:
            cur['location'] = str(changes.get('location') or '')[:300]
        if 'description' in changes:
            cur['description'] = str(changes.get('description') or '')[:4000]
        first = (cur.get('start', {}).get('date') or cur.get('start', {}).get('dateTime', '')[:10])
        if changes.get('times'):
            x = changes['times']
            t = _times(x, tz)
            if not t:
                return {'ok': False, 'error': 'Check the start and end.'}
            if found['series']:     # a whole series keeps its own first day; only the time of day (and length) change
                span = (dt.date.fromisoformat(x['end'][:10]) - dt.date.fromisoformat(x['start'][:10])).days
                end_day = (dt.date.fromisoformat(first) + dt.timedelta(days=span)).isoformat()
                t = ({'date': first}, {'date': end_day}) if x.get('allDay') else (
                    {'dateTime': first + x['start'][10:], 'timeZone': tz}, {'dateTime': end_day + x['end'][10:], 'timeZone': tz})
            else:
                first = x['start'][:10]
            cur['start'], cur['end'] = t
        rep = str(changes.get('repeat') or '')
        if rep and rep != 'keep' and not (found['repeating'] and not found['series']):
            rule = g_rule(rep, first)
            if rule:
                cur['recurrence'] = [rule]
        for k in ('etag', 'htmlLink', 'created', 'updated', 'creator', 'organizer', 'iCalUID', 'sequence', 'kind', 'id'):
            cur.pop(k, None)
        g_api('PUT', f'/calendars/{q}/events/{found["id"]}', body=cur)
        return {'ok': True, 'updated': 'series' if found['series'] else 'occurrence' if found['repeating'] else 'event'}
    return {'ok': False, 'error': 'unknown change'}


def g_signout():
    with g_lock:
        tok = g.get('refresh') or g.get('access')
        for k in ('refresh', 'access', 'expiry', 'email', 'writeTo'):
            g.pop(k, None)
        g_save()
    if tok:
        try:
            _post_form(G_REVOKE, {'token': tok})     # tells Google to forget this screen's access too
        except Exception:
            pass
    g_note['error'] = ''
    log('signed out of Google')
    return {'ok': True}


def g_erase():
    g_signout()
    with g_lock:
        g.clear()
        try:
            os.remove(GOOGLE_FILE)
        except FileNotFoundError:
            pass


# ---- the To Do list (kit 1.8): kept on this Pi. The dashboard sends the whole list after each change. ----
TODO_MAX_BYTES = 600_000
todo_lock = threading.Lock()


def todo_read():
    try:
        with open(TODO_FILE) as f:
            return {'ok': True, 'todo': json.load(f)}
    except FileNotFoundError:
        return {'ok': True, 'todo': None}
    except Exception:
        return {'ok': True, 'todo': None, 'error': 'the saved list couldn’t be read'}


def todo_write(data):
    if not isinstance(data, dict) or not isinstance(data.get('people'), list) or not isinstance(data.get('tasks'), list):
        return {'ok': False, 'error': 'not a To Do list'}
    raw = json.dumps(data)
    if len(raw) > TODO_MAX_BYTES:
        return {'ok': False, 'error': 'the list is too big'}
    with todo_lock:
        tmp = TODO_FILE + '.tmp'
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as f:
            f.write(raw)
        os.replace(tmp, TODO_FILE)
    return {'ok': True}


def todo_erase():
    with todo_lock:
        try:
            os.remove(TODO_FILE)
        except FileNotFoundError:
            pass


def main():
    os.makedirs(HOME, exist_ok=True)
    load_state()
    load_cals()
    music_load()
    g_load()
    thermo_load()
    logo_load()
    if '--install-latest' in sys.argv:   # used once by the installer: fetch and check the newest version, then exit
        check_for_update()
        if state['ready'] and apply_update():
            state['trial'] = None
            save_state()
            print(f'Installed dashboard v{version_of(CURRENT)}')
            return
        sys.exit(state['error'] or 'Could not install the dashboard')
    threading.Thread(target=checker, daemon=True).start()
    threading.Thread(target=watch_trial, daemon=True).start()
    threading.Thread(target=cover_worker, daemon=True).start()
    threading.Thread(target=view_server, daemon=True).start()
    threading.Thread(target=mt_reader, daemon=True).start()
    log(f'Mutiny host {VERSION} on http://127.0.0.1:{PORT}, dashboard v{version_of(CURRENT)}')
    Server(('127.0.0.1', PORT), Handler).serve_forever()


if __name__ == '__main__':
    main()
