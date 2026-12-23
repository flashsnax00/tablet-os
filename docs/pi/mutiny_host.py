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

Only Python's standard library and the openssl and nmcli commands, which come with Raspberry Pi OS.
"""
import base64, hashlib, http.server, json, os, re, shutil, socketserver, subprocess, sys, tempfile, threading, time, urllib.error, urllib.parse, urllib.request

VERSION = '1.2'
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

    def body(self):
        n = min(int(self.headers.get('Content-Length') or 0), 10_000)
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
                'wifi': wifi_status(), 'debug': os.path.exists(DEBUG_FLAG), 'calendarLinks': True, 'pair': pair_status()})
        if path == '/api/wifi/scan':
            return self.send(200, wifi_scan())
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
        path, b = self.path.split('?')[0], self.body()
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
        if path == '/api/pair/start':
            return self.send(200, start_pair())
        if path == '/api/pair/stop':
            return self.send(200, stop_pair())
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


def remove_calendar(cid):
    with cal_lock:
        before = len(cals)
        cals[:] = [c for c in cals if c['id'] != cid]
        save_cals()
    cal_cache.pop(cid, None)
    return {'ok': len(cals) < before}


# ---- "Add from your phone": a page on your Wi-Fi, only while the QR code is up, with a one-time code ----
pair = {'active': False, 'code': '', 'expires': 0, 'tries': 0, 'added': [], 'server': None, 'url': ''}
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


def start_pair():
    if pair['active'] and time.time() < pair['expires']:
        pair['expires'] = time.time() + PAIR_SECONDS
        return {'ok': True, 'url': pair['url'], 'code': pair['code'], 'expires': pair['expires']}
    ip = lan_ip()
    if not ip or ip.startswith('127.'):
        return {'ok': False, 'error': 'The Pi isn’t on a Wi-Fi network, so a phone can’t reach it. Use “Paste a link here” instead.'}
    try:
        srv = Server(('0.0.0.0', PAIR_PORT), PairHandler)
    except OSError as e:
        return {'ok': False, 'error': f'Couldn’t open the phone page ({e}).'}
    code = f'{secrets.randbelow(1_000_000):06d}'
    pair.update(active=True, code=code, expires=time.time() + PAIR_SECONDS, tries=0, added=[], server=srv, url=f'http://{ip}:{PAIR_PORT}/add?code={code}')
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
    return {'active': pair['active'], 'expires': pair['expires'], 'added': pair['added']}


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
        if self.path.split('?')[0] in ('/', '/add'):
            page = PHONE_PAGE.replace('__COLORS__', json.dumps(COLORS)).replace('__CODE__', pair['code'][:3] + ' ' + pair['code'][3:])
            return self.send(200, page.encode(), 'text/html; charset=utf-8')
        self.send(404, {'error': 'not found'})

    def do_POST(self):
        if self.path.split('?')[0] != '/add':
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


def main():
    os.makedirs(HOME, exist_ok=True)
    load_state()
    load_cals()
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
    log(f'Mutiny host {VERSION} on http://127.0.0.1:{PORT}, dashboard v{version_of(CURRENT)}')
    Server(('127.0.0.1', PORT), Handler).serve_forever()


if __name__ == '__main__':
    main()
