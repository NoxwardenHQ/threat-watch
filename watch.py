"""threat-watch: compile a daily feed of exploited vulnerabilities and AI incidents from public sources.

  python3 watch.py data        # writes data/watch.json and data/browsers.json
  python3 feeds.py data        # adds data/feed.json (JSON Feed 1.1) and data/feed.xml (Atom)

Standard library only. A source that fails is skipped; the files are written from what did load.
The same script feeds the threat panel on https://noxwarden.com.
"""
import datetime as dt, json, os, re, sys, urllib.request
import xml.etree.ElementTree as ET

UA = 'noxwarden-threat-watch/1.0 (+https://github.com/NoxwardenHQ/threat-watch)'
KEV = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
EUVD_X = 'https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities'
EUVD_C = 'https://euvdservices.enisa.europa.eu/api/criticalvulnerabilities'
AIID = 'https://incidentdatabase.ai/rss.xml'
CHROME = 'https://versionhistory.googleapis.com/v1/chrome/platforms/win/channels/stable/versions?pageSize=1'
FIREFOX = 'https://product-details.mozilla.org/1.0/firefox_versions.json'
EDGE = 'https://edgeupdates.microsoft.com/api/products'


def get(url, raw=False):
    req = urllib.request.Request(url, headers={'User-Agent': UA, 'Accept': '*/*'})
    with urllib.request.urlopen(req, timeout=40) as r:
        b = r.read()
    return b if raw else json.loads(b)


def clip(s, n=104):
    s = re.sub(r'\s+', ' ', s or '').strip()
    return s if len(s) <= n else s[:n - 1].rsplit(' ', 1)[0].rstrip(',;:—-') + '…'


def euvd_date(s):
    return dt.datetime.strptime(s, '%b %d, %Y, %I:%M:%S %p').date().isoformat()


def cve_of(aliases):
    m = re.search(r'CVE-\d{4}-\d+', aliases or '')
    return m.group(0) if m else ''


def kev(items, used):
    d = get(KEV)
    vs = sorted(d['vulnerabilities'], key=lambda v: (v['dateAdded'], v['cveID']))[-14:]
    for v in vs:
        vendor, product = v['vendorProject'], v['product']
        label = product if product.lower().startswith(vendor.lower()) else f'{vendor} {product}'
        # "Mitel MiCollab OS Command Injection Vulnerability" -> "OS Command Injection"
        known = set(re.sub(r'[()]', ' ', label).lower().split())
        words = re.sub(r'\s*Vulnerability$', '', v['vulnerabilityName']).split()
        while len(words) > 1 and words[0].strip('()').lower() in known:
            words.pop(0)
        name = ' '.join(words)
        ransom = v.get('knownRansomwareCampaignUse') == 'Known'
        items.append({'d': v['dateAdded'], 'k': 'RANSOMWARE' if ransom else 'EXPLOITED', 'w': 1,
                      't': clip(f"{label} — {name} · {v['cveID']}"),
                      'u': f"https://nvd.nist.gov/vuln/detail/{v['cveID']}", 's': 'CISA KEV'})
        used.add(v['cveID'])


def euvd(items, used):
    for url, kind, warn, n in ((EUVD_X, 'EU · EXPLOITED', 1, 6), (EUVD_C, 'CRITICAL', 0, 5)):
        k = 0
        for v in get(url):
            cve = cve_of(v.get('aliases'))
            if cve and cve in used:
                continue
            vendor = ', '.join(x['vendor']['name'] for x in v.get('enisaIdVendor', [])[:1])
            text = v.get('description', '').split('. ')[0]
            # "A vulnerability was found in DrayTek Vigor2960 1.5.1.6" -> "DrayTek Vigor2960 1.5.1.6 — critical vulnerability"
            m = re.match(r'An? (?:\w+ )?(?:vulnerability|flaw|weakness|issue) (?:was|has been|is) (?:found|detected|identified|discovered) in (.+)', text)
            if m:
                text = re.split(r',| up to | before | through ', m.group(1))[0] + (' — actively exploited' if warn else ' — critical vulnerability')
            elif vendor and vendor.lower() not in text.lower():
                text = f'{vendor} — {text}'
            key = ' '.join(text.split()[:2]).lower()
            if key in used:
                continue
            used.add(key)
            score = v.get('baseScore')
            tail = ' · '.join(x for x in (f'CVSS {score}' if score else '', cve or v['id']) if x)
            items.append({'d': euvd_date(v['datePublished']), 'k': kind, 'w': warn,
                          't': clip(text, 80) + ' · ' + tail,
                          'u': f"https://euvd.enisa.europa.eu/vulnerability/{v['id']}", 's': 'ENISA EUVD'})
            used.add(cve)
            k += 1
            if k >= n:
                break


EN = {'the', 'of', 'in', 'to', 'and', 'for', 'by', 'on', 'is', 'are', 'was', 'were', 'has', 'have', 'how', 'why', 'what', 'with',
      'after', 'from', 'over', 'into', 'your', 'its', 'their', 'at', 'agent', 'agents', 'targeted', 'says', 'warn', 'new'}
FOREIGN = {'di', 'del', 'dal', 'con', 'sei', 'il', 'der', 'die', 'das', 'und', 'mit', 'des', 'les', 'une', 'em', 'ao', 'por', 'para'}


def english(title):
    """The feed is in English: skip reports whose headline is in another language."""
    if not re.fullmatch(r"[\x20-\x7E’‘“”—–…]+", title):
        return False
    words = set(re.findall(r"[a-z]+", title.lower()))
    return len(EN & words) >= 2 and not FOREIGN & words


def aiid(items):
    root = ET.fromstring(get(AIID, raw=True))
    seen = set()
    for it in root.iter('item'):
        when = dt.datetime.strptime(it.findtext('pubDate'), '%a, %d %b %Y %H:%M:%S %Z').date().isoformat()
        desc = it.findtext('description') or ''
        m = re.search(r'\((https://incidentdatabase\.ai/cite/(\d+)[^)]*)\)\s*$', desc)
        if m and m.group(2) in seen:  # many reports cite one incident: keep the first
            continue
        if not english(it.findtext('title') or ''):
            continue
        if m:
            seen.add(m.group(2))
        items.append({'d': when, 'k': 'AI INCIDENT', 'w': 1, 't': clip(it.findtext('title')),
                      'u': m.group(1) if m else it.findtext('link'), 's': 'AI Incident Database'})
        if sum(1 for x in items if x['k'] == 'AI INCIDENT') >= 7:
            break


def browsers():
    out = {}
    try:
        out['chrome'] = int(get(CHROME)['versions'][0]['version'].split('.')[0])
    except Exception as e:
        print('chrome:', e)
    try:
        f = get(FIREFOX)
        out['firefox'] = int(f['LATEST_FIREFOX_VERSION'].split('.')[0])
        out['firefox_esr'] = int(f['FIREFOX_ESR'].split('.')[0])
    except Exception as e:
        print('firefox:', e)
    try:
        out['edge'] = int(next(p for p in get(EDGE) if p['Product'] == 'Stable')['Releases'][0]['ProductVersion'].split('.')[0])
    except Exception as e:
        print('edge:', e)
    return out


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')
    items, used, sources = [], set(), []
    for name, fn in (('CISA KEV', lambda: kev(items, used)), ('ENISA EUVD', lambda: euvd(items, used)),
                     ('AI Incident Database', lambda: aiid(items))):
        try:
            fn(); sources.append(name)
        except Exception as e:
            print(name, 'failed:', e)
    items.sort(key=lambda x: x['d'], reverse=True)
    if items:
        json.dump({'updated': now, 'sources': sources, 'items': items[:36]},
                  open(os.path.join(out_dir, 'watch.json'), 'w'), ensure_ascii=False, separators=(',', ':'))
    b = browsers()
    if b:
        b['updated'] = now
        json.dump(b, open(os.path.join(out_dir, 'browsers.json'), 'w'), separators=(',', ':'))
    print(f'watch: {len(items)} items from {sources}; browsers: {b}')


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else 'data')
