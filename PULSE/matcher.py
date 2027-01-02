"""Server-side watchlist matching. Mirrors match(), cpeProduct() and the banner
rules in index.html so that alerts work while no browser tab is open."""
import datetime as dt
import json
import re

import inventory

CATALOG = inventory.current()
NOT_WORD = r'[^\W_]'  # letters and digits, like [\p{L}\p{N}] in JavaScript


def normalize(s):
    return ' '.join(re.sub(r'[_‐‑–-]', ' ', str(s or '').lower()).split())


def product_key(s):
    return re.sub(r'[\s._-]', '', normalize(s))


catalog = {}
for group, names in CATALOG['inventories'].items():
    for name in names.split('|'):
        catalog.setdefault(name, []).append(group)
patterns = {}
for name in catalog:
    for alias in [name, *CATALOG['aliases'].get(name, [])]:
        patterns[normalize(alias)] = name
rx = re.compile('(?<!' + NOT_WORD + ')(?=(' + '|'.join(re.escape(k) for k in sorted(patterns, key=len, reverse=True))
                + ')(?!' + NOT_WORD + '))')
ambiguous = set(CATALOG['ambiguous'])
cpe_names = CATALOG['cpeNames']
cpe_aliases = CATALOG['cpeAliases']
product_index = {product_key(alias): name for alias, name in patterns.items()}
product_index.update(CATALOG['productExtras'])
GO_CONTEXT = re.compile(r'\bGo(?:\s+v?1\.\d+|\s+(?:packages?|modules?|compiler|stdlib|versions?|programs?|applications?|libraries|library)\b)|^Go$', re.M)


def match(x, disabled=(), include_muted=True):
    raw = '\n'.join(str(v) for v in (x.get('product'), x.get('title'), x.get('desc')) if v)
    text = normalize(raw)
    product = normalize(x.get('product'))
    found = []
    for m in rx.finditer(text):
        alias, i = m[1], m.start()
        name = patterns[alias]
        if not include_muted and name in disabled: continue
        tail, before = text[i:], text[:i]
        if name == 'Go' and alias == 'go' and product != 'go' and not GO_CONTEXT.search(raw): continue
        if name == 'file-type' and not re.search(r'\bfile-type\b', raw, re.I) and product != 'file type': continue
        if name == 'PHP' and (before.endswith('.') or re.match(r'php (?:storm|stan|my admin)\b', tail)): continue
        if name == 'Linux Kernel' and re.search(r'(?:wsl2?|wsl 2|windows subsystem for) $', before): continue
        if name == 'NGINX' and before.endswith('ingress '): continue
        if name == 'NGINX Ingress Controller (F5)' and before.endswith('kubernetes '): continue
        if name == 'Kubernetes' and re.match(r'kubernetes (?:nginx ingress controller|ingress nginx)\b', tail): continue
        if name == 'Kubernetes' and before.endswith('cloud on '): continue  # Elastic Cloud on Kubernetes
        if name == 'Microsoft SQL Server' and re.match(r'sql server integration services\b', tail): continue
        if name in ambiguous and name not in raw and alias not in product.split(' ') and product != alias: continue
        if name == 'Visual Studio' and tail.startswith('visual studio code'): continue
        if name == 'Git' and i > 0 and text[i-1:i+3] == '.git': continue
        if name == 'Git' and before.endswith('jenkins '): continue  # Jenkins Git plugins
        if name == 'Fusion' and re.search(r'\bvmware\b', text): continue  # VMware Fusion, not the catalog's Fusion
        if name not in found: found.append(name)
    return found


# A plugin or theme for WordPress, as Patchstack, Wordfence, WPScan and VulDB describe it.
ADDON_TITLE = re.compile(r'^WordPress .+\b(?:plugin|theme)\b', re.I)
ADDON_TEXT = re.compile(r'^.{1,160}?\b(?:WordPress (?:plugin|theme)|(?:plugin|theme)s?\b.{0,40}\b(?:on|for) WordPress)\b', re.I)


ADDON_NAME = re.compile(r'^(?:WordPress|The) (.{1,120}?) (?:WordPress )?(?:plugin|theme)\b', re.I)


alias_list = {}
for _alias, _name in sorted(patterns.items(), key=lambda p: -len(p[0])):
    alias_list.setdefault(_name, []).append(_alias)
FOR_PRODUCT = re.compile(r'\s(?:for|using|with)\s+(?:(?:[\w.+-]+\s+){1,3}(?:and|or|&)\s+)?$')
OWN_PACKAGE = re.compile(r'[-_/](?:server|core|common|libs?|enterprise|community|ce|ee|esr|lts)(?![^\W_])')


def derived(product, name):
    """Somebody else's thing for the product: "Worklogs for Jira", "author nginx-ui", "Airflow Keycloak provider"."""
    for part in product.lower().split(', '):
        longer = []  # "chrome" inside "google chrome" says nothing new
        for alias in alias_list.get(name, ()):
            words = r'[\s_‐‑–-]+'.join(map(re.escape, alias.split(' ')))
            for m in re.finditer(r'(?<![^\W_])' + words + r'(?![^\W_])', part):
                if any(a <= m.start() and m.end() <= b for a, b in longer):
                    continue
                longer.append(m.span())
                before, after = part[:m.start()], part[m.end():]
                if FOR_PRODUCT.search(before) or (before.strip() and re.match(r'\s+provider\b', after)):
                    continue
                inside, more = re.search(r'[\w.][-_/]$', before), re.match(r'[-_/]\w', after)
                # The author's name stands before the package name. Products of the same author stay.
                author = before.rpartition(' ')[0]
                if (inside or more) and not OWN_PACKAGE.match(after) and (inside or author) and product_key(alias) not in product_key(author):
                    continue
                return False
    return True


def product_match(x):
    """Catalog names in the affected product. "Someone's Grafana plugin" is not Grafana:
    for WordPress add-ons the whole name has to match, with or without the vendor."""
    found = [n for n in match({'product': x['product']}) if not derived(x['product'], n)] if x.get('product') else []
    title, desc = str(x.get('title') or ''), str(x.get('desc') or '')
    if not found or not (ADDON_TITLE.search(title) or ADDON_TEXT.search(title) or ADDON_TEXT.search(desc)):
        return found
    parts = [normalize(p) for p in x['product'].split(', ')]
    named = [normalize(m[1]) for m in map(ADDON_NAME.search, (title, desc)) if m]
    exact = {patterns.get(v) for v in [*parts, *(p.partition(' ')[2] for p in parts), *named]}
    return [n for n in found if n in exact]


def cpe_product(c):
    parts = str(c.get('criteria', '')).split(':')
    if len(parts) < 5: return None
    vendor, product = parts[3], parts[4]
    mapped = cpe_aliases.get(vendor + ':' + product)
    if mapped: return mapped
    if vendor == 'microsoft' and re.match(r'windows_server(?:_|$)', product): return 'Windows Server'
    exact = next((n for n, v in cpe_names.items() if v == vendor + ':' + product), None)
    if exact: return exact
    if len(parts) > 10 and parts[10] == 'wordpress' and product_key(vendor) != product_key(product):
        return None  # an add-on named after the product
    name = product_index.get(product_key(product)) or product_index.get(product_key(vendor + ' ' + product))
    return name if name and name not in ambiguous and name not in cpe_names else None


def unique(values):
    return list(dict.fromkeys(values))


class Watchlist:
    """Rules and muted products saved by one browser profile."""

    def __init__(self, saved=None):
        saved = saved if isinstance(saved, dict) else {}
        rules = saved.get('rules') if isinstance(saved.get('rules'), dict) else {}
        groups = rules.get('$groups') if isinstance(rules.get('$groups'), dict) else {}
        mentions = rules.get('$mentions')
        self.mute_mentions = not isinstance(mentions, dict) or mentions.get('mute') is not False
        self.groups = {k: groups.get(k) if isinstance(groups.get(k), dict) else {} for k in ('mine', 'banner')}
        default = rules.get('$default') if isinstance(rules.get('$default'), dict) else {}
        self.default = default.get('banner', 'urgent')
        self.rules = {k: v for k, v in rules.items() if k != '$groups' and isinstance(v, dict)}
        self.disabled = {n for n in saved.get('muted') or [] if isinstance(n, str)}

    def effective(self, name, key, default=None):
        value = self.rules.get(name, {}).get(key)
        if value is not None: return value
        source = next((g for g in reversed(list(self.groups[key])) if g in catalog.get(name, [])), None)
        return self.groups[key][source] if source else ('all' if key == 'mine' else default or self.default)


def gate(rule, x):
    if isinstance(rule, (int, float)) and not isinstance(rule, bool):
        return x.get('score') is not None and x['score'] >= rule
    return rule == 'all' or (rule == 'p0' and x['p'] == 0) or (rule == 'p1' and x['p'] <= 1)


def urgent(x):
    return bool(x.get('kev') or x.get('exploited') or x.get('vcKev') or x.get('exploitCode')
                or (x.get('score') or 0) >= 9 or (x.get('epss') or 0) >= .5)


def classify(x, watch):
    """Return (banner, block_pin, direct names) for a CVE, as applyRules() does."""
    mapped = unique(n for n in map(cpe_product, x.get('cpe') or []) if n)
    names = unique(mapped + match(x))
    direct = unique(mapped + (product_match(x) if names else []))
    label = (x.get('product') or '').strip().lower()
    known = label not in ('', 'na', 'n/a', 'unknown', 'unspecified', 'none', 'not available', 'not applicable', 'not reported', '-')
    mentioned = bool(names and not direct and known)
    product = bool(names)
    critical, high = (x.get('score') or 0) >= 9, (x.get('epss') or 0) >= .5
    exploited = bool(x.get('kev') or x.get('exploited') or x.get('vcKev'))
    code = bool(x.get('exploitCode'))
    x['p'] = 0 if product and exploited else 1 if exploited or high or (product and (critical or code)) else 2
    hot = urgent(x)
    banner = any(n not in watch.disabled and (hot if watch.effective(n, 'banner') == 'urgent' else gate(watch.effective(n, 'banner'), x))
                 for n in (names if mentioned and not watch.mute_mentions else direct))
    if mentioned and watch.mute_mentions:
        return False, True, direct
    block = bool(names) and not banner and not any(n not in watch.disabled and watch.effective(n, 'banner') != 'off' for n in names)
    return banner, block, direct


NEWS_URGENT = re.compile(
    r'\b(?:zero|0)[ -]?days?\b|dnia zerowego|actively exploited|active exploitation|exploited in the wild|under active attack'
    r'|aktywn\w* wykorzystywan\w*|wykorzystywan\w* w atak\w*|emergency (?:patch|update)|out[ -]of[ -]band'
    r'|pilna? aktualizacj\w*|critical (?:flaw|bug|vulnerabilit\w*)|krytyczn\w* (?:luk\w*|podatno\w*|błęd\w*)', re.I)


def published(x):
    value = str(x.get('date') or '')
    try:
        stamp = dt.datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        try:
            from email.utils import parsedate_to_datetime
            stamp = parsedate_to_datetime(value)
        except (TypeError, ValueError):
            return None
    return stamp if stamp.tzinfo else stamp.replace(tzinfo=dt.timezone.utc)


PL_INCIDENT_SOURCES = {'Sekurak', 'CERT Polska PL', 'CERT Polska', 'Niebezpiecznik'}
PL_INCIDENT = re.compile(
    r'\b(?:incydent\w*\s+bezpiecze[ńn]stwa|wyciek(?:ł\w*|[uiyaóoę]\w*)?|'
    r'naruszeni\w*\s+ochrony\s+danych|data\s+(?:breach|leak)\w*|security\s+incident\w*)\b', re.I)

NEWS_TOPICS = {
    'Data breach': r'\b(?:wyciek\w*|naruszeni\w* (?:ochrony )?danych|data (?:breach|leak|exposure|theft)\w*)\b',
    'Security incident': r'\b(?:incydent\w* (?:bezpiecze\w*|cyber\w*)|security incidents?|cyber ?attacks?|cyberatak\w*)\b',
    'Ransomware': r'\b(?:ransomware|ransom demand|okup(?:u|em)?|szyfruj\w* plik\w*)\b',
    'Zero-day': r'\b(?:zero|0)[ -]?days?\b|dnia zerowego',
    'Phishing': r'phish|smish|vishing|wyłudz|podszywa',
    'Malware': r'malware|stealer|trojan|botnet|backdoor|spyware|rootkit|złośliw',
    'Active exploitation': r'actively exploited|active exploitation|exploited in the wild|under active attack|aktyw\w* wykorzystywan',
    'Attacks on Polish companies': r'(?=.*\b(?:polsk\w*|polish|poland)\b)(?=.*\b(?:firm\w*|spółk\w*|przedsiębiorstw\w*|compan\w*|business\w*)\b)(?=.*(?:atak|attack|wyciek|breach|ransomware|incydent|phishing|właman))',
}
TOPIC_PATTERNS = {name: re.compile(pattern, re.I) for name,pattern in NEWS_TOPICS.items()}

def news_preferences(value):
    if not isinstance(value,dict) or value.get('mode') not in ('default','custom'):
        raise ValueError('Invalid news preferences')
    sources=value.get('sources',{})
    topics=value.get('topics',[])
    if not isinstance(sources,dict) or len(sources)>100 or any(len(k)>100 or v not in ('all','filtered') for k,v in sources.items()):
        raise ValueError('Invalid publishers')
    if not isinstance(topics,list) or any(t not in [*NEWS_TOPICS,'Urgent watchlist news'] for t in topics):
        raise ValueError('Invalid categories')
    result=dict(mode=value['mode'],sources=sources,topics=topics)
    for field in ('keywords','exclude'):
        raw=value.get(field,'')
        if not isinstance(raw,str) or len(raw)>1200:raise ValueError('Invalid phrases')
        result[field]=raw
    return result

def contains_phrase(text,raw):
    for phrase in re.split(r'[,\n]',raw):
        phrase=normalize(phrase)
        if phrase and re.search(r'(?<!\w)'+re.escape(phrase)+r'(?!\w)',text):
            return True
    return False

def news_hit(x, watch, max_age_hours=48, preferences=None):
    """Return alert labels for recent publisher incidents or urgent watchlist news."""
    text = ' '.join(str(x.get(k) or '') for k in ('title', 'desc', 'kind'))
    when = published(x)
    if when is None or not dt.timedelta(0) <= dt.datetime.now(dt.timezone.utc) - when <= dt.timedelta(hours=max_age_hours): return []
    custom=preferences and preferences['mode']=='custom'
    if custom:
        sources=preferences['sources']
        modes=[sources.get(src) for src in x.get('links',{})]
        if not any(modes):return []
        normalized=normalize(text)
        if contains_phrase(normalized,preferences['exclude']):return []
        if 'all' in modes:return ['Breaking News']
        if contains_phrase(normalized,preferences['keywords']):return ['Keyword match']
        topics=preferences['topics']
        matches=[name for name,pattern in TOPIC_PATTERNS.items() if name in topics and pattern.search(normalized)]
        if matches:return matches
        if 'Urgent watchlist news' not in topics:return []
    elif PL_INCIDENT_SOURCES.intersection(x.get('links', {})) and PL_INCIDENT.search(text):
        return ['Security incident']
    if not NEWS_URGENT.search(text): return []
    return [n for n in match(x, watch.disabled, include_muted=False) if watch.effective(n, 'banner', 'urgent') != 'off']  # "All software" is about CVEs only
