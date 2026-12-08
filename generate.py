#!/usr/bin/env python3
"""Generate a public RSS 2.0 feed from official/vendor RSS and monitored pages.
Pages are monitored by content hash; on changes a link-only alert is emitted.
"""
import calendar
import datetime as dt
import email.utils
import hashlib
import html
import json
import os
import re
import tempfile
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
import xml.etree.ElementTree as ET
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
import feedparser
import requests
from bs4 import BeautifulSoup

BASE = os.path.dirname(os.path.abspath(__file__))
NOW = dt.datetime.now(dt.timezone.utc)
HEADERS = {'User-Agent': 'CyberInfrastructureFeed/1.0 (+public GitHub Pages RSS aggregator)'}
SESSION = requests.Session()
SESSION.headers.update(HEADERS)
SESSION.mount("https://", HTTPAdapter(max_retries=Retry(total=2, backoff_factor=0.6, status_forcelist=[429, 500, 502, 503, 504])))

def read_json(name, default):
    try:
        with open(os.path.join(BASE, name), encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return default

def save_json(name, data):
    path = os.path.join(BASE, name)
    fd, tmp = tempfile.mkstemp(dir=BASE)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)

def date_of(entry, attr):
    value = entry.get(attr)
    if value:
        try:
            return dt.datetime.fromtimestamp(calendar.timegm(value), dt.timezone.utc)
        except (ValueError, OverflowError):
            pass
    return None


def parse_date(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = dt.datetime.fromisoformat(value.replace('Z', '+00:00'))
        return parsed.astimezone(dt.timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)
    except (ValueError, OverflowError):
        return None


def sane_date(value):
    return min(value, NOW) if value and value <= NOW + dt.timedelta(days=1) else None


def clean_url(url):
    try:
        p = urlsplit(url)
        query = urlencode(sorted((k, v) for k, v in parse_qsl(p.query, keep_blank_values=True)
                                 if not k.lower().startswith('utm_') and k.lower() not in {'gclid', 'fbclid'}))
        return urlunsplit((p.scheme.lower(), p.netloc.lower(), p.path.rstrip('/') or '/', query, ''))
    except ValueError:
        return url


def key_of(source, url):
    # A CVE can have independent advisories from multiple vendors.
    return 'advisory:' + json.dumps([source, clean_url(url)], ensure_ascii=False, separators=(',', ':'))


def activity_date(item):
    return item.get('updated') or item['published']


def restore_items(old_items):
    restored = {}
    for key, item in old_items.items():
        new_key = key if key.startswith('page:') else key_of(item['source'], item['url'])
        if new_key not in restored or activity_date(item) > activity_date(restored[new_key]):
            restored[new_key] = item
    return restored


def upsert(items, source, url, title, description, published=None, revised=None, advisory_id=None, aliases=None):
    key = key_of(source['name'], url)
    alias = (source['name'], advisory_id) if aliases is not None and advisory_id else None
    previous_key = key if key in items or not alias else aliases.get(alias, key)
    previous = items.get(previous_key)
    published = sane_date(published)
    revised = sane_date(revised)
    activity = max((value for value in (published, revised) if value), default=None)
    if not previous and activity and activity < NOW - dt.timedelta(days=60):
        return
    item = {'title': title, 'url': url, 'source': source['name'], 'category': source['category'],
            'published': (published or revised or NOW).isoformat(),
            'description': description}
    if revised and revised > (published or revised):
        item['updated'] = revised.isoformat()
    if previous:
        old_revision = parse_date(previous.get('revision'))
        if old_revision and revised and revised < old_revision:
            return
        changed = previous_key != key or any(item[k] != previous.get(k)
                                              for k in ('title', 'description', 'category'))
        newer = revised and revised > (old_revision or parse_date(activity_date(previous)))
        if not changed and not newer:
            if alias:
                previous['advisory_id'] = advisory_id
                aliases[alias] = key
            return
        item['published'] = previous['published']
        item['guid'] = previous.get('guid', previous['url'])
        old_activity = parse_date(activity_date(previous))
        # Some RSS sources revise text without publishing a revision timestamp.
        effective = revised if newer else NOW if changed else old_activity
        item['updated'] = max(old_activity, effective).isoformat()
        if old_revision and not revised:
            revised = old_revision
    if revised:
        item['revision'] = revised.isoformat()
    if alias:
        item['advisory_id'] = advisory_id
        aliases[alias] = key
    elif previous and previous.get('advisory_id'):
        item['advisory_id'] = previous['advisory_id']
    if previous_key != key:
        items.pop(previous_key, None)
    items[key] = item


def field(obj, name, default=None):
    # Microsoft CVRF JSON is seen with both PascalCase and camelCase field names.
    if not isinstance(obj, dict):
        return default
    name = name.casefold()
    return next((value for key, value in obj.items() if key.casefold() == name), default)


def plain(value, limit):
    if isinstance(value, dict):
        value = field(value, 'Value', '')
    return BeautifulSoup(str(value or ''), 'html.parser').get_text(' ', strip=True)[:limit]


def json_get(url):
    response = SESSION.get(url, headers={'Accept': 'application/json'}, timeout=(8, 25))
    response.raise_for_status()
    return response.json()


def microsoft_updates(source, items, cached):
    payload = json_get(source['url'])
    rows = payload.get('value') if isinstance(payload, dict) else payload
    if not isinstance(rows, list) or not rows:
        raise ValueError('Microsoft CVRF update index returned no entries')
    cutoff = NOW - dt.timedelta(days=60)
    documents = []
    # Inspect documents revised in the feed retention window, even if first issued earlier.
    for row in rows:
        if not isinstance(row, dict):
            continue
        doc_id = field(row, 'ID')
        initial = sane_date(parse_date(field(row, 'InitialReleaseDate')))
        current = sane_date(parse_date(field(row, 'CurrentReleaseDate'))) or initial
        if isinstance(doc_id, str) and re.fullmatch(r'[A-Za-z0-9_-]+', doc_id) and current and current >= cutoff:
            documents.append((current, doc_id, initial))
    if not documents:
        raise ValueError('Microsoft CVRF update index returned no recent documents')
    count = 0
    errors = []
    new_cache = {}
    # Fetch oldest first so the newest document wins when a CVE occurs twice.
    for current, doc_id, initial in sorted(documents, key=lambda doc: (doc[0], doc[1])):
        version = current.isoformat()
        if cached.get(doc_id) == version:
            new_cache[doc_id] = version
            continue
        try:
            doc = json_get(source['document_base'].rstrip('/') + '/' + doc_id)
            vulnerabilities = field(doc, 'Vulnerability')
            if not isinstance(vulnerabilities, list) or not vulnerabilities:
                raise ValueError('no vulnerability records')
            found = 0
            for vuln in vulnerabilities:
                if not isinstance(vuln, dict):
                    continue
                cve = str(field(vuln, 'CVE', '')).upper()
                if not re.fullmatch(r'CVE-\d{4}-\d{4,}', cve):
                    continue
                title = plain(field(vuln, 'Title'), 200)
                if not title:
                    continue
                if cve not in title.upper():
                    title = f'{cve}: {title}'
                notes = field(vuln, 'Notes') or []
                description = next((plain(note, 700) for note in notes
                                    if isinstance(note, dict) and
                                    (field(note, 'Type') in (2, '2', 'Description') or
                                     str(field(note, 'Title', '')).lower() == 'description')), '')
                history = field(vuln, 'RevisionHistory') or []
                if isinstance(history, dict):
                    history = field(history, 'Revision') or []
                revision_dates = [sane_date(parse_date(field(rev, 'Date'))) for rev in history
                                  if isinstance(rev, dict)]
                revision_dates = sorted(value for value in revision_dates if value)
                first = revision_dates[0] if revision_dates else initial or current
                revised = revision_dates[-1] if len(revision_dates) > 1 else None
                url = 'https://msrc.microsoft.com/update-guide/vulnerability/' + cve
                upsert(items, source, url, title, description or 'Microsoft Security Update Guide advisory.',
                       first, revised)
                found += 1
            if not found:
                raise ValueError('no Microsoft CVE records found')
            count += found
            new_cache[doc_id] = version
        except Exception as exc:
            if doc_id in cached:
                new_cache[doc_id] = cached[doc_id]
            errors.append(f'{doc_id}: {str(exc)[:120]}')
    return new_cache, count, errors


def main():
    config = read_json('sources.json', {'feeds': [], 'pages': []})
    state = read_json('state.json', {'items': {}, 'pages': {}})
    old_items = state.get('items', {})
    old_pages = state.get('pages', {})
    items = restore_items(old_items)
    aliases = {(item['source'], item['advisory_id']): key for key, item in items.items()
               if item.get('advisory_id')}
    microsoft_cache = state.get('microsoft_revisions', {})
    failures = []
    results = []
    successful = 0
    for source in config['feeds']:
        try:
            r = SESSION.get(source['url'], timeout=(8, 25))
            r.raise_for_status()
            parsed = feedparser.parse(r.content)
            if not parsed.entries:
                raise ValueError('No RSS/Atom entries returned')
            if parsed.bozo and not parsed.entries:
                raise ValueError('Malformed RSS/Atom feed')
            successful += 1
            results.append({'source':source['name'],'mode':'rss','status':'ok','entries_available':len(parsed.entries)})
            for e in parsed.entries[:60]:
                title = BeautifulSoup(e.get('title', ''), 'html.parser').get_text(' ', strip=True)[:240]
                url = e.get('link', '')
                if not title or not url.startswith('https://'):
                    continue
                upsert(items, source, url, title, plain(e.get('summary'), 700),
                       date_of(e, 'published_parsed'), date_of(e, 'updated_parsed'),
                       str(e.get('id') or ''), aliases)
        except Exception as exc:
            failures.append(f"{source['name']}: {str(exc)[:160]}")
            results.append({'source':source['name'],'mode':'rss','status':'failed','error':str(exc)[:160]})
    for source in config.get('microsoft', []):
        try:
            microsoft_cache, count, errors = microsoft_updates(source, items, microsoft_cache)
            if errors:
                raise ValueError('; '.join(errors))
            successful += 1
            results.append({'source': source['name'], 'mode': 'cvrf', 'status': 'ok',
                            'entries_processed': count,
                            'note': 'Unchanged Microsoft documents are skipped'})
        except Exception as exc:
            failures.append(f"{source['name']}: {str(exc)[:160]}")
            results.append({'source': source['name'], 'mode': 'cvrf', 'status': 'failed',
                            'error': str(exc)[:160]})
    for source in config['pages']:
        try:
            r = SESSION.get(source['url'], timeout=(8, 25))
            r.raise_for_status()
            soup = BeautifulSoup(r.text, 'html.parser')
            for tag in soup(['script', 'style', 'nav', 'footer', 'header']):
                tag.decompose()
            main_content = soup.find('main') or soup.find('article') or soup.body or soup
            content = re.sub(r'\s+', ' ', main_content.get_text(' ', strip=True))[:100000]
            if len(content) < 100:
                raise ValueError('Page content unavailable or too short')
            digest = hashlib.sha256(content.encode()).hexdigest()
            previous = old_pages.get(source['url'])
            if previous and previous != digest:
                key = 'page:' + hashlib.sha256((source['url'] + digest).encode()).hexdigest()[:24]
                items[key] = {'title': source['name'] + ' — official page changed (review required)',
                              'url': source['url'], 'source': source['name'], 'category': source['category'],
                              'published': NOW.isoformat(),
                              'description': 'A monitored official page changed. This is a change notification, not a verified new security advisory.'}
            old_pages[source['url']] = digest
            successful += 1
            results.append({'source':source['name'],'mode':'page-change','status':'ok','changed':bool(previous and previous != digest),'note':'Page monitoring only; no individual advisories extracted'})
        except Exception as exc:
            failures.append(f"{source['name']}: {str(exc)[:160]}")
            results.append({'source':source['name'],'mode':'page-change','status':'failed','error':str(exc)[:160]})
    if successful == 0 and not items:
        raise RuntimeError('No sources available; refusing to publish an empty feed')
    cutoff = NOW - dt.timedelta(days=60)
    items = {k: v for k, v in items.items() if dt.datetime.fromisoformat(activity_date(v)) >= cutoff}
    ordered = sorted(items.values(), key=activity_date, reverse=True)[:300]
    ET.register_namespace('atom', 'http://www.w3.org/2005/Atom')
    rss = ET.Element('rss', version='2.0')
    channel = ET.SubElement(rss, 'channel')
    for tag, val in [('title', 'Cybersecurity & IT Infrastructure Intelligence'),
                     ('link', 'https://pbanga-au.github.io/cyber-infrastructure-feed/'),
                     ('description', 'Security, cloud, network, PKI and infrastructure advisories from official and selected news sources.'),
                     ('language', 'en'), ('lastBuildDate', email.utils.format_datetime(NOW))]:
        ET.SubElement(channel, tag).text = val
    ET.SubElement(channel, '{http://www.w3.org/2005/Atom}link',
                  {'href': 'https://pbanga-au.github.io/cyber-infrastructure-feed/feed.xml', 'rel': 'self', 'type': 'application/rss+xml'})
    for i in ordered:
        node = ET.SubElement(channel, 'item')
        for tag, val in [('title', i['title']), ('link', i['url']), ('guid', i.get('guid', i['url'])),
                         ('description', f"[{i['category']}] {i['source']}: {i['description']}"),
                         ('pubDate', email.utils.format_datetime(dt.datetime.fromisoformat(activity_date(i)))),
                         ('category', i['category'])]:
            el = ET.SubElement(node, tag)
            if tag == 'guid':
                el.set('isPermaLink', 'false')
            el.text = val
    ET.indent(rss)
    ET.ElementTree(rss).write(os.path.join(BASE, 'feed.xml'), encoding='utf-8', xml_declaration=True)
    save_json('state.json', {'items': items, 'pages': old_pages, 'microsoft_revisions': microsoft_cache})
    with open(os.path.join(BASE, 'status.json'), 'w', encoding='utf-8') as f:
        json.dump({'last_run_utc': NOW.isoformat(), 'sources_successful': successful, 'failures': failures, 'items_published': len(ordered), 'source_results': results, 'feed_sources':len(config['feeds']), 'page_monitors':len(config['pages']), 'cvrf_sources':len(config.get('microsoft', [])), 'note':'Page-monitor success means page readable, not that advisories were extracted'}, f, indent=2)
    print(f'Published {len(ordered)} items; {successful} sources succeeded; {len(failures)} failed')
    for failure in failures:
        print('WARNING:', failure)

if __name__ == '__main__':
    main()
