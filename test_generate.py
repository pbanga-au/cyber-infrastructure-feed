import datetime as dt
import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import generate as g

NOW = dt.datetime(2026, 12, 8, tzinfo=dt.timezone.utc)
FIRST = NOW - dt.timedelta(days=10)
REV = NOW - dt.timedelta(days=2)
CVE = 'CVE-2026-12345'
ARISTA = {'name': 'Vendor A', 'category': 'Network', 'url': 'https://a.example/feed'}
OTHER = {'name': 'Vendor B', 'category': 'Security', 'url': 'https://b.example/feed'}
MSRC = {'name': 'Microsoft Security Response Center', 'category': 'Cloud',
        'url': 'https://api.msrc.microsoft.com/cvrf/v3.0/updates',
        'document_base': 'https://api.msrc.microsoft.com/cvrf/v3.0/cvrf'}
A = 'https://a.example/advisory/123'
A_NEW = 'https://a.example/security/123'
B = 'https://b.example/advisory/456'
MS_GUID = 'https://msrc.microsoft.com/update-guide/vulnerability/' + CVE
DOC = MSRC['document_base'] + '/2026-Nov'
TITLE = f'{CVE}: Advisory'
SELF = 'https://pbanga-au.github.io/cyber-infrastructure-feed/feed.xml'


def entry(url, description, revision=None):
    result = {'title': TITLE, 'link': url, 'summary': description,
              'id': 'stable-advisory-id', 'published_parsed': FIRST.utctimetuple()}
    if revision:
        result['updated_parsed'] = revision.utctimetuple()
    return result


def index(current=REV):
    return {'value': [{'ID': '2026-Nov', 'InitialReleaseDate': FIRST.isoformat(),
                       'CurrentReleaseDate': current.isoformat()}]}


def document(description):
    return {'vulnerability': [{'cve': CVE, 'title': {'value': 'Example update'},
                               'notes': [{'type': 2, 'value': description}],
                               'revisionHistory': [
                                   {'date': FIRST.isoformat()}, {'date': REV.isoformat()}
                               ]}]}


class GeneratorTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name)
        scope = patch.multiple(g, BASE=str(self.path), NOW=NOW)
        scope.start()
        self.addCleanup(scope.stop)
        self.write('sources.json', {'feeds': [ARISTA, OTHER], 'pages': [], 'microsoft': [MSRC]})

    def write(self, name, payload):
        (self.path / name).write_text(json.dumps(payload), encoding='utf-8')

    def read(self, name):
        return json.loads((self.path / name).read_text(encoding='utf-8'))

    def run_feed(self, a=None, b=None, ms_index=None, ms_doc=None):
        # Substitute deterministic HTTP payloads and parsed RSS rows. The
        # production entry point still merges state and writes RSS and status.
        def get(url, **kwargs):
            data = {ARISTA['url']: a, OTHER['url']: b,
                    MSRC['url']: ms_index, DOC: ms_doc}[url]
            if data is None:
                raise RuntimeError('fixture source unavailable')
            return SimpleNamespace(content=data, json=lambda: data, raise_for_status=lambda: None)

        with patch.object(g.SESSION, 'get', side_effect=get) as request, \
                patch.object(g.feedparser, 'parse', side_effect=lambda rows: SimpleNamespace(entries=rows, bozo=False)):
            g.main()
        return [c.args[0] for c in request.call_args_list]

    def items(self):
        return {row.findtext('guid'): row for row in ET.parse(self.path / 'feed.xml').findall('channel/item')}

    def test_revision_vendor_separation_and_legacy_history(self):
        old = {'title': TITLE, 'source': ARISTA['name'], 'category': ARISTA['category'],
               'url': A, 'description': 'Old', 'published': FIRST.isoformat()}
        self.write('state.json', {'items': {'cve:' + CVE: old}, 'pages': {'keep': 'hash'}})
        self.run_feed([entry(A, 'Updated', REV)], [entry(B, 'Distinct')], index(), document('Microsoft text'))
        rows = self.items()
        self.assertEqual(set(rows), {A, B, MS_GUID})
        self.assertIn('Updated', rows[A].findtext('description'))
        state = self.read('state.json')
        self.assertEqual(state['pages'], {'keep': 'hash'})
        stored = state['items'][g.key_of(ARISTA['name'], A)]
        self.assertEqual(stored['published'], FIRST.isoformat())
        self.assertEqual(stored['updated'], REV.isoformat())
        channels = ET.parse(self.path / 'feed.xml')
        self.assertEqual(channels.find('channel/{http://www.w3.org/2005/Atom}link').get('href'), SELF)

    def test_stable_id_and_guid_after_url_change(self):
        self.run_feed([entry(A, 'Initial', FIRST)], None)
        self.run_feed([entry(A_NEW, 'Moved and updated', REV)], None)
        self.assertEqual(set(self.items()), {A})
        self.assertEqual(self.items()[A].findtext('link'), A_NEW)
        self.run_feed([entry(A_NEW, 'Older copy', FIRST)], None)
        self.assertIn('Moved and updated', self.items()[A].findtext('description'))

    def test_revision_without_timestamp_has_no_repeat_churn(self):
        self.run_feed([entry(A, 'Initial')], None)
        with patch.object(g, 'NOW', NOW + dt.timedelta(days=1)):
            self.run_feed([entry(A, 'Changed without source timestamp')], None)
        date = self.items()[A].findtext('pubDate')
        with patch.object(g, 'NOW', NOW + dt.timedelta(days=2)):
            self.run_feed([entry(A, 'Changed without source timestamp')], None)
        self.assertEqual(self.items()[A].findtext('pubDate'), date)

    def test_microsoft_cache_and_outages(self):
        self.run_feed([entry(A, 'Initial')], None, index(), document('Microsoft text'))
        self.assertIn('Microsoft text', self.items()[MS_GUID].findtext('description'))
        calls = self.run_feed(None, None, index())
        self.assertNotIn(DOC, calls)
        self.assertEqual(set(self.items()), {A, MS_GUID})
        failed = self.run_feed(None, None, index(REV + dt.timedelta(days=1)))
        self.assertIn(DOC, failed)
        self.assertIn(MS_GUID, self.items())
        ms_status = next(r for r in self.read('status.json')['source_results'] if r['mode'] == 'cvrf')
        self.assertEqual(ms_status['status'], 'failed')
        self.assertIn('2026-Nov', ms_status['error'])

    def test_distinct_query_ids_survive_tracking_cleanup(self):
        self.assertNotEqual(g.clean_url('https://a.example/notices?id=1'),
                            g.clean_url('https://a.example/notices?id=2'))
        self.assertEqual(g.clean_url('https://a.example/notices?utm_source=rss&id=1'),
                         g.clean_url('https://a.example/notices?id=1'))

    def test_empty_microsoft_document_does_not_become_successfully_cached(self):
        for _ in range(2):
            self.assertIn(DOC, self.run_feed([entry(A, 'Initial')], None, index(), {'Vulnerability': []}))
        self.assertEqual(self.read('state.json')['microsoft_revisions'], {})


if __name__ == '__main__':
    unittest.main()
