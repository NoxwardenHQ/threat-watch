import json, os, sys, tempfile, unittest
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import feeds, watch

SAMPLE = {'updated': '2026-12-20T07:37:19Z', 'sources': ['CISA KEV', 'AI Incident Database'], 'items': [
    {'d': '2026-12-19', 'k': 'EXPLOITED', 'w': 1, 't': 'Example Router — OS Command Injection · CVE-2026-0001',
     'u': 'https://nvd.nist.gov/vuln/detail/CVE-2026-0001', 's': 'CISA KEV'},
    {'d': '2026-12-18', 'k': 'AI INCIDENT', 'w': 1, 't': 'Chatbot gives wrong refund policy & customer sues',
     'u': 'https://incidentdatabase.ai/cite/1/', 's': 'AI Incident Database'}]}


class Feeds(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        json.dump(SAMPLE, open(os.path.join(self.dir, 'watch.json'), 'w'))
        feeds.main(self.dir)

    def test_json_feed(self):
        f = json.load(open(os.path.join(self.dir, 'feed.json')))
        self.assertEqual(f['version'], 'https://jsonfeed.org/version/1.1')
        self.assertEqual(len(f['items']), 2)
        self.assertEqual(len({i['id'] for i in f['items']}), 2)
        self.assertTrue(all(i['date_published'].endswith('Z') for i in f['items']))

    def test_atom_parses(self):
        root = ET.parse(os.path.join(self.dir, 'feed.xml')).getroot()
        ns = {'a': 'http://www.w3.org/2005/Atom'}
        self.assertEqual(len(root.findall('a:entry', ns)), 2)
        self.assertIn('&', root.find('a:entry[2]/a:title', ns).text)


class Helpers(unittest.TestCase):
    def test_clip(self):
        self.assertEqual(watch.clip('short'), 'short')
        self.assertTrue(watch.clip('word ' * 60).endswith('…'))
        self.assertLessEqual(len(watch.clip('word ' * 60)), 104)

    def test_english(self):
        self.assertTrue(watch.english('AI chatbot gave wrong advice to the customers of a bank'))
        self.assertFalse(watch.english('Ein Chatbot hat falsche Auskunft gegeben'))


if __name__ == '__main__':
    unittest.main()
