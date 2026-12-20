"""Turn data/watch.json into standard feeds: data/feed.json (JSON Feed 1.1) and data/feed.xml (Atom 1.0).

  python3 feeds.py data
"""
import hashlib, json, os, sys
import xml.etree.ElementTree as ET

HOME = 'https://github.com/NoxwardenHQ/threat-watch'
RAW = 'https://raw.githubusercontent.com/NoxwardenHQ/threat-watch/main/data/'
TITLE = 'Noxwarden threat watch'
DESC = ('Newly exploited vulnerabilities (CISA KEV, ENISA EUVD), critical EU-catalogued vulnerabilities '
        'and AI incidents (AI Incident Database), compiled daily.')


def item_id(x):
    return 'urn:sha1:' + hashlib.sha1((x['u'] + '|' + x['t']).encode()).hexdigest()


def json_feed(d):
    return {
        'version': 'https://jsonfeed.org/version/1.1', 'title': TITLE, 'description': DESC,
        'home_page_url': HOME, 'feed_url': RAW + 'feed.json', 'language': 'en',
        'authors': [{'name': 'Noxwarden', 'url': 'https://noxwarden.com'}],
        'items': [{'id': item_id(x), 'url': x['u'], 'title': x['t'], 'content_text': f"{x['k']} · {x['s']} · {x['t']}",
                   'date_published': x['d'] + 'T00:00:00Z', 'tags': [x['k'], x['s']]} for x in d['items']],
    }


def atom(d):
    A = 'http://www.w3.org/2005/Atom'
    ET.register_namespace('', A)
    f = ET.Element(f'{{{A}}}feed')
    def sub(parent, tag, text=None, **attrs):
        e = ET.SubElement(parent, f'{{{A}}}{tag}', attrs)
        if text is not None:
            e.text = text
        return e
    sub(f, 'title', TITLE); sub(f, 'subtitle', DESC); sub(f, 'id', HOME)
    sub(f, 'updated', d['updated']); sub(f, 'link', href=HOME); sub(f, 'link', rel='self', href=RAW + 'feed.xml')
    au = sub(f, 'author'); sub(au, 'name', 'Noxwarden'); sub(au, 'uri', 'https://noxwarden.com')
    for x in d['items']:
        e = sub(f, 'entry')
        sub(e, 'id', item_id(x)); sub(e, 'title', x['t']); sub(e, 'link', href=x['u'])
        sub(e, 'updated', x['d'] + 'T00:00:00Z'); sub(e, 'summary', f"{x['k']} · {x['s']}")
        sub(e, 'category', term=x['k']); sub(e, 'category', term=x['s'])
    ET.indent(f)
    return b'<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(f, encoding='utf-8')


def main(out_dir):
    d = json.load(open(os.path.join(out_dir, 'watch.json')))
    json.dump(json_feed(d), open(os.path.join(out_dir, 'feed.json'), 'w'), ensure_ascii=False, indent=1)
    open(os.path.join(out_dir, 'feed.xml'), 'wb').write(atom(d))
    print(f"feeds: {len(d['items'])} items")


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else 'data')
