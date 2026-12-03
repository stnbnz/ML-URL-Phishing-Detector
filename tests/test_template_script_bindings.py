from html.parser import HTMLParser
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "templates" / "index.html"


class IdCollector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()

    def handle_starttag(self, tag, attrs):
        for key, value in attrs:
            if key == "id" and value:
                self.ids.add(value)


class TemplateScriptBindingsTest(unittest.TestCase):
    def test_all_javascript_id_lookups_resolve_to_elements(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        parser = IdCollector()
        parser.feed(source)
        lookups = set(re.findall(r'\$\(\s*["\']([^"\']+)["\']\s*\)', source))
        missing = lookups - parser.ids
        self.assertEqual(missing, set(), f"JavaScript references missing HTML ids: {sorted(missing)}")


if __name__ == "__main__":
    unittest.main()
