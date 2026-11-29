"""Message catalog: both languages present, same placeholders, UI dictionaries in sync."""
import pathlib
import re
import unittest

from sysmap.i18n import CATALOG, LANGS, T, _fields, tx

UI_JS = pathlib.Path(__file__).resolve().parents[1] / "sysmap" / "ui" / "static" / "app.js"


class Catalog(unittest.TestCase):
    def test_every_key_has_all_languages(self):
        for key, entry in CATALOG.items():
            for lang in LANGS:
                self.assertTrue(entry.get(lang), f"{key} is missing '{lang}'")

    def test_placeholders_match(self):
        for key, entry in CATALOG.items():
            self.assertEqual(_fields(entry["en"]), _fields(entry["tr"]), key)

    def test_nested_localized_params(self):
        out = T("nec.required", root="App", why=T("anchor.core"))
        self.assertIn("Windows component", out["en"])
        self.assertIn("Windows bileşeni", out["tr"])
        self.assertEqual(tx(out, "tr"), out["tr"])
        self.assertEqual(tx("plain", "tr"), "plain")


class UIDictionary(unittest.TestCase):
    def test_ui_languages_have_same_keys(self):
        src = UI_JS.read_text(encoding="utf-8")
        blocks = {}
        for lang in LANGS:
            m = re.search(rf"^  {lang}: \{{(.*?)^  \}},?$", src, re.S | re.M)
            self.assertIsNotNone(m, f"UI dictionary for '{lang}' not found")
            blocks[lang] = set(re.findall(r"^\s{4}([a-zA-Z_.]+):", m.group(1), re.M))
        self.assertGreater(len(blocks["en"]), 50)
        self.assertEqual(blocks["en"], blocks["tr"])


if __name__ == "__main__":
    unittest.main()
