import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from saslik.lored import clear_collection, collection_status, refresh_collection


class LoredCollectionTests(unittest.TestCase):
    def test_status_describes_pack_and_derived_files(self):
        with tempfile.TemporaryDirectory() as directory:
            lab = Path(directory)
            root = lab / "state/lored"
            (root / "collection-cache").mkdir(parents=True)
            (root / "ipinfo-cache").mkdir()
            (root / "lore-pack.json").write_text("{}", encoding="utf-8")
            (root / "lore-pack.json.collection-report.json").write_text(
                "{}", encoding="utf-8")
            (root / "collection-cache/source.json").write_text("{}", encoding="utf-8")

            value = collection_status(lab)

        self.assertTrue(value["available"])
        self.assertEqual(2, value["size"])
        self.assertEqual(2, value["generated_files"])
        self.assertEqual(1, value["collection_cache_files"])
        self.assertTrue(value["created_at"].endswith("+00:00"))

    def test_clear_removes_all_outputs_and_caches_but_preserves_token(self):
        with tempfile.TemporaryDirectory() as directory:
            lab = Path(directory)
            root = lab / "state/lored"
            (root / "collection-cache").mkdir(parents=True)
            (root / "ipinfo-cache").mkdir()
            for path in (root / "lore-pack.json",
                         root / "lore-pack.json.geography-report.json",
                         root / "collection-cache/source.json",
                         root / "ipinfo-cache/database.mmdb"):
                path.write_text("data", encoding="utf-8")
            token = root / "ipinfo-token"
            token.write_text("secret", encoding="utf-8")

            value = clear_collection(lab)

            self.assertEqual("secret", token.read_text(encoding="utf-8"))
            self.assertFalse((root / "collection-cache").exists())
            self.assertFalse((root / "ipinfo-cache").exists())
            self.assertEqual([], list(root.glob("lore-pack.json*")))
        self.assertEqual(4, value["removed"])
        self.assertFalse(value["available"])

    @patch("saslik.lored.SystemdComponents")
    def test_refresh_collects_without_privilege(self, components):
        with tempfile.TemporaryDirectory() as directory:
            lab = Path(directory)
            pack = lab / "state/lored/lore-pack.json"
            pack.parent.mkdir(parents=True)
            components.return_value.prepare_lored.side_effect = lambda: pack.write_text(
                "{}", encoding="utf-8")

            refresh_collection(lab, "lab1")

        components.assert_called_once_with(lab, "lab1", devel=True)
        components.return_value.prepare_lored.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
