import sqlite3
import tempfile
import unittest
from pathlib import Path

from saslik.capture_cleanup import clear_workspace_captures


class CaptureCleanupTests(unittest.TestCase):
    def test_removes_capture_data_but_preserves_workspace_state(self):
        with tempfile.TemporaryDirectory() as directory:
            lab = Path(directory)
            viewer = lab / "state/pcap-viewer"
            captures = viewer / "captures"
            prescan = viewer / "prescan/generation"
            smithproxy = lab / "state/smithproxy-data"
            captures.mkdir(parents=True)
            prescan.mkdir(parents=True)
            smithproxy.mkdir(parents=True)

            (captures / "imported.pcapng").write_bytes(b"capture")
            (captures / "imported.pcapng.source.json").write_text("{}")
            (prescan / "index.json").write_text("{}")
            (smithproxy / "live.pcapng").write_bytes(b"live")
            (smithproxy / "nbr-default.json").write_text("{}")
            (viewer / "storage.token").write_text("secret")
            (viewer / "offline-ipinfo").mkdir()
            external = lab / "must-survive.pcapng"
            external.write_bytes(b"external")
            (captures / "external-link.pcapng").symlink_to(external)

            database = sqlite3.connect(viewer / "library.sqlite3")
            database.executescript(
                """
                PRAGMA foreign_keys=ON;
                CREATE TABLE capture_archives (id INTEGER PRIMARY KEY, name TEXT);
                CREATE TABLE capture_sources (
                    capture_id INTEGER REFERENCES capture_archives(id) ON DELETE CASCADE
                );
                CREATE TABLE saved_filters (name TEXT PRIMARY KEY);
                INSERT INTO capture_archives VALUES (1, 'imported');
                INSERT INTO capture_sources VALUES (1);
                INSERT INTO saved_filters VALUES ('http');
                """
            )
            database.commit()
            database.close()

            result = clear_workspace_captures(lab)

            self.assertEqual(1, result["catalog_rows_removed"])
            self.assertEqual(1, result["smithproxy_captures_removed"])
            self.assertFalse(any(captures.iterdir()))
            self.assertFalse(any((viewer / "prescan").iterdir()))
            self.assertFalse((smithproxy / "live.pcapng").exists())
            self.assertTrue((smithproxy / "nbr-default.json").exists())
            self.assertTrue((viewer / "storage.token").exists())
            self.assertTrue((viewer / "offline-ipinfo").exists())
            self.assertEqual(b"external", external.read_bytes())

            database = sqlite3.connect(viewer / "library.sqlite3")
            self.assertEqual(0, database.execute("SELECT COUNT(*) FROM capture_archives").fetchone()[0])
            self.assertEqual(0, database.execute("SELECT COUNT(*) FROM capture_sources").fetchone()[0])
            self.assertEqual("http", database.execute("SELECT name FROM saved_filters").fetchone()[0])
            database.close()


if __name__ == "__main__":
    unittest.main()
