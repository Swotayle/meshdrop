"""M3.0b: /api/files endpoint tests (HTTP transfer registry over the M2 WS hub)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi.testclient import TestClient

from server.main import app, _transfers

client = TestClient(app)


class TestFiles(unittest.TestCase):
    def setUp(self):
        _transfers.clear()

    def test_files_list_empty(self):
        r = client.get("/api/files")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json(), {"transfers": []})

    def test_files_init_and_get(self):
        r = client.post("/api/files/init", json={
            "file_name": "test.txt",
            "file_size": 1024,
            "from_device_id": "dev-a",
            "to_device_id": "dev-b",
        })
        self.assertEqual(r.status_code, 201, r.text)
        data = r.json()
        self.assertIn("transfer_id", data)
        self.assertEqual(data["status"], "offered")

        tid = data["transfer_id"]
        r2 = client.get(f"/api/files/{tid}")
        self.assertEqual(r2.status_code, 200)
        body = r2.json()
        self.assertEqual(body["transfer_id"], tid)
        self.assertEqual(body["file_name"], "test.txt")
        self.assertEqual(body["file_size"], 1024)
        self.assertEqual(body["status"], "offered")
        self.assertEqual(body["from_device_id"], "dev-a")
        self.assertEqual(body["to_device_id"], "dev-b")

    def test_files_init_missing_fields(self):
        r = client.post("/api/files/init", json={"file_name": "x"})
        self.assertEqual(r.status_code, 400)

        r = client.post("/api/files/init", json={})
        self.assertEqual(r.status_code, 400)

    def test_files_get_not_found(self):
        r = client.get("/api/files/does-not-exist")
        self.assertEqual(r.status_code, 404)


if __name__ == "__main__":
    unittest.main()
