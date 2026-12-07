import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import build_opener, Request

import server


class AuthFlowTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        english_dir = Path(self.temp_dir.name) / "English"
        self.patches = [
            patch.object(server, "ENGLISH_DIR", english_dir),
            patch.object(server, "USERS_ROOT", english_dir / "users"),
            patch.object(server, "USERS_FILE", english_dir / "users.json"),
            patch.object(server, "SESSION_SECRET", b"test-session-secret"),
        ]
        for item in self.patches:
            item.start()

        self.httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.UnifiedHandler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.httpd.server_port}"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join()
        for item in reversed(self.patches):
            item.stop()
        self.temp_dir.cleanup()

    def request(self, path, payload=None, cookie=None):
        headers = {}
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if cookie:
            headers["Cookie"] = cookie
        request = Request(self.base_url + path, data=data, headers=headers)
        try:
            response = build_opener().open(request)
        except HTTPError as error:
            response = error
        raw_body = response.read()
        response.close()
        body = json.loads(raw_body.decode("utf-8"))
        set_cookie = response.headers.get("Set-Cookie", "")
        return response.status, body, set_cookie

    @staticmethod
    def cookie_value(set_cookie):
        return set_cookie.split(";", 1)[0]

    def register(self, username, password):
        status, body, set_cookie = self.request(
            "/api/auth/register",
            {"username": username, "password": password},
        )
        self.assertEqual(status, 201, body)
        return self.cookie_value(set_cookie), body

    def login(self, username, password):
        status, body, set_cookie = self.request(
            "/api/auth/login",
            {"username": username, "password": password},
        )
        self.assertEqual(status, 200, body)
        return self.cookie_value(set_cookie), body

    def test_password_reset_invalidates_existing_sessions_without_changing_role(self):
        admin_cookie, admin = self.register("firstadmin", "start123")
        self.assertEqual(admin["user"]["role"], "admin")
        status, created, _ = self.request(
            "/api/admin/users",
            {"action": "create", "username": "secondadmin", "password": "start123", "role": "admin"},
            admin_cookie,
        )
        self.assertEqual(status, 201, created)
        second_cookie, _ = self.login("secondadmin", "start123")

        status, updated, _ = self.request(
            "/api/admin/users",
            {"action": "update", "username": "secondadmin", "password": "changed123"},
            admin_cookie,
        )
        self.assertEqual(status, 200, updated)
        self.assertEqual(updated["user"]["role"], "admin")

        status, me, _ = self.request("/api/auth/me", cookie=second_cookie)
        self.assertEqual(status, 200)
        self.assertFalse(me["authenticated"])

        new_cookie, user = self.login("secondadmin", "changed123")
        self.assertEqual(user["user"]["role"], "admin")
        status, me, _ = self.request("/api/auth/me", cookie=new_cookie)
        self.assertTrue(me["authenticated"])
        self.assertEqual(me["user"]["role"], "admin")

    def test_admin_cannot_delete_own_account_and_logout_clears_session(self):
        admin_cookie, _ = self.register("firstadmin", "start123")
        status, body, _ = self.request(
            "/api/admin/users",
            {"action": "delete", "username": "firstadmin"},
            admin_cookie,
        )
        self.assertEqual(status, 400)
        self.assertIn("active admin", body["error"])

        status, body, clear_cookie = self.request(
            "/api/auth/logout",
            {},
            admin_cookie,
        )
        self.assertEqual(status, 200)
        self.assertIn("Max-Age=0", clear_cookie)
        status, me, _ = self.request(
            "/api/auth/me",
            cookie=self.cookie_value(clear_cookie),
        )
        self.assertFalse(me["authenticated"])

    def test_auth_endpoint_rejects_non_object_request_bodies(self):
        status, body, _ = self.request("/api/auth/login", [])
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "Request body must be a JSON object.")

    def test_first_signup_becomes_admin_and_app_data_requires_login(self):
        status, me, _ = self.request("/api/auth/me")
        self.assertEqual(status, 200)
        self.assertTrue(me["adminSetupRequired"])
        self.assertEqual(me["accounts"], [])

        status, body, _ = self.request("/api/english/data")
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "Login required.")
        status, body, _ = self.request(
            "/api/english/data",
            {"words": [], "idioms": [], "oldWords": [], "oldIdioms": [], "missingWords": []},
        )
        self.assertEqual(status, 401)

        admin_cookie, first_user = self.register("newadmin", "secure123")
        self.assertEqual(first_user["user"]["role"], "admin")
        status, me, _ = self.request("/api/auth/me")
        self.assertEqual(me["accounts"][0]["username"], "newadmin")
        self.assertEqual(me["accounts"][0]["role"], "admin")
        status, data, _ = self.request("/api/english/data", cookie=admin_cookie)
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])

        user_cookie, second_user = self.register("regularuser", "secure123")
        self.assertEqual(second_user["user"]["role"], "user")
        status, body, _ = self.request("/api/admin/users", cookie=user_cookie)
        self.assertEqual(status, 403)

        self.request("/api/auth/logout", {}, admin_cookie)
        status, body, _ = self.request("/api/english/data")
        self.assertEqual(status, 401)

    def test_migration_removes_only_known_demo_credentials(self):
        server._atomic_write_json(
            server.USERS_FILE,
            {
                "users": [
                    {
                        "username": "admin",
                        "role": "admin",
                        "passwordHash": server._hash_password("admin123"),
                    },
                    {
                        "username": "learner",
                        "role": "user",
                        "passwordHash": server._hash_password("1234"),
                    },
                    {
                        "username": "custom",
                        "role": "user",
                        "passwordHash": server._hash_password("custom123"),
                    },
                    {
                        "username": "existingadmin",
                        "role": "admin",
                        "passwordHash": server._hash_password("owner123"),
                    },
                ]
            },
        )

        migrated = server.ensure_users_store()
        usernames = [user["username"] for user in migrated["users"]]
        self.assertEqual(usernames, ["custom", "existingadmin"])
        self.assertEqual(migrated["authVersion"], 3)
        self.assertEqual(migrated["sharedDataOwner"], "existingadmin")
        self.assertEqual(
            server._active_user_paths("custom")["dir"],
            server._user_dir("existingadmin"),
        )

    def test_all_users_read_and_write_the_admin_owned_english_data(self):
        admin_cookie, _ = self.register("contentadmin", "secure123")
        user_cookie, _ = self.register("contentuser", "secure123")

        admin_data = {
            "words": [{"en": "apple", "hi": "seb"}],
            "oldWords": [],
            "idioms": [],
            "oldIdioms": [],
            "missingWords": [],
        }
        status, saved, _ = self.request(
            "/api/english/data",
            admin_data,
            admin_cookie,
        )
        self.assertEqual(status, 200, saved)

        status, visible_to_user, _ = self.request(
            "/api/english/data",
            cookie=user_cookie,
        )
        self.assertEqual(visible_to_user["data"]["words"], admin_data["words"])

        user_edit = {**admin_data, "words": [{"en": "book", "hi": "kitab"}]}
        status, _, _ = self.request("/api/english/data", user_edit, user_cookie)
        self.assertEqual(status, 200)
        status, visible_to_admin, _ = self.request(
            "/api/english/data",
            cookie=admin_cookie,
        )
        self.assertEqual(visible_to_admin["data"]["words"], user_edit["words"])
        self.assertEqual(
            server._active_user_paths("contentuser")["dir"],
            server._user_dir("contentadmin"),
        )


if __name__ == "__main__":
    unittest.main()
