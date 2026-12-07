import copy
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
            server._user_dir("custom"),
        )
        self.assertEqual(
            server._active_user_paths("existingadmin")["dir"],
            server._user_dir("existingadmin"),
        )

    def test_user_edits_are_personal_and_latest_admin_changes_are_inherited(self):
        admin_cookie, _ = self.register("contentadmin", "secure123")
        user_cookie, _ = self.register("contentuser", "secure123")

        admin_data = {
            "words": [{"en": "apple", "hi": "seb", "sentence": "Initial admin sentence"}],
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

        server._atomic_write_json(
            server._user_dir("contentuser") / "vocab.json",
            {"words": [{"en": "legacy", "hi": "purana"}], "oldWords": []},
        )
        status, visible_to_user, _ = self.request(
            "/api/english/data",
            cookie=user_cookie,
        )
        self.assertIn(admin_data["words"][0], visible_to_user["data"]["words"])
        self.assertIn({"en": "legacy", "hi": "purana"}, visible_to_user["data"]["words"])

        user_data = copy.deepcopy(visible_to_user["data"])
        personal_apple = next(item for item in user_data["words"] if item["en"] == "apple")
        user_data["words"] = [
            item for item in user_data["words"] if item["en"] != "apple"
        ]
        personal_apple["hi"] = "user translation"
        personal_apple["cats"] = ["Hard"]
        user_data["oldWords"].append(personal_apple)
        user_data["words"].append({"en": "book", "hi": "kitab"})
        status, saved_user, _ = self.request("/api/english/data", user_data, user_cookie)
        self.assertEqual(status, 200, saved_user)
        self.assertEqual(saved_user["data"]["oldWords"], [personal_apple])
        self.assertIn({"en": "book", "hi": "kitab"}, saved_user["data"]["words"])

        status, visible_to_admin, _ = self.request(
            "/api/english/data",
            cookie=admin_cookie,
        )
        self.assertEqual(visible_to_admin["data"]["words"], admin_data["words"])
        self.assertEqual(visible_to_admin["data"]["oldWords"], [])
        self.assertNotIn({"en": "book", "hi": "kitab"}, visible_to_admin["data"]["words"])
        self.assertNotIn({"en": "legacy", "hi": "purana"}, visible_to_admin["data"]["words"])

        updated_admin_data = {
            **admin_data,
            "words": [
                {"en": "apple", "hi": "admin translation", "sentence": "Updated by admin"},
                {"en": "orange", "hi": "santara"},
            ],
        }
        status, _, _ = self.request("/api/english/data", updated_admin_data, admin_cookie)
        self.assertEqual(status, 200)

        stale_user_data = copy.deepcopy(saved_user["data"])
        next(item for item in stale_user_data["words"] if item["en"] == "book")["hi"] = (
            "user's book translation"
        )
        status, merged_user, _ = self.request("/api/english/data", stale_user_data, user_cookie)
        self.assertEqual(status, 200, merged_user)
        merged_data = merged_user["data"]
        apple = next(item for item in merged_data["oldWords"] if item["en"] == "apple")
        self.assertEqual(apple["hi"], "user translation")
        self.assertEqual(apple["cats"], ["Hard"])
        self.assertEqual(apple["sentence"], "Updated by admin")
        self.assertIn({"en": "orange", "hi": "santara"}, merged_data["words"])
        self.assertIn({"en": "book", "hi": "user's book translation"}, merged_data["words"])

        merged_data["words"] = [item for item in merged_data["words"] if item["en"] != "orange"]
        status, _, _ = self.request("/api/english/data", merged_data, user_cookie)
        self.assertEqual(status, 200)
        status, user_after_delete, _ = self.request("/api/english/data", cookie=user_cookie)
        self.assertEqual(status, 200)
        self.assertNotIn({"en": "orange", "hi": "santara"}, user_after_delete["data"]["words"])
        status, admin_after_delete, _ = self.request("/api/english/data", cookie=admin_cookie)
        self.assertEqual(status, 200)
        self.assertIn({"en": "orange", "hi": "santara"}, admin_after_delete["data"]["words"])

        admin_without_apple = {
            **updated_admin_data,
            "words": [{"en": "orange", "hi": "santara"}],
        }
        status, _, _ = self.request("/api/english/data", admin_without_apple, admin_cookie)
        self.assertEqual(status, 200)
        status, user_after_admin_delete, _ = self.request("/api/english/data", cookie=user_cookie)
        self.assertEqual(status, 200)
        personal_apple = next(
            item for item in user_after_admin_delete["data"]["oldWords"]
            if item["en"] == "apple"
        )
        self.assertEqual(personal_apple["hi"], "user translation")

        admin_question = {
            "id": "admin-question",
            "category": "Admin",
            "question": "Admin question?",
            "options": ["A", "B"],
            "answer": 0,
            "explanation": "Initial explanation",
            "pool": "new",
        }
        status, _, _ = self.request(
            "/api/english/error-sentences",
            {"errorQuestions": [admin_question], "moreQuestions": []},
            admin_cookie,
        )
        self.assertEqual(status, 200)
        status, user_questions, _ = self.request(
            "/api/english/error-sentences",
            cookie=user_cookie,
        )
        personal_question = dict(user_questions["errorQuestions"][0])
        personal_question["pool"] = "old"
        local_question = {
            "id": "user-question",
            "category": "Personal",
            "question": "User question?",
            "options": ["C", "D"],
            "answer": 1,
            "explanation": "",
            "pool": "new",
        }
        status, saved_questions, _ = self.request(
            "/api/english/error-sentences",
            {"errorQuestions": [personal_question, local_question], "moreQuestions": []},
            user_cookie,
        )
        self.assertEqual(status, 200, saved_questions)
        status, admin_questions, _ = self.request(
            "/api/english/error-sentences",
            cookie=admin_cookie,
        )
        self.assertEqual(status, 200)
        self.assertEqual(admin_questions["errorQuestions"], [admin_question])

        updated_admin_question = {**admin_question, "explanation": "Updated by admin"}
        new_admin_question = {
            "id": "admin-question-2",
            "category": "Admin",
            "question": "Another admin question?",
            "options": ["E", "F"],
            "answer": 0,
            "explanation": "",
            "pool": "new",
        }
        status, _, _ = self.request(
            "/api/english/error-sentences",
            {"errorQuestions": [updated_admin_question, new_admin_question], "moreQuestions": []},
            admin_cookie,
        )
        self.assertEqual(status, 200)
        status, merged_questions, _ = self.request(
            "/api/english/error-sentences",
            cookie=user_cookie,
        )
        self.assertEqual(status, 200)
        local_admin_question = next(
            item for item in merged_questions["errorQuestions"]
            if item["id"] == "admin-question"
        )
        self.assertEqual(local_admin_question["pool"], "old")
        self.assertEqual(local_admin_question["explanation"], "Updated by admin")
        self.assertIn(new_admin_question, merged_questions["errorQuestions"])
        self.assertIn(local_question, merged_questions["errorQuestions"])
        self.assertEqual(
            server._active_user_paths("contentuser")["dir"],
            server._user_dir("contentuser"),
        )


if __name__ == "__main__":
    unittest.main()
