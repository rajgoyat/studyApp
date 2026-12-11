"""Unified server for English, GK, Math and Reasoning apps with Local User & Admin support.

Run from this folder with: python server.py
Open: http://0.0.0.0:8000
"""

from datetime import datetime, timezone
import argparse
import copy
import hashlib
import hmac
import importlib.util
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import sys
import threading
from urllib.parse import parse_qs, unquote, urlparse

ROOT = Path(__file__).resolve().parent


def load_module(name, path):
    if not path.exists():
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


MATH = load_module("unified_math_server", ROOT / "Math" / "server.py")
REASONING = load_module("unified_reasoning_server", ROOT / "Reasoning" / "server.py")
GK = load_module("unified_gk_server", ROOT / "G.K App" / "server.py")
SUBJECTS = {
    "english": ROOT / "English",
    "gk": ROOT / "G.K App",
    "math": ROOT / "Math",
    "reasoning": ROOT / "Reasoning",
}

ENGLISH_DIR = ROOT / "English"
USERS_ROOT = ENGLISH_DIR / "users"
USERS_FILE = ENGLISH_DIR / "users.json"
SESSION_SECRET_FILE = ENGLISH_DIR / ".local_session_secret"

AUTH_LOCK = threading.Lock()
_ENGLISH_DELETED_LOCK = threading.Lock()
_ENGLISH_DATA_LOCK = threading.Lock()

USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{2,32}$")
COOKIE_NAME = "study_hub_session"


def _now_iso():
    return datetime.now(timezone.utc).isoformat()


def _get_session_secret():
    ENGLISH_DIR.mkdir(parents=True, exist_ok=True)
    env_secret = os.environ.get("LOCAL_STUDY_SESSION_SECRET", "").strip()
    if env_secret:
        return env_secret.encode("utf-8")
    if SESSION_SECRET_FILE.exists():
        val = SESSION_SECRET_FILE.read_text(encoding="utf-8").strip()
        if val:
            return val.encode("utf-8")
    generated = secrets.token_hex(32)
    SESSION_SECRET_FILE.write_text(generated, encoding="utf-8")
    return generated.encode("utf-8")


SESSION_SECRET = _get_session_secret()


def _hash_password(password: str, salt: str | None = None) -> str:
    salt_hex = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt_hex.encode("utf-8"),
        120_000,
    )
    return f"{salt_hex}${dk.hex()}"


def _verify_password(password: str, stored_hash: str) -> bool:
    if (
        not isinstance(password, str)
        or not password
        or not isinstance(stored_hash, str)
        or "$" not in stored_hash
    ):
        return False
    salt_hex, expected_hex = stored_hash.split("$", 1)
    actual = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt_hex.encode("utf-8"),
        120_000,
    ).hex()
    return hmac.compare_digest(actual, expected_hex)


def _sign_token(username: str, password_hash: str) -> str:
    payload = username.strip().lower()
    signed_payload = f"{payload}.{password_hash}"
    sig = hmac.new(SESSION_SECRET, signed_payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def _verify_token(token: str, users: list[dict]) -> str | None:
    if not token or "." not in token:
        return None
    username, sig = token.rsplit(".", 1)
    user = next(
        (item for item in users if isinstance(item, dict) and item.get("username") == username),
        None,
    )
    if not user:
        return None
    signed_payload = f"{username}.{user.get('passwordHash', '')}"
    expected = hmac.new(SESSION_SECRET, signed_payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return username if hmac.compare_digest(sig, expected) else None


def _atomic_write_json(target: Path, document):
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = target.with_name(f".{target.name}.{secrets.token_hex(4)}.tmp")
    try:
        temp.write_text(
            json.dumps(document, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        temp.replace(target)
    finally:
        if temp.exists():
            try:
                temp.unlink()
            except OSError:
                pass


def _read_json_object(path: Path):
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path.name} must contain a JSON object")
    return data


def _sanitize_username(raw_name: str) -> str:
    name = str(raw_name or "").strip().lower()
    if not USERNAME_RE.match(name):
        raise ValueError("Username 2-32 chars ka hona chahiye (letters, numbers, ., _, -).")
    return name


def _user_dir(username: str) -> Path:
    safe = _sanitize_username(username)
    return USERS_ROOT / safe


def _seed_user_files_from_base(user_dir: Path):
    """Copy initial English JSON banks into a new local user's directory if present."""
    user_dir.mkdir(parents=True, exist_ok=True)
    seed_pairs = [
        (ENGLISH_DIR / "vocab.json", user_dir / "vocab.json", {"words": [], "oldWords": []}),
        (ENGLISH_DIR / "idioms.json", user_dir / "idioms.json", {"idioms": [], "oldIdioms": []}),
        (ENGLISH_DIR / "missing.json", user_dir / "missing.json", {"missingWords": []}),
        (
            ENGLISH_DIR / "error_sentences.json",
            user_dir / "error_sentences.json",
            {"errorQuestions": [], "moreQuestions": []},
        ),
        (
            ENGLISH_DIR / "deleted_items.json",
            user_dir / "deleted_items.json",
            {"deletedItems": []},
        ),
    ]
    for src, dst, fallback in seed_pairs:
        if dst.exists():
            continue
        if src.exists():
            _atomic_write_json(dst, json.loads(src.read_text(encoding="utf-8")))
        else:
            _atomic_write_json(dst, fallback)


def ensure_users_store():
    """Create an empty local account store and migrate seeded demo accounts."""
    ENGLISH_DIR.mkdir(parents=True, exist_ok=True)
    USERS_ROOT.mkdir(parents=True, exist_ok=True)

    if USERS_FILE.exists():
        doc = _read_json_object(USERS_FILE)
        users = doc.get("users")
        if not isinstance(users, list):
            raise ValueError('users.json field "users" must be an array')
        if doc.get("authVersion", 0) < 2:
            demo_passwords = {"admin": "admin123", "learner": "1234"}
            doc["users"] = [
                user for user in users
                if not (
                    isinstance(user, dict)
                    and user.get("username") in demo_passwords
                    and _verify_password(
                        demo_passwords[user["username"]],
                        user.get("passwordHash", ""),
                    )
                )
            ]
            doc["defaultUser"] = None
            doc["authVersion"] = 2
        if doc.get("authVersion", 0) < 3:
            first_admin = next(
                (
                    user for user in doc["users"]
                    if isinstance(user, dict) and user.get("role") == "admin"
                ),
                None,
            )
            doc["sharedDataOwner"] = first_admin.get("username") if first_admin else None
            doc["authVersion"] = 3
            _atomic_write_json(USERS_FILE, doc)
        for user in doc["users"]:
            if isinstance(user, dict) and user.get("username"):
                _seed_user_files_from_base(_user_dir(user["username"]))
        return doc

    empty_doc = {
        "defaultUser": None,
        "authVersion": 3,
        "sharedDataOwner": None,
        "users": [],
    }
    _atomic_write_json(USERS_FILE, empty_doc)
    return empty_doc


def _public_user(user_obj: dict) -> dict:
    uname = user_obj["username"]
    doc = ensure_users_store()
    udir = _user_dir(doc.get("sharedDataOwner") or uname)
    vocab_count = 0
    idiom_count = 0
    try:
        vdoc = json.loads((udir / "vocab.json").read_text(encoding="utf-8"))
        if isinstance(vdoc, dict):
            vocab_count = len(vdoc.get("words", [])) + len(vdoc.get("oldWords", []))
    except Exception:
        pass
    try:
        idoc = json.loads((udir / "idioms.json").read_text(encoding="utf-8"))
        if isinstance(idoc, dict):
            idiom_count = len(idoc.get("idioms", [])) + len(idoc.get("oldIdioms", []))
    except Exception:
        pass

    return {
        "username": uname,
        "displayName": user_obj.get("displayName") or uname,
        "role": user_obj.get("role", "user"),
        "createdAt": user_obj.get("createdAt", ""),
        "stats": {
            "vocabTotal": vocab_count,
            "idiomsTotal": idiom_count,
        },
    }


def list_local_users() -> list[dict]:
    with AUTH_LOCK:
        doc = ensure_users_store()
        return [_public_user(u) for u in doc.get("users", []) if isinstance(u, dict)]


def authenticate_user(username: str, password: str) -> dict | None:
    uname = _sanitize_username(username)
    with AUTH_LOCK:
        doc = ensure_users_store()
        for u in doc.get("users", []):
            if u.get("username") == uname and _verify_password(password, u.get("passwordHash", "")):
                _seed_user_files_from_base(_user_dir(uname))
                return _public_user(u)
    return None


def register_local_user(username: str, password: str, display_name: str = "", role: str = "user") -> dict:
    uname = _sanitize_username(username)
    pwd = str(password or "")
    if len(pwd) < 4:
        raise ValueError("Password kam se kam 4 characters ka hona chahiye.")
    clean_display = str(display_name or "").strip() or uname

    with AUTH_LOCK:
        doc = ensure_users_store()
        users = doc.get("users", [])
        if any(u.get("username") == uname for u in users):
            raise ValueError(f'User "{uname}" pehle se maujood hai.')
        has_admin = any(u.get("role") == "admin" for u in users if isinstance(u, dict))
        clean_role = "admin" if role == "admin" or not has_admin else "user"
        record = {
            "username": uname,
            "displayName": clean_display,
            "role": clean_role,
            "passwordHash": _hash_password(pwd),
            "createdAt": _now_iso(),
        }
        users.append(record)
        doc["users"] = users
        if clean_role == "admin" and not doc.get("sharedDataOwner"):
            doc["sharedDataOwner"] = uname
        doc["authVersion"] = 3
        _atomic_write_json(USERS_FILE, doc)
        _seed_user_files_from_base(_user_dir(uname))
        return _public_user(record)


def admin_update_user(target_username: str, new_password: str | None = None, new_role: str | None = None, display_name: str | None = None) -> dict:
    uname = _sanitize_username(target_username)
    with AUTH_LOCK:
        doc = ensure_users_store()
        users = doc.get("users", [])
        for u in users:
            if u.get("username") == uname:
                if new_password:
                    if not isinstance(new_password, str):
                        raise ValueError("Password text format mein hona chahiye.")
                    if len(new_password) < 4:
                        raise ValueError("Password kam se kam 4 characters ka hona chahiye.")
                    u["passwordHash"] = _hash_password(new_password)
                if new_role in ("admin", "user"):
                    if u.get("role") == "admin" and new_role != "admin":
                        admin_count = sum(1 for item in users if item.get("role") == "admin")
                        if admin_count <= 1:
                            raise ValueError("Kam se kam ek admin account rehna zaroori hai.")
                    u["role"] = new_role
                if display_name is not None and str(display_name).strip():
                    u["displayName"] = str(display_name).strip()
                _atomic_write_json(USERS_FILE, doc)
                return _public_user(u)
        raise FileNotFoundError(f'User "{uname}" nahi mila.')


def admin_delete_user(target_username: str) -> str:
    uname = _sanitize_username(target_username)
    with AUTH_LOCK:
        doc = ensure_users_store()
        users = doc.get("users", [])
        found = next((u for u in users if u.get("username") == uname), None)
        if not found:
            raise FileNotFoundError(f'User "{uname}" nahi mila.')
        if found.get("role") == "admin":
            admin_count = sum(1 for item in users if item.get("role") == "admin")
            if admin_count <= 1:
                raise ValueError("Aakhiri admin account delete nahi kiya ja sakta.")
        doc["users"] = [u for u in users if u.get("username") != uname]
        _atomic_write_json(USERS_FILE, doc)
        return uname


def _english_paths(directory: Path):
    return {
        "dir": directory,
        "vocab": directory / "vocab.json",
        "idioms": directory / "idioms.json",
        "missing": directory / "missing.json",
        "error_sentences": directory / "error_sentences.json",
        "deleted": directory / "deleted_items.json",
    }


def _user_role(username: str | None) -> str | None:
    if not username:
        return None
    clean_username = _sanitize_username(username)
    doc = ensure_users_store()
    user = next(
        (
            item for item in doc.get("users", [])
            if isinstance(item, dict) and item.get("username") == clean_username
        ),
        None,
    )
    return user.get("role", "user") if user else "user"


def _shared_english_paths():
    doc = ensure_users_store()
    owner = doc.get("sharedDataOwner")
    if not owner:
        owner = next(
            (
                user.get("username") for user in doc.get("users", [])
                if isinstance(user, dict) and user.get("role") == "admin"
            ),
            None,
        )
    if owner:
        user_dir = _user_dir(owner)
        _seed_user_files_from_base(user_dir)
        return _english_paths(user_dir)
    return _english_paths(ENGLISH_DIR)


def _personal_english_paths(username: str):
    user_dir = _user_dir(username)
    user_dir.mkdir(parents=True, exist_ok=True)
    return _english_paths(user_dir)


def _active_user_paths(username: str | None):
    if not username:
        return _english_paths(ENGLISH_DIR)
    if _user_role(username) == "admin":
        return _shared_english_paths()
    return _personal_english_paths(username)


def _english_array(payload, key):
    value = payload.get(key)
    if not isinstance(value, list):
        raise ValueError(f'English "{key}" must be an array')
    return value


def _read_english_pool_file(path, primary_key, old_key=None):
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        return list(data), []
    if not isinstance(data, dict):
        raise ValueError(f"{path.name} must contain a JSON object or array")
    primary = data.get(primary_key, [])
    old_items = data.get(old_key, []) if old_key else []
    if not isinstance(primary, list):
        raise ValueError(f'{path.name} field "{primary_key}" must be an array')
    if old_key and not isinstance(old_items, list):
        raise ValueError(f'{path.name} field "{old_key}" must be an array')
    return list(primary), list(old_items)


def _validate_english_data(data):
    for key in ("words", "idioms", "oldWords", "oldIdioms", "missingWords"):
        if not isinstance(data.get(key), list):
            raise ValueError(f'English data "{key}" must be an array')
    for key in ("words", "idioms", "oldWords", "oldIdioms"):
        for index, item in enumerate(data[key], start=1):
            if not isinstance(item, dict):
                raise ValueError(f'English data "{key}" item {index} must be an object')
    for index, item in enumerate(data["missingWords"], start=1):
        if not isinstance(item, str):
            raise ValueError(f'English missingWords item {index} must be a string')
    return data


_MISSING = object()


def _copy_merge_value(value):
    return _MISSING if value is _MISSING else copy.deepcopy(value)


def _record_identity(item):
    for field in ("identity", "id", "en", "idiom", "phrase", "word", "question"):
        value = item.get(field)
        if value is not None and str(value).strip():
            return f"{field}:{str(value).strip().casefold()}"
    return "json:" + json.dumps(item, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _indexed_records(items):
    indexed = {}
    occurrences = {}
    for item in items:
        identity = _record_identity(item)
        occurrence = occurrences.get(identity, 0)
        occurrences[identity] = occurrence + 1
        indexed[f"{identity}#{occurrence}"] = item
    return indexed


def _three_way_merge(base, local, latest):
    if local == base:
        return _copy_merge_value(latest)
    if latest == base:
        return _copy_merge_value(local)

    if base is _MISSING:
        if local is _MISSING:
            return _copy_merge_value(latest)
        if latest is _MISSING:
            return _copy_merge_value(local)
        return _copy_merge_value(local)

    if local is _MISSING:
        return _MISSING
    if latest is _MISSING:
        return _MISSING if local == base else _copy_merge_value(local)

    if isinstance(base, dict) and isinstance(local, dict) and isinstance(latest, dict):
        merged = {}
        keys = set(base) | set(local) | set(latest)
        for key in keys:
            value = _three_way_merge(
                base.get(key, _MISSING),
                local.get(key, _MISSING),
                latest.get(key, _MISSING),
            )
            if value is not _MISSING:
                merged[key] = value
        return merged

    if all(isinstance(value, list) for value in (base, local, latest)):
        if all(isinstance(item, dict) for values in (base, local, latest) for item in values):
            base_items = _indexed_records(base)
            local_items = _indexed_records(local)
            latest_items = _indexed_records(latest)
            order = list(latest_items)
            order.extend(key for key in local_items if key not in latest_items)
            order.extend(key for key in base_items if key not in local_items and key not in latest_items)
            merged = []
            for key in order:
                value = _three_way_merge(
                    base_items.get(key, _MISSING),
                    local_items.get(key, _MISSING),
                    latest_items.get(key, _MISSING),
                )
                if value is not _MISSING:
                    merged.append(value)
            return merged

    return _copy_merge_value(local)


def _pooled_records(data, pools):
    records = []
    occurrences = {}
    for pool in pools:
        for item in data.get(pool, []):
            identity = _record_identity(item)
            occurrence = occurrences.get(identity, 0)
            occurrences[identity] = occurrence + 1
            records.append({
                "identity": f"{identity}#{occurrence}",
                "pool": pool,
                "item": copy.deepcopy(item),
            })
    return records


def _merge_pooled_items(base, local, latest, pools):
    merged = _three_way_merge(
        _pooled_records(base, pools),
        _pooled_records(local, pools),
        _pooled_records(latest, pools),
    )
    result = {pool: [] for pool in pools}
    for record in merged:
        result[record["pool"]].append(record["item"])
    return result


def _merge_string_items(base, local, latest):
    def keyed(items):
        return {item.casefold(): item for item in items}

    merged = _three_way_merge(keyed(base), keyed(local), keyed(latest))
    return sorted(merged.values(), key=str.casefold)


def _merge_english_data(base, local, latest):
    merged = {}
    for pools in (("words", "oldWords"), ("idioms", "oldIdioms")):
        merged.update(_merge_pooled_items(base, local, latest, pools))
    merged["missingWords"] = _merge_string_items(
        base["missingWords"],
        local["missingWords"],
        latest["missingWords"],
    )
    return _validate_english_data(merged)


def _overlay_legacy_pooled_items(shared, legacy, pools):
    shared_records = _pooled_records(shared, pools)
    legacy_records = _pooled_records(legacy, pools)
    by_identity = {record["identity"]: record for record in shared_records}
    for record in legacy_records:
        by_identity[record["identity"]] = record
    result = {pool: [] for pool in pools}
    for record in by_identity.values():
        result[record["pool"]].append(record["item"])
    return result


def _overlay_legacy_english_data(shared, legacy):
    merged = {}
    for pools in (("words", "oldWords"), ("idioms", "oldIdioms")):
        merged.update(_overlay_legacy_pooled_items(shared, legacy, pools))
    missing = {item.casefold(): item for item in shared["missingWords"]}
    for item in legacy["missingWords"]:
        missing[item.casefold()] = item
    merged["missingWords"] = sorted(missing.values(), key=str.casefold)
    return _validate_english_data(merged)


def _read_english_data(paths):
    words, old_words = _read_english_pool_file(paths["vocab"], "words", "oldWords")
    idioms, old_idioms = _read_english_pool_file(paths["idioms"], "idioms", "oldIdioms")
    missing_words, _ = _read_english_pool_file(paths["missing"], "missingWords")
    return _validate_english_data({
        "words": words,
        "oldWords": old_words,
        "idioms": idioms,
        "oldIdioms": old_idioms,
        "missingWords": missing_words,
    })


def _read_legacy_english_data(username):
    paths = _personal_english_paths(username)
    defaults = {
        "words": [], "oldWords": [], "idioms": [], "oldIdioms": [], "missingWords": [],
    }
    for filename, key, old_key in (
        ("vocab", "words", "oldWords"),
        ("idioms", "idioms", "oldIdioms"),
        ("missing", "missingWords", None),
    ):
        path = paths[filename]
        if path.exists():
            values, old_values = _read_english_pool_file(path, key, old_key)
            defaults[key] = values
            if old_key:
                defaults[old_key] = old_values
    return _validate_english_data(defaults)


def _personal_bank_state(username, bank, shared):
    paths = _personal_english_paths(username)
    state_path = paths["dir"] / f"personal_english_{bank}.json"
    if state_path.exists():
        state = _read_json_object(state_path)
        if state.get("schemaVersion") != 1:
            raise ValueError(f"{state_path.name} has an unsupported schema version")
        base = state.get("base")
        data = state.get("data")
        if not isinstance(base, dict) or not isinstance(data, dict):
            raise ValueError(f"{state_path.name} must contain base and data objects")
        if bank == "data":
            _validate_english_data(base)
            _validate_english_data(data)
        else:
            _validate_english_question_banks(base)
            _validate_english_question_banks(data)
        return state_path, {"schemaVersion": 1, "base": base, "data": data}

    if bank == "data":
        legacy = _read_legacy_english_data(username)
        data = _overlay_legacy_english_data(shared, legacy)
    else:
        legacy_path = paths["error_sentences"]
        legacy = _read_json_object(legacy_path) if legacy_path.exists() else {
            "errorQuestions": [], "moreQuestions": [],
        }
        data = _overlay_legacy_question_banks(shared, legacy)

    state = {"schemaVersion": 1, "base": copy.deepcopy(shared), "data": data}
    _atomic_write_json(state_path, state)
    return state_path, state


def _default_english_documents(paths):
    return {
        paths["vocab"]: {"words": [], "oldWords": []},
        paths["idioms"]: {"idioms": [], "oldIdioms": []},
        paths["missing"]: {"missingWords": []},
    }


def ensure_english_data_files(username: str | None = None):
    paths = _active_user_paths(username)
    _ensure_english_data_files_at(paths)


def _ensure_english_data_files_at(paths):
    paths["dir"].mkdir(parents=True, exist_ok=True)
    for path, document in _default_english_documents(paths).items():
        if not path.exists():
            _atomic_write_json(path, document)


def ensure_english_error_sentences_file(username: str | None = None):
    paths = _active_user_paths(username)
    paths["dir"].mkdir(parents=True, exist_ok=True)
    if not paths["error_sentences"].exists():
        _atomic_write_json(paths["error_sentences"], {"errorQuestions": [], "moreQuestions": []})


def _validate_english_error_question(item, label="question"):
    if not isinstance(item, dict):
        raise ValueError(f"Each Error Sentences {label} must be a JSON object")
    question = str(item.get("question", "")).strip()
    if not question:
        raise ValueError(f'Error Sentences {label} requires a non-empty "question"')
    options = item.get("options")
    if not isinstance(options, list) or not 2 <= len(options) <= 8:
        raise ValueError(f"Error Sentences {label} must contain 2 to 8 options")
    if any(not isinstance(option, str) or not option.strip() for option in options):
        raise ValueError(f"Error Sentences {label} contains an empty or invalid option")
    answer = item.get("answer")
    if isinstance(answer, bool) or not isinstance(answer, int) or not 0 <= answer < len(options):
        raise ValueError(f"Error Sentences {label} has an invalid correct-answer index")
    sub_questions = item.get("subQuestions", [])
    if sub_questions is None:
        sub_questions = []
    if not isinstance(sub_questions, list):
        raise ValueError(f'Error Sentences {label} field "subQuestions" must be an array')
    if len(sub_questions) > 50:
        raise ValueError(f"Error Sentences {label} cannot contain more than 50 sub-questions")
    for index, sub_question in enumerate(sub_questions, start=1):
        if isinstance(sub_question, dict) and sub_question.get("subQuestions"):
            raise ValueError("Nested subQuestions inside an Error Sentences sub-question are not supported")
        _validate_english_error_question(sub_question, f"sub-question {index}")
    return item


def _validate_english_question_banks(document):
    if not isinstance(document, dict):
        raise ValueError("English MCQ data must be a JSON object")
    error_questions = document.get("errorQuestions", [])
    more_questions = document.get("moreQuestions", [])
    if not isinstance(error_questions, list):
        raise ValueError('error_sentences.json field "errorQuestions" must be an array')
    if not isinstance(more_questions, list):
        raise ValueError('error_sentences.json field "moreQuestions" must be an array')
    for index, item in enumerate(error_questions, start=1):
        _validate_english_error_question(item, f"question {index}")
    for index, item in enumerate(more_questions, start=1):
        _validate_english_error_question(item, f"More question {index}")
    return {
        "errorQuestions": error_questions,
        "moreQuestions": more_questions,
    }


def _read_english_question_banks(paths):
    ensure_english_error_sentences_file_for_paths(paths)
    document = _read_json_object(paths["error_sentences"])
    return _validate_english_question_banks(document)


def ensure_english_error_sentences_file_for_paths(paths):
    paths["dir"].mkdir(parents=True, exist_ok=True)
    if not paths["error_sentences"].exists():
        _atomic_write_json(paths["error_sentences"], {"errorQuestions": [], "moreQuestions": []})


def _legacy_overlay_list(shared, legacy):
    merged = _indexed_records(shared)
    merged.update(_indexed_records(legacy))
    return list(merged.values())


def _overlay_legacy_question_banks(shared, legacy):
    shared = _validate_english_question_banks(shared)
    legacy = _validate_english_question_banks(legacy)
    return {
        "errorQuestions": _legacy_overlay_list(shared["errorQuestions"], legacy["errorQuestions"]),
        "moreQuestions": _legacy_overlay_list(shared["moreQuestions"], legacy["moreQuestions"]),
    }


def _global_english_paths(username):
    if username:
        return _shared_english_paths()
    return _english_paths(ENGLISH_DIR)


def load_english_question_banks(username: str | None = None):
    with _ENGLISH_DATA_LOCK:
        shared_paths = _global_english_paths(username)
        shared = _read_english_question_banks(shared_paths)
        if username and _user_role(username) != "admin":
            state_path, state = _personal_bank_state(username, "questions", shared)
            merged = _validate_english_question_banks(
                _three_way_merge(state["base"], state["data"], shared)
            )
            state = {"schemaVersion": 1, "base": copy.deepcopy(shared), "data": merged}
            _atomic_write_json(state_path, state)
            return merged
        return shared


def persist_english_question_banks(payload, username: str | None = None):
    if not isinstance(payload, dict):
        raise ValueError("English MCQ payload must be a JSON object")
    with _ENGLISH_DATA_LOCK:
        shared_paths = _global_english_paths(username)
        shared = _read_english_question_banks(shared_paths)
        is_personal = bool(username and _user_role(username) != "admin")
        if is_personal:
            state_path, state = _personal_bank_state(username, "questions", shared)
            effective = _validate_english_question_banks(
                _three_way_merge(state["base"], state["data"], shared)
            )
            client_data = _validate_english_question_banks({
                "errorQuestions": payload.get("errorQuestions", effective["errorQuestions"]),
                "moreQuestions": payload.get("moreQuestions", effective["moreQuestions"]),
            })
            document = _validate_english_question_banks(
                _three_way_merge(state["data"], client_data, effective)
            )
            state = {"schemaVersion": 1, "base": copy.deepcopy(shared), "data": document}
            _atomic_write_json(state_path, state)
            return document

        document = _validate_english_question_banks({
            "errorQuestions": payload.get("errorQuestions", shared["errorQuestions"]),
            "moreQuestions": payload.get("moreQuestions", shared["moreQuestions"]),
        })
        _atomic_write_json(shared_paths["error_sentences"], document)
        return document


def append_english_deleted(payload, username: str | None = None):
    items = payload.get("items") if isinstance(payload, dict) else None
    if not isinstance(items, list):
        raise ValueError('Deleted-items payload "items" must be an array')
    clean = [
        item for item in items
        if isinstance(item, dict) and item.get("kind") and "item" in item
    ]
    paths = _active_user_paths(username)
    paths["dir"].mkdir(parents=True, exist_ok=True)
    with _ENGLISH_DELETED_LOCK:
        document = {"deletedItems": []}
        if paths["deleted"].exists():
            loaded = json.loads(paths["deleted"].read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("deletedItems"), list):
                document = loaded
        document["deletedItems"].extend(clean)
        _atomic_write_json(paths["deleted"], document)
    return len(clean), len(document["deletedItems"])


def load_english_data(username: str | None = None):
    with _ENGLISH_DATA_LOCK:
        shared_paths = _global_english_paths(username)
        _ensure_english_data_files_at(shared_paths)
        shared = _read_english_data(shared_paths)
        if username and _user_role(username) != "admin":
            state_path, state = _personal_bank_state(username, "data", shared)
            data = _merge_english_data(state["base"], state["data"], shared)
            state = {"schemaVersion": 1, "base": copy.deepcopy(shared), "data": data}
            _atomic_write_json(state_path, state)
            return data
        return shared


def persist_english_data(payload, username: str | None = None):
    if not isinstance(payload, dict):
        raise ValueError("English data must be a JSON object")
    data = {
        "words": _english_array(payload, "words"),
        "idioms": _english_array(payload, "idioms"),
        "oldWords": _english_array(payload, "oldWords"),
        "oldIdioms": _english_array(payload, "oldIdioms"),
        "missingWords": _english_array(payload, "missingWords"),
    }
    _validate_english_data(data)
    with _ENGLISH_DATA_LOCK:
        shared_paths = _global_english_paths(username)
        _ensure_english_data_files_at(shared_paths)
        shared = _read_english_data(shared_paths)
        if username and _user_role(username) != "admin":
            state_path, state = _personal_bank_state(username, "data", shared)
            effective = _merge_english_data(state["base"], state["data"], shared)
            data = _merge_english_data(state["data"], data, effective)
            state = {"schemaVersion": 1, "base": copy.deepcopy(shared), "data": data}
            _atomic_write_json(state_path, state)
            return data

        _atomic_write_json(shared_paths["vocab"], {"words": data["words"], "oldWords": data["oldWords"]})
        _atomic_write_json(shared_paths["idioms"], {"idioms": data["idioms"], "oldIdioms": data["oldIdioms"]})
        _atomic_write_json(shared_paths["missing"], {"missingWords": data["missingWords"]})
        return data


class UnifiedHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        self.static_root = ROOT
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def _get_current_session_user(self) -> dict | None:
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return None
        jar = SimpleCookie()
        try:
            jar.load(raw_cookie)
        except Exception:
            return None
        morsel = jar.get(COOKIE_NAME)
        if not morsel:
            return None
        with AUTH_LOCK:
            doc = ensure_users_store()
            username = _verify_token(morsel.value, doc.get("users", []))
            if not username:
                return None
            for u in doc.get("users", []):
                if u.get("username") == username:
                    return _public_user(u)
        return None

    def _active_english_username(self) -> str | None:
        user = self._get_current_session_user()
        return user["username"] if user else None

    def _require_admin(self) -> dict:
        user = self._get_current_session_user()
        if not user:
            raise PermissionError("Login required.")
        if user.get("role") != "admin":
            raise PermissionError("Admin access required.")
        return user

    def _set_session_cookie(self, username: str):
        with AUTH_LOCK:
            doc = ensure_users_store()
            user = next(
                (item for item in doc.get("users", []) if item.get("username") == username),
                None,
            )
        if not user:
            raise FileNotFoundError(f'User "{username}" nahi mila.')
        token = _sign_token(username, user.get("passwordHash", ""))
        return f"{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000"

    def _clear_session_cookie(self):
        return f"{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"

    def translate_path(self, path):
        if self.static_root != ROOT:
            relative = unquote(urlparse(path).path).lstrip("/")
            return str(self.static_root / relative)
        return super().translate_path(path)

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def send_json(self, status, payload, extra_headers=None):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)
        except ConnectionError:
            return

    def subject_from_request(self):
        path = urlparse(self.path).path.strip("/")
        if path.startswith("api/english/"):
            return "english"

        gk_api_paths = {
            "api/health",
            "api/gk-manager-data",
            "api/current-user-questions",
            "api/user-static-questions",
            "api/static-source-files",
            "api/date-images",
            "api/changes",
            "api/current-question-create",
            "api/current-question-create-bulk",
            "api/static-question-create",
            "api/static-question-create-bulk",
            "api/date-image-save",
            "api/date-image-delete",
            "api/gk-bulk-delete",
            "api/gk-question-image",
            "api/question-update",
            "api/saved-test-ids",
        }
        if path in gk_api_paths:
            return "gk"

        first = path.split("/", 1)[0].lower() if path else ""
        if first in SUBJECTS:
            return first

        referer = self.headers.get("Referer", "")
        referer_path = urlparse(referer).path.strip("/")
        first = referer_path.split("/", 1)[0].lower() if referer_path else ""
        return first if first in SUBJECTS else None

    def select_static_root(self):
        subject = self.subject_from_request()
        path = urlparse(self.path).path
        if subject and path.strip("/").split("/", 1)[0].lower() == subject:
            remainder = path.strip("/").split("/", 1)
            default_file = "MathQuizApp.html" if subject in ("math", "reasoning") else "index.html"
            self.path = "/" + (remainder[1] if len(remainder) == 2 else default_file)
            self.static_root = SUBJECTS[subject]
        elif path == "/":
            # If root index.html is missing, default to English app
            if not (ROOT / "index.html").exists() and (ENGLISH_DIR / "index.html").exists():
                self.static_root = ENGLISH_DIR
            self.path = "/index.html"
        elif subject and subject in SUBJECTS:
            self.static_root = SUBJECTS[subject]

    def serve_html_with_scripts(self):
        if not self.static_root or self.static_root == ROOT:
            return False
        file_path = Path(self.translate_path(self.path))
        if file_path.suffix.lower() not in (".html", ".htm") or not file_path.is_file():
            return False
        html = file_path.read_text(encoding="utf-8", errors="replace")
        if (ROOT / "language.js").exists() and "/language.js" not in html:
            tag = '<script src="/language.js"></script>\n'
            index = html.lower().rfind("</body>")
            html = html + tag if index == -1 else html[:index] + tag + html[index:]
        body = html.encode("utf-8")
        try:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except ConnectionError:
            pass
        return True

    def do_GET(self):
        path = urlparse(self.path).path
        subject = self.subject_from_request()

        if path.startswith("/api/") and path != "/api/auth/me":
            if not self._get_current_session_user():
                self.send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"ok": False, "error": "Login required."},
                )
                return

        if path == "/api/auth/me":
            ensure_users_store()
            user = self._get_current_session_user()
            doc = ensure_users_store()
            users = doc.get("users", [])
            self.send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "authenticated": bool(user),
                    "user": user,
                    "accounts": [
                        {
                            "username": u["username"],
                            "displayName": u.get("displayName") or u["username"],
                            "role": u.get("role", "user"),
                        }
                        for u in users
                        if isinstance(u, dict)
                    ],
                    "adminSetupRequired": not any(
                        isinstance(u, dict) and u.get("role") == "admin"
                        for u in users
                    ),
                },
            )
            return

        if path == "/api/admin/users":
            try:
                admin_user = self._require_admin()
                self.send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "admin": admin_user,
                        "users": list_local_users(),
                    },
                )
            except PermissionError as err:
                self.send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": str(err)})
            return

        if path == "/api/english/error-sentences" and subject == "english":
            try:
                uname = self._active_english_username()
                banks = load_english_question_banks(uname)
                self.send_json(HTTPStatus.OK, {
                    "ok": True,
                    "user": uname or "shared",
                    "errorQuestions": banks["errorQuestions"],
                    "moreQuestions": banks["moreQuestions"],
                    "file": "error_sentences.json",
                })
            except (OSError, ValueError, json.JSONDecodeError, UnicodeDecodeError) as error:
                self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(error)})
            return

        if path == "/api/english/data" and subject == "english":
            try:
                uname = self._active_english_username()
                self.send_json(HTTPStatus.OK, {
                    "ok": True,
                    "user": uname or "shared",
                    "data": load_english_data(uname),
                    "files": ["vocab.json", "idioms.json", "missing.json"],
                })
            except (OSError, ValueError, json.JSONDecodeError, UnicodeDecodeError) as error:
                self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(error)})
            return

        if path == "/api/questions" and subject in ("math", "reasoning") and subject_module(subject):
            self.send_json(HTTPStatus.OK, {"questions": subject_module(subject).load_questions()})
            return

        if path == "/api/health" and subject == "gk" and GK:
            self.send_json(HTTPStatus.OK, {
                "ok": True,
                "questionUpdateEndpoint": True,
                "dateImageEndpoint": True,
                "questionCreateEndpoint": True,
                "questionBulkCreateEndpoint": True,
                "staticQuestionCreateEndpoint": True,
                "staticQuestionBulkCreateEndpoint": True,
                "staticSourceFilesEndpoint": True,
                "managerEndpoint": True,
                "bulkDeleteEndpoint": True,
                "questionImageUpdateEndpoint": True,
                "savedTestEndpoint": True,
                "gkServerVersion": getattr(GK, "SERVER_VERSION", "unknown"),
                "baseDir": str(GK.BASE_DIR),
            })
            return

        if path == "/api/gk-manager-data" and subject == "gk" and GK:
            try:
                query = parse_qs(urlparse(self.path).query)
                section = str(query.get("section", ["all"])[0]).strip() or "all"
                questions = GK.list_manager_questions(section)
                self.send_json(HTTPStatus.OK, {
                    "ok": True,
                    "section": section,
                    "count": len(questions),
                    "questions": questions,
                })
            except (OSError, ValueError, json.JSONDecodeError, UnicodeDecodeError) as error:
                self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(error)})
            return

        if path == "/api/current-user-questions" and subject == "gk" and GK:
            try:
                with GK.USER_CURRENT_AFFAIRS_LOCK:
                    questions = GK.read_user_current_affairs()
                self.send_json(HTTPStatus.OK, {"ok": True, "questions": questions})
            except (OSError, ValueError, json.JSONDecodeError, UnicodeDecodeError) as error:
                self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(error)})
            return

        if path == "/api/user-static-questions" and subject == "gk" and GK:
            try:
                with GK.USER_STATIC_GK_LOCK:
                    questions = GK.read_user_static_gk()
                self.send_json(HTTPStatus.OK, {"ok": True, "questions": questions})
            except (OSError, ValueError, json.JSONDecodeError, UnicodeDecodeError) as error:
                self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(error)})
            return

        if path == "/api/static-source-files" and subject == "gk" and GK:
            try:
                files = GK.list_static_source_files()
                self.send_json(HTTPStatus.OK, {"ok": True, "files": files})
            except (OSError, ValueError, json.JSONDecodeError, UnicodeDecodeError) as error:
                self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(error)})
            return

        if path == "/api/date-images" and GK:
            try:
                query = parse_qs(urlparse(self.path).query)
                requested_date = str(query.get("date", [""])[0]).strip()
                with GK.DATE_IMAGE_LOCK:
                    index = GK.read_date_images_index()
                if requested_date:
                    requested_date = GK.validate_image_date(requested_date)
                    self.send_json(HTTPStatus.OK, {
                        "ok": True,
                        "date": requested_date,
                        "images": index.get(requested_date, []),
                    })
                else:
                    self.send_json(HTTPStatus.OK, {"ok": True, "dates": index})
            except (OSError, ValueError, json.JSONDecodeError, UnicodeDecodeError) as error:
                self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(error)})
            return

        if path == "/api/saved-test-ids" and subject == "gk" and GK:
            try:
                data = GK.read_saved_test_ids()
                self.send_json(HTTPStatus.OK, {
                    "ok": True,
                    "staticGK": data["staticGK"],
                    "currentAffairs": data["currentAffairs"],
                    "file": GK.SAVED_TEST_IDS_FILE.name,
                })
            except (OSError, ValueError, json.JSONDecodeError, UnicodeDecodeError) as error:
                self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(error)})
            return

        if path == "/api/changes" and subject == "gk":
            self.send_json(HTTPStatus.OK, {
                "version": 1,
                "deletedIds": [],
                "visibility": {},
                "addedExplanations": {},
                "originalExplanations": {},
                "correctedAnswers": {},
            })
            return

        if subject == "english":
            relative_parts = path.strip("/").split("/")
            if relative_parts and relative_parts[0].lower() == "english":
                relative_parts = relative_parts[1:]
            if relative_parts and (
                relative_parts[0].lower() == "users"
                or relative_parts[0] in ("users.json", ".local_session_secret")
            ):
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            is_entry_page = path.lower() in (
                "/english",
                "/english/",
                "/english/index.html",
            )
            if not is_entry_page and not self._get_current_session_user():
                self.send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"ok": False, "error": "Login required."},
                )
                return

        self.select_static_root()
        if self.serve_html_with_scripts():
            return
        super().do_GET()

    def do_POST(self):
        path = urlparse(self.path).path
        subject = self.subject_from_request()
        length = int(self.headers.get("Content-Length", "0"))
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
            if not isinstance(payload, dict):
                raise ValueError("Request body must be a JSON object.")

            public_auth_paths = {
                "/api/auth/login",
                "/api/auth/register",
                "/api/auth/logout",
            }
            if path.startswith("/api/") and path not in public_auth_paths:
                if not self._get_current_session_user():
                    self.send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {"ok": False, "error": "Login required."},
                    )
                    return
            if path == "/api/auth/login":
                user = authenticate_user(payload.get("username", ""), payload.get("password", ""))
                if not user:
                    self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Invalid username ya password."})
                    return
                cookie = self._set_session_cookie(user["username"])
                self.send_json(
                    HTTPStatus.OK,
                    {"ok": True, "authenticated": True, "user": user},
                    extra_headers={"Set-Cookie": cookie},
                )
                return

            if path == "/api/auth/register":
                user = register_local_user(
                    payload.get("username", ""),
                    payload.get("password", ""),
                    payload.get("displayName", ""),
                    role="user",
                )
                cookie = self._set_session_cookie(user["username"])
                self.send_json(
                    HTTPStatus.CREATED,
                    {"ok": True, "authenticated": True, "user": user},
                    extra_headers={"Set-Cookie": cookie},
                )
                return

            if path == "/api/auth/logout":
                self.send_json(
                    HTTPStatus.OK,
                    {"ok": True, "authenticated": False, "user": None},
                    extra_headers={"Set-Cookie": self._clear_session_cookie()},
                )
                return

            if path == "/api/admin/users":
                admin_user = self._require_admin()
                action = str(payload.get("action", "create")).strip().lower()
                if action == "create":
                    created = register_local_user(
                        payload.get("username", ""),
                        payload.get("password", ""),
                        payload.get("displayName", ""),
                        role=payload.get("role", "user"),
                    )
                    self.send_json(HTTPStatus.CREATED, {"ok": True, "user": created, "users": list_local_users()})
                    return
                if action == "update":
                    updated = admin_update_user(
                        payload.get("username", ""),
                        new_password=payload.get("password") or None,
                        new_role=payload.get("role") or None,
                        display_name=payload.get("displayName"),
                    )
                    self.send_json(HTTPStatus.OK, {"ok": True, "user": updated, "users": list_local_users()})
                    return
                if action == "delete":
                    target = _sanitize_username(payload.get("username", ""))
                    if target == admin_user["username"]:
                        raise ValueError("Aap apna active admin account delete nahi kar sakte.")
                    deleted_name = admin_delete_user(target)
                    self.send_json(HTTPStatus.OK, {"ok": True, "deleted": deleted_name, "users": list_local_users()})
                    return
                raise ValueError("Unsupported admin action.")

            uname = self._active_english_username()

            if path == "/api/questions" and subject in ("math", "reasoning") and subject_module(subject):
                saved = subject_module(subject).persist_questions(payload)
                self.send_json(HTTPStatus.OK, {"questions": saved})
                return

            if path == "/api/english/error-sentences" and subject == "english":
                saved = persist_english_question_banks(payload, uname)
                self.send_json(HTTPStatus.OK, {
                    "ok": True,
                    "user": uname or "shared",
                    "errorQuestions": saved["errorQuestions"],
                    "moreQuestions": saved["moreQuestions"],
                    "file": "error_sentences.json",
                })
                return

            if path == "/api/english/deleted" and subject == "english":
                added, total = append_english_deleted(payload, uname)
                self.send_json(HTTPStatus.OK, {
                    "ok": True,
                    "user": uname or "shared",
                    "added": added,
                    "total": total,
                    "file": "deleted_items.json",
                })
                return

            if path == "/api/english/data" and subject == "english":
                saved = persist_english_data(payload, uname)
                self.send_json(HTTPStatus.OK, {
                    "ok": True,
                    "user": uname or "shared",
                    "data": saved,
                    "files": ["vocab.json", "idioms.json", "missing.json"],
                })
                return

            if path == "/api/saved-test-ids" and subject == "gk" and GK:
                saved = GK.update_saved_test_ids(
                    payload.get("action", ""),
                    payload.get("section", ""),
                    payload.get("id"),
                )
                self.send_json(HTTPStatus.OK, {
                    "ok": True,
                    "staticGK": saved["staticGK"],
                    "currentAffairs": saved["currentAffairs"],
                    "file": GK.SAVED_TEST_IDS_FILE.name,
                })
                return

            if path == "/api/current-question-create" and subject == "gk" and GK:
                record = GK.create_user_current_affairs_question(payload)
                self.send_json(HTTPStatus.OK, {
                    "ok": True,
                    "question": record,
                    "file": GK.USER_CURRENT_AFFAIRS_FILE.name,
                })
                return

            if path == "/api/current-question-create-bulk" and subject == "gk" and GK:
                records = GK.create_user_current_affairs_questions(payload)
                self.send_json(HTTPStatus.OK, {
                    "ok": True,
                    "questions": records,
                    "count": len(records),
                    "file": GK.USER_CURRENT_AFFAIRS_FILE.name,
                })
                return

            if path == "/api/static-question-create" and subject == "gk" and GK:
                record = GK.create_user_static_question(payload)
                self.send_json(HTTPStatus.OK, {
                    "ok": True,
                    "question": record,
                    "file": record.get("sourceFile", ""),
                })
                return

            if path == "/api/static-question-create-bulk" and subject == "gk" and GK:
                records = GK.create_user_static_questions(payload)
                self.send_json(HTTPStatus.OK, {
                    "ok": True,
                    "questions": records,
                    "count": len(records),
                    "file": records[0].get("sourceFile", "") if records else "",
                })
                return

            if path == "/api/date-image-save" and GK:
                record = GK.save_date_image(
                    payload.get("date", ""),
                    payload.get("name", "Image"),
                    payload.get("dataUrl", ""),
                    payload.get("questionId", ""),
                )
                self.send_json(HTTPStatus.OK, {"ok": True, "image": record})
                return

            if path == "/api/date-image-delete" and GK:
                date = payload.get("date", "")
                image_id = payload.get("id", "")
                GK.delete_date_image(date, image_id)
                self.send_json(HTTPStatus.OK, {
                    "ok": True,
                    "date": GK.validate_image_date(date),
                    "id": str(image_id),
                })
                return

            if path == "/api/gk-bulk-delete" and subject == "gk" and GK:
                result = GK.delete_questions_by_ids(payload.get("ids", []))
                self.send_json(HTTPStatus.OK, {"ok": True, **result})
                return

            if path == "/api/gk-question-image" and subject == "gk" and GK:
                question_id = str(payload.get("id", "")).strip()
                if not question_id:
                    raise ValueError("Question id is required.")
                file_name = GK.update_question_image(
                    question_id,
                    payload.get("dataUrl", ""),
                    payload.get("name", ""),
                    bool(payload.get("remove")),
                    payload.get("size"),
                )
                self.send_json(HTTPStatus.OK, {"ok": True, "file": file_name, "id": question_id})
                return

            if path == "/api/question-update" and subject == "gk" and GK:
                question_id = str(payload.get("id", "")).strip()
                action = str(payload.get("action", "")).strip()
                if not question_id:
                    raise ValueError("Question id is required.")
                file_name = GK.update_question(question_id, action, payload.get("value"))
                self.send_json(HTTPStatus.OK, {"ok": True, "file": file_name, "id": question_id, "action": action})
                return

        except PermissionError as error:
            self.send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": str(error)})
            return
        except FileNotFoundError as error:
            self.send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(error)})
            return
        except (OSError, ValueError, json.JSONDecodeError, UnicodeDecodeError) as error:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(error)})
            return
        self.send_error(HTTPStatus.NOT_FOUND)

    def do_DELETE(self):
        path = urlparse(self.path).path
        subject = self.subject_from_request()
        if path.startswith("/api/") and not self._get_current_session_user():
            self.send_json(
                HTTPStatus.UNAUTHORIZED,
                {"ok": False, "error": "Login required."},
            )
            return

        if path == "/api/admin/users":
            try:
                admin_user = self._require_admin()
                uname = parse_qs(urlparse(self.path).query).get("username", [None])[0]
                if uname and _sanitize_username(uname) == admin_user["username"]:
                    raise ValueError("Aap apna active admin account delete nahi kar sakte.")
                deleted_name = admin_delete_user(uname or "")
                self.send_json(HTTPStatus.OK, {"ok": True, "deleted": deleted_name, "users": list_local_users()})
            except PermissionError as error:
                self.send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": str(error)})
            except (OSError, ValueError, FileNotFoundError) as error:
                self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(error)})
            return

        if path == "/api/questions" and subject in ("math", "reasoning") and subject_module(subject):
            question_id = parse_qs(urlparse(self.path).query).get("id", [None])[0]
            try:
                remaining = subject_module(subject).delete_question(question_id)
            except (OSError, ValueError, json.JSONDecodeError, UnicodeDecodeError) as error:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(error)})
                return
            self.send_json(HTTPStatus.OK, {"questions": remaining})
            return
        self.send_error(HTTPStatus.NOT_FOUND)


def subject_module(subject):
    return MATH if subject == "math" else REASONING


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run the Study App Hub server.")
    parser.add_argument(
        "--bind",
        default="0.0.0.0",
        help="Address to listen on (use 0.0.0.0 to allow access from your local network).",
    )
    args = parser.parse_args()

    ensure_users_store()
    server = ThreadingHTTPServer((args.bind, 8000), UnifiedHandler)
    print("Study App Hub is running at http://0.0.0.0:8000")
    if args.bind == "0.0.0.0":
        print("Listening on all network interfaces; open http://<computer-LAN-IP>:8000 on your phone.")
    print("Create the first account in the app; it will be the admin account.")
    print("Apps: /english/ /gk/ /math/ /reasoning/")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
