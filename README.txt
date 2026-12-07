Study App Hub (Local User & Admin Edition)
=========================================

Setup & Run:
1. Extract this ZIP into your existing Study App folder (so `server.py` sits at the root and `English/index.html` replaces your English `index.html`).
   - Your existing `English/vocab.json`, `idioms.json`, `missing.json`, `error_sentences.json`, and `GK / Math / Reasoning` folders remain intact.
2. Run in terminal / Command Prompt:
   python server.py
3. Open in browser:
   http://127.0.0.1:8000/english/

Per-user data is stored automatically inside:
English/users/<username>/

Login & Admin:
- Sign in or create an account before using the app. There are no preset accounts.
- The first account registered becomes the admin; later registrations are regular users.
- Use the User button to log in, register, or log out. Logging out returns to the sign-in screen.
- Admins can create accounts, change a user's role, reset passwords, and delete other accounts.
- Leaving the role unchanged while resetting a password preserves the current role.
- A password reset invalidates that account's existing login sessions. An admin cannot delete their own active account.
- Accounts and study data stay on that computer and are not shared through Git.

Run the auth and admin flow tests with:
python -m unittest discover -s tests -v
