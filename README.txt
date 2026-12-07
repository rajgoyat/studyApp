Study App Hub (Local User & Admin Edition)
=========================================

Setup & Run:
1. Extract this ZIP into your existing Study App folder (so `server.py` sits at the root and `English/index.html` replaces your English `index.html`).
   - Your existing `English/vocab.json`, `idioms.json`, `missing.json`, `error_sentences.json`, and `GK / Math / Reasoning` folders remain intact.
2. Run in terminal / Command Prompt:
   python server.py
3. Open in browser:
   http://127.0.0.1:8000/english/

Account profiles are stored in:
English/users.json

Login & Admin:
- Sign in or create an account before using the app. There are no preset accounts.
- The first account registered becomes the admin; later registrations are regular users.
- Use the User button to log in, register, or log out. Logging out returns to the sign-in screen.
- Admins can create accounts, change a user's role, reset passwords, and delete other accounts.
- English study content is shared across all accounts. Any signed-in user can add, edit, move, mark hard, or delete content, and those changes are visible to everyone.
- Shared content is stored locally in the first admin's `English/users/<username>/` folder; other users' old folders are retained but no longer used as separate active banks.
- Leaving the role unchanged while resetting a password preserves the current role.
- A password reset invalidates that account's existing login sessions. An admin cannot delete their own active account.
- Accounts and study data stay on that computer and are not shared through Git.

Run the auth and admin flow tests with:
python -m unittest discover -s tests -v
