Study App Hub (Local User & Admin Edition)
=========================================

Setup & Run:
1. Extract this ZIP into your existing Study App folder (so `server.py` sits at the root and `English/index.html` replaces your English `index.html`).
   - Your existing `English/vocab.json`, `idioms.json`, `missing.json`, `error_sentences.json`, and `GK / Math / Reasoning` folders remain intact.
2. Run in terminal / Command Prompt:
   python server.py
3. Open in browser:
   http://0.0.0.0:8000/english/

To use the app from a phone on the same Wi-Fi:
1. Start the server with: `python server.py --bind 0.0.0.0`
2. Find this computer's IPv4 address with `ipconfig`.
3. On the phone, open `http://<computer-IPv4-address>:8000/english/`.
   If Windows Firewall prompts you, allow Python on your private network.

Account profiles are stored in:
English/users.json

Login & Admin:
- Sign in or create an account before using the app. There are no preset accounts.
- The first account registered becomes the admin; later registrations are regular users.
- Use the User button to log in, register, or log out. Logging out returns to the sign-in screen.
- Admins can create accounts, change a user's role, reset passwords, and delete other accounts.
- Admin English content is the shared base; users inherit admin additions and updates unless a personal override conflicts.
- Regular users can add, edit, move, mark hard, and delete items in their own personal account without changing the admin's bank or another user's data.
- Personal edits take priority for that account when the same item conflicts; unrelated admin field changes and new admin items continue to appear. Personal deletions hide the item only for that account.
- Shared content is stored locally in the first admin's `English/users/<username>/` folder. Each regular user's personal changes are stored separately in that user's folder.
- Leaving the role unchanged while resetting a password preserves the current role.
- A password reset invalidates that account's existing login sessions. An admin cannot delete their own active account.
- Accounts and study data stay on that computer and are not shared through Git.

Run the auth and admin flow tests with:
python -m unittest discover -s tests -v
