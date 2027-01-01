# Ninja Capture Tool

- Keep changes small, readable and consistent with existing code. Never use more than one consecutive blank line, including between top-level functions and classes.
- Avoid single-use constants, unnecessary comments, duplicated logic and excessive documentation.
- Keep cache parsing, validation and CRC handling in `cache.py`; keep Steam queries in `check_steam.py`.
- Never modify the original Steam base. Keep research-only diagnostic tools out of NCT.
- Preserve consistent console output, readable paths, Windows long-path support and non-blocking console output, including during text selection.
- Use the latest stable supported Python and compatible pinned dependencies. Keep development-only files out of releases.
- Run `py -3.15 -B -m unittest discover -s tests` before committing. Test Windows-specific behavior and packaged releases when possible; report what could not be verified.
- Push completed, tested changes directly to `main` unless instructed otherwise.
