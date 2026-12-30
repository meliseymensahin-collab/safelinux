# SafeLinux

SafeLinux is a web-based virtual Linux terminal and command risk analyzer. I built it to practice Linux commands, inspect file permissions/logs, and test potentially risky commands without touching a real operating system.

**Live demo:** https://safelinux.onrender.com

## What it does

- **Virtual filesystem & terminal:** Runs common commands (`ls`, `cd`, `cat`, `grep`, `find`, `chmod`, `rm`, pipes `|`, redirects `> / >>`) on an in-memory directory tree. Changes can be reset anytime.
- **Risk flagging:** Categorizes commands into Low, Medium, and High risk. High-risk operations (`rm -rf`, `chmod 777`, `sudo`, `dd`, `mkfs`, etc.) are blocked by default and require explicit confirmation to run inside the sandbox.
- **Rule-based command dictionary:** Command descriptions, flags, and risk levels live in `public/commands.js` (300+ entries).
- **Basic natural language & typo suggestions:** Uses simple regex matching for everyday Turkish/English phrases (e.g., `gizli dosyaları bul`, `kopya`, `port`) and Damerau-Levenshtein distance for typos (`grpe` -> `grep`).
- **Auth & audit log:** Node.js/Express backend with bcrypt password hashing, JWT cookies, and SQLite logging for medium/high-risk commands.
- **Bilingual UI:** Dynamic EN / TR toggle across the interface and command explanations.
- **Session export:** Downloads a Markdown summary of the commands run during the session.

## Limitations

This project is intentionally rule-based and does not use an LLM or external AI API. All commands, flag explanations, and natural language patterns are defined manually in `public/commands.js` and `public/index.html`. Because of that:
- Commands or shell shortcuts not listed in the dictionary (e.g., `!!`) are not recognized.
- Network and system commands (`nmap`, `ping`, `curl`, `ss`, `ps`, `df`) return simulated outputs.
- On Render's free tier, the SQLite database resets whenever the instance spins down and restarts.

## Project structure

```text
.
├── server.js            # Express server, JWT/bcrypt auth, SQLite logging
├── package.json
└── public/
    ├── index.html       # Terminal UI, virtual FS, risk engine, EN/TR logic
    └── commands.js      # Manual command & flag definitions
