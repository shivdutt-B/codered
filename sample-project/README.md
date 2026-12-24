# Codered Sample Project

Deliberately vulnerable files for testing the Codered extension. All secrets
and URLs are synthetic.

## What each file triggers

| File | Expected findings |
|---|---|
| `src/app.js` | SQLi, XSS, command injection, eval, weak crypto, SSRF, path traversal, prototype pollution, Math.random, insecure cookie, http://, hardcoded IP |
| `src/app.py` | SQLi f-string, eval, XXE, pickle deserialization, weak crypto, random token |
| `src/Main.java` | SQLi Statement concat, unsafe readObject, XXE factory, insecure Random |
| `src/config/secrets.js` | AWS key, GitHub token, DB connection string, password, JWT, Heroku key, generic API key, private key |
| `package.json` / `requirements.txt` | Dependency scan (old versions with known CVEs) |

## How to use

1. Open this folder as the workspace in the Codered Extension Development Host.
2. Run `Codered: Scan Entire Workspace` from the command palette.
3. Open a file and run `Codered: Scan Current File for Threats` (Cmd+Shift+T).
4. Run `Codered: Scan Dependencies for Vulnerabilities`.
5. Open the dashboard for AI deep scan (uses DeepSeek by default — set `codered.apiKey` in VS Code settings, or switch `codered.aiProvider` to `ollama` for a local model).
