# Codered

Real-Time Security Threat Detection Extension for Visual Studio Code

## Features

- Scan current file for threats
- Scan entire workspace
- Open Security Dashboard
- Scan Dependencies for Vulnerabilities

## Installation

Run `npm install` and then `npm run compile` to build the extension. Press `F5` to start debugging.

## Usage

Use the command palette (`Ctrl+Shift+P` / `Cmd+Shift+P`) and type `Codered` to see available commands.

## AI features

AI deep scans and fixes use DeepSeek by default. Run `Codered: Set AI API Key` to store your key in VS Code secret storage. DeepSeek receives the full contents of the files you scan or fix, with detected secrets masked. Set `codered.aiProvider` to `ollama` to keep everything on your machine.

## Custom rules

Add rules from the dashboard's Settings tab, or edit `.codered.json` in the workspace root:

```json
[{ "name": "No console.log", "pattern": "console\\.log\\(", "severity": "Low", "languages": ["javascript", "typescript"] }]
```

Only `pattern` is required. `languages` defaults to all and `severity` to Medium.

## Development

- `npm run compile` builds, `npm test` runs the tests, `npm run lint` lints.
- `./hotreload.sh` rebuilds on save and reloads the development window.
