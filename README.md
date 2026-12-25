# Codered

Codered is a Visual Studio Code extension that finds security problems while you code: hardcoded secrets, vulnerable code and vulnerable dependencies. It shows them in the editor and in a dashboard, and can suggest fixes with AI.

The regular scan runs on your machine and needs no account or API key. AI features are optional.

## Contents

- [Features](#features)
- [Getting started](#getting-started)
- [Using Codered](#using-codered)
- [Fixing problems](#fixing-problems)
- [AI setup](#ai-setup)
- [What it detects](#what-it-detects)
- [Custom rules](#custom-rules)
- [Settings](#settings)
- [Privacy](#privacy)
- [Troubleshooting](#troubleshooting)
- [Development](#development)
- [Limitations](#limitations)

## Features

- **Scans as you type and on save**, with results underlined in the editor and listed in the Problems panel.
- **Secret detection** for cloud keys, tokens, passwords, private keys and connection strings.
- **38 built-in vulnerability rules** covering injection, XSS, unsafe deserialization, weak cryptography and more.
- **Dependency scan** for npm, PyPI, Maven and RubyGems packages, using [OSV.dev](https://osv.dev).
- **AI scan** that reads whole files to look for flaws the rules miss.
- **AI fixes** that you review before they are applied.
- **Dashboard** with findings grouped by file, filters, a security grade and an HTML report.
- **Custom rules** for your own project.
- **Threat intel**: the latest entries in CISA's Known Exploited Vulnerabilities catalog.

## Getting started

Codered is not on the VS Code Marketplace, so you build it from source. You need [Node.js](https://nodejs.org) 18.12 or later and VS Code 1.85 or later.

```bash
git clone https://github.com/shivdutt-B/codered.git
cd codered
npm install
npm run compile
```

### Try it

Open the folder in VS Code and press `F5`. A second window opens with Codered running. Open the project you want to scan in that window.

### Install it

Package the extension, then install the file it creates:

```bash
npx @vscode/vsce package --allow-missing-repository --skip-license
code --install-extension codered-1.0.0.vsix
```

If the `code` command is not available, open the Extensions view in VS Code, choose **Install from VSIX** from the `...` menu, and select the file.

## Using Codered

Codered starts with VS Code and scans the file you are working in. To scan everything, open the Command Palette (`Cmd+Shift+P` on macOS, `Ctrl+Shift+P` elsewhere) and run one of these:

| Command | What it does |
|---|---|
| `Codered: Open Security Dashboard` | Opens the dashboard, and scans the workspace if there are no findings yet |
| `Codered: Scan Current File for Threats` | Scans the open file |
| `Codered: Scan Entire Workspace` | Scans all supported files |
| `Codered: Scan Dependencies for Vulnerabilities` | Checks your packages against OSV.dev |
| `Codered: Set AI API Key` | Saves or removes the key for the selected AI provider |

You can also:

- Right-click a file in the Explorer, or inside the editor, to scan it.
- Press `Cmd+Shift+T` (`Ctrl+Shift+T` on Windows and Linux) to scan the open file. This replaces VS Code's "Reopen Closed Editor" shortcut, which you can change back in Keyboard Shortcuts.
- Click the shield in the status bar to open the dashboard.
- Use the Codered icon in the activity bar for shortcuts to the main commands.

### Dashboard

| Tab | What it shows |
|---|---|
| **Findings** | Everything found, grouped by file. Filter by severity, source or text, and select a finding for details and an AI fix. **Export report** saves an HTML file. |
| **AI scan** | Choose which files to send to the AI, and follow the progress |
| **Dependencies** | Known vulnerabilities, grouped by package, with fixed versions where available |
| **Threat intel** | Recently exploited vulnerabilities reported by CISA. These are news, not findings in your code. |
| **Settings** | AI provider, API keys, model and custom rules |

The grade reflects the worst open finding in your code. Dependency vulnerabilities do not affect it.

| Grade | Worst finding |
|---|---|
| F | Critical |
| D | High |
| C | Medium |
| B | Low |
| A | None, or informational only |

## Fixing problems

There are two kinds of fix.

**AI fixes** work for any finding. Start one from **Fix with Codered AI** above the line, from the lightbulb menu, or from **Generate fix** in the dashboard. You see the change before it is applied. Codered rejects a fix if it is empty, changes nothing, contains a masked secret, or no longer matches the line it was written for.

**Built-in fixes** appear in the lightbulb menu as **Codered Fix**. They need no AI and apply immediately. Three of them edit your code:

| Before | After |
|---|---|
| `.innerHTML =` | `.textContent =` |
| `createHash('md5')` or `createHash('sha1')` | `createHash('sha256')` |
| `http://` | `https://` |

The others show advice instead, because there is no safe automatic edit.

Always read a fix before relying on it. A more secure line can still change how your program behaves.

## AI setup

Open the dashboard and go to **Settings**. Choose a provider and a model, paste the provider's API key and select **Save key**. **Test** sends a tiny request, without any of your code, to check that the key and model work.

| Provider | Default model | Runs |
|---|---|---|
| DeepSeek (default) | `deepseek-flash` | In the cloud |
| OpenAI | `gpt-6.2-sol` | In the cloud |
| Gemini | `gemini-helium` | In the cloud |
| Claude | `claude-opus-5-6` | In the cloud |
| Ollama | `gemma4:e2b` | On your machine, no key needed |

Each provider keeps its own key in VS Code's secret storage, so you can switch without entering keys again. **Saved keys and models** lists what you have stored, showing only the end of each key. The provider bills your account for usage.

### Ollama (local)

Use [Ollama](https://ollama.com) to keep your code on your machine.

1. Install and start Ollama.
2. Download a model, for example `ollama pull gemma4:e2b`.
3. In the dashboard under **Settings**, choose **Ollama** and pick the model you downloaded.

Codered connects to Ollama at `http://localhost:11434`. Results depend on the model, and small models miss more.

## What it detects

### Secrets

- AWS, Google, Stripe, Twilio, SendGrid and Heroku keys
- GitHub, GitLab and Slack tokens
- JSON Web Tokens and private keys
- Database connection strings that contain a password
- Passwords and keys assigned in code, JSON, YAML, shell and similar files
- Other random-looking strings, found by measuring their entropy

Obvious placeholders such as `your-api-key` are ignored.

### Vulnerabilities

| Problem | Languages |
|---|---|
| SQL injection | JavaScript, TypeScript, Python, Java, Go, C# |
| Command injection | JavaScript, TypeScript, Python, Java, Ruby |
| Cross-site scripting (XSS) | JavaScript, TypeScript, Python |
| Running code from strings (`eval`, `exec`, `send`) | JavaScript, TypeScript, Python, Ruby |
| Unsafe deserialization | Python, Java, C# |
| XML external entities (XXE) | Python, Java |
| Weak hashing (MD5, SHA-1) | JavaScript, TypeScript, Python |
| Predictable random numbers | JavaScript, TypeScript, Python, Java |
| Server-side request forgery (SSRF) | JavaScript, TypeScript; cloud metadata address in all |
| Prototype pollution, insecure cookies, open CORS | JavaScript, TypeScript |
| Buffer overflow | C, C++ |
| Secrets written to logs | JavaScript, TypeScript, Python, Java, Go |
| Path traversal, unsigned JWTs, exposed stack traces, `http://` URLs, hardcoded IP addresses | All |

JavaScript and TypeScript rules also apply to `.jsx` and `.tsx` files.

### Dependencies

| File | Version that is checked |
|---|---|
| `package.json` | The installed version, from `package-lock.json` or `node_modules`. Otherwise, the lowest version the range allows. |
| `requirements.txt` | The version after `==`, `~=` or `>=` |
| `pom.xml` | The declared version, including `${...}` properties from the same file |
| `Gemfile` | The version in the `gem` line |

Packages without a concrete version are skipped, and the scan tells you how many.

### Skipped files

Workspace scans skip lock files, minified and generated files, and folders such as `node_modules`, `.git`, `dist`, `build`, `out` and `coverage`.

## Custom rules

Add a rule under **Settings** in the dashboard, or edit `.codered.json` in your workspace folder:

```json
[
  {
    "name": "No console.log",
    "pattern": "console\\.log\\(",
    "severity": "Low",
    "languages": ["javascript", "typescript"],
    "fixSuggestion": "Use the project logger instead."
  }
]
```

| Field | Required | Meaning |
|---|---|---|
| `pattern` | Yes | JavaScript regular expression, matched against each line, ignoring case |
| `name` | In the dashboard form | Shown in the results |
| `severity` | No | `Critical`, `High`, `Medium`, `Low` or `Info`. Defaults to `Medium`. |
| `languages` | No | VS Code language IDs. Defaults to all languages. |
| `description` | No | Explains the problem. Defaults to the name. |
| `fixSuggestion` | No | Advice shown with the finding |
| `cweId`, `owaspCategory` | No | References, such as `CWE-532` |

In a JSON file, write each backslash in a pattern twice. Rules with an invalid pattern are ignored. The dashboard form saves to the first folder of the workspace.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `codered.enableRealTimeScan` | `true` | Scan while you type. Files are always scanned on save. |
| `codered.debounceDelay` | `500` | Milliseconds to wait after typing before scanning |
| `codered.severityThreshold` | `Info` | Lowest severity the regular scan reports |
| `codered.secretDetection.enabled` | `true` | Look for secrets |
| `codered.vulnerabilityDetection.enabled` | `true` | Look for vulnerable code |
| `codered.dependencyScanning.enabled` | `true` | Allow dependency scans |
| `codered.entropyThreshold` | `4.5` | How random a string must look to be reported. Raise it if you see too many false alarms. |
| `codered.aiProvider` | `deepseek` | `deepseek`, `openai`, `gemini`, `claude` or `ollama` |
| `codered.aiModels` | `{}` | Model for each cloud provider, from the dashboard's list, such as `{ "openai": "gpt-6-luna" }` |
| `codered.ollamaModel` | `gemma4:e2b` | Model to use with Ollama |
| `codered.aiScanConcurrency` | `3` | Files the AI scan sends at the same time, from 1 to 8 |

`codered.apiKey` is deprecated. A DeepSeek key entered there is moved to secret storage the next time Codered starts.

## Privacy

| Feature | What leaves your machine |
|---|---|
| Regular scan | Nothing |
| Dependency scan | Package names and versions, sent to OSV.dev |
| Threat intel | Nothing about your code. The catalog is downloaded from CISA when the dashboard opens. |
| AI scan and AI fixes with DeepSeek, OpenAI, Gemini or Claude | The whole file and its path, with detected secrets masked, sent to the provider you selected |
| AI scan and AI fixes with Ollama | Nothing |

Masking covers only the secrets Codered recognizes. If a file must not leave your machine, use Ollama. What a provider does with your code depends on its terms and your account. Codered asks OpenAI not to store requests.

The dashboard shortens secrets in the findings list. Codered collects no telemetry.

## Troubleshooting

**"No API key set"**: add a key in the dashboard under **Settings**, or choose Ollama.

**"API error: 401"**, or "API key not valid" from Gemini: the key is wrong or has been deleted. Save a new one.

**"API error: 402"** or **"429"**: the account is out of credit or has hit a usage limit.

**"API error: 404"**: the model name is wrong, or your account cannot use that model. Choose another one under **Model**.

**"The model declined this request"**: the provider's safety checks stopped it, which can happen with security code. Try another provider.

**"Could not connect"**: try again, then check your connection, VPN or proxy. On networks where only IPv4 or only IPv6 works, the first attempt can take over a minute to fail.

**"Could not connect to Ollama"**: check that Ollama is running and that the model in `codered.ollamaModel` is installed.

**The dependency scan says some lookups failed**: the result is incomplete. Check your connection and run it again.

**A file has no findings**: check that it is not in a skipped folder, and that `codered.severityThreshold` is not hiding results.

## Development

| Command | What it does |
|---|---|
| `npm run compile` | Builds into `dist/` |
| `npm run watch` | Rebuilds on every change |
| `./hotreload.sh` | Rebuilds on every change and reloads the development window (macOS and Linux) |
| `npm test` | Runs the tests |
| `npm run lint` | Runs ESLint |

`hotreload.sh` finds VS Code by itself in most setups. If it does not, run `CODE=/path/to/code ./hotreload.sh`. To open a project in the development window, pass its path: `./hotreload.sh /path/to/project`.

```
src/
  extension.ts     Commands, scan triggers and editor integration
  core/            Scan orchestration, shared types, file filters
  engines/         Secrets, vulnerabilities, dependencies, AI, fixes, threat intel
  rules/           Built-in rules and custom rule loading
  dashboard/       Dashboard panel: findings store and AI scan queue
  webview/         Dashboard interface (React)
  sidebar/         Activity bar shortcuts
  utils/           Report, grading, CVSS scoring and other helpers
  test/            Tests, run with Node's built-in test runner
```

To add a built-in rule, add an entry to `src/rules/ruleDatabase.ts` and a test to `src/test/scanners.test.ts`.

## Limitations

- Rules look at one line at a time. They do not follow data through your program, so they miss some problems and report some harmless code.
- Findings in comments are not reported.
- AI results can be wrong or incomplete, and can differ between runs.
- Dependency scans cover the packages listed in your manifest, not the packages those depend on.
- Advisories scored only with CVSS v4 are shown as Medium.

Codered helps you catch common mistakes early. It does not replace a security review.

## License

No license has been chosen for this project yet.
