import * as vscode from 'vscode';
import { SecurityRule, ThreatSeverity, ThreatCategory } from '../core/types';

export const CUSTOM_RULES_FILE = '.codered.json';

/** Fills in defaults for a user-written rule, or returns null if it has no usable pattern. */
export function normalizeCustomRule(rule: any, index: number): SecurityRule | null {
  if (!rule || typeof rule.pattern !== 'string' || !rule.pattern) return null;
  try {
    new RegExp(rule.pattern, 'i');
  } catch {
    console.warn(`Codered: ignoring custom rule ${index + 1}, invalid pattern: ${rule.pattern}`);
    return null;
  }

  const languages = (Array.isArray(rule.languages) ? rule.languages : [rule.languages])
    .filter((language: unknown): language is string => typeof language === 'string' && language !== '');
  const name = typeof rule.name === 'string' && rule.name ? rule.name : 'Unnamed Rule';
  return {
    id: typeof rule.id === 'string' && rule.id ? rule.id : `custom-${index}`,
    name: `[Custom] ${name}`,
    description: typeof rule.description === 'string' && rule.description ? rule.description : name,
    severity: Object.values(ThreatSeverity).includes(rule.severity) ? rule.severity : ThreatSeverity.Medium,
    category: Object.values(ThreatCategory).includes(rule.category) ? rule.category : ThreatCategory.Configuration,
    languages: languages.length > 0 ? languages : ['all'],
    pattern: rule.pattern,
    cweId: typeof rule.cweId === 'string' ? rule.cweId : undefined,
    owaspCategory: typeof rule.owaspCategory === 'string' ? rule.owaspCategory : undefined,
    fixSuggestion: typeof rule.fixSuggestion === 'string' ? rule.fixSuggestion : undefined
  };
}

export class RuleDatabase {
  private rules: SecurityRule[];
  private customRules: SecurityRule[] = [];
  
  constructor() {
    this.rules = this.initializeRules();
  }
  
  public async loadCustomWorkspaceRules(folder: vscode.Uri): Promise<void> {
    const uri = vscode.Uri.joinPath(folder, CUSTOM_RULES_FILE);
    let text: string;
    try {
      text = Buffer.from(await vscode.workspace.fs.readFile(uri)).toString('utf8');
    } catch {
      this.customRules = [];
      return;
    }

    try {
      const parsed = JSON.parse(text);
      this.customRules = Array.isArray(parsed)
        ? parsed.map(normalizeCustomRule).filter((rule): rule is SecurityRule => rule !== null)
        : [];
    } catch (e) {
      // Usually a half-typed edit, so keep the last good rules.
      console.warn(`Codered: could not parse ${CUSTOM_RULES_FILE}:`, e);
    }
  }

  getRulesForLanguage(languageId: string): SecurityRule[] {
    // javascriptreact/typescriptreact files also get the plain JS/TS rules.
    const baseLanguage = languageId.replace(/react$/, '');
    return [...this.rules, ...this.customRules].filter(rule =>
      rule.languages.some(language => language === 'all' || language === languageId || language === baseLanguage)
    );
  }

  private initializeRules(): SecurityRule[] {
    return [
      {
        id: 'sql-inj-js',
        name: 'SQL Injection in JS/TS',
        description: 'String concatenation or template literals used in SQL queries.',
        severity: ThreatSeverity.Critical,
        category: ThreatCategory.Vulnerability,
        languages: ['javascript', 'typescript', 'javascriptreact', 'typescriptreact'],
        pattern: '\\b(?:query|execute)\\s*\\(.*[`\'"]\\s*(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|DROP|ALTER|CREATE|TRUNCATE|WITH)\\b.*\\+|query\\s*\\(.*\\$\\{',
        cweId: 'CWE-89',
        owaspCategory: 'A03:2021-Injection',
        fixSuggestion: 'Use parameterized queries or prepared statements.',
        fix: { title: 'Use parameterized query', description: 'Replace string concatenation with parameterized query placeholder' }
      },
      {
        id: 'sql-inj-py',
        name: 'SQL Injection in Python',
        description: 'f-string or string formatting used in SQL execution.',
        severity: ThreatSeverity.Critical,
        category: ThreatCategory.Vulnerability,
        languages: ['python'],
        pattern: 'execute\\s*\\(\\s*f[\'"].*(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|DROP|ALTER|CREATE|TRUNCATE|WITH)\\b|execute\\s*\\(\\s*([\'"]).*\\1\\s*[+%]',
        cweId: 'CWE-89',
        owaspCategory: 'A03:2021-Injection',
        fixSuggestion: 'Use parameterized queries with parameterized binding.',
        fix: { title: 'Use parameterized query', description: 'Use %s placeholders with tuple parameters' }
      },
      {
        id: 'sql-inj-java',
        name: 'SQL Injection in Java',
        description: 'String concatenation used in SQL execution.',
        severity: ThreatSeverity.Critical,
        category: ThreatCategory.Vulnerability,
        languages: ['java'],
        pattern: '\\.(?:execute(?:Query|Update)?|prepareStatement)\\s*\\([^;]*"\\s*(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|DROP|ALTER|CREATE|TRUNCATE|WITH)\\b[^;]*\\+|create(?:Native)?Query.*\\+',
        cweId: 'CWE-89',
        owaspCategory: 'A03:2021-Injection',
        fixSuggestion: 'Use PreparedStatement instead of Statement with string concatenation.',
        fix: { title: 'Use PreparedStatement', description: 'Replace Statement with PreparedStatement' }
      },
      {
        id: 'sql-inj-go',
        name: 'SQL Injection in Go',
        description: 'String formatting used in SQL execution.',
        severity: ThreatSeverity.Critical,
        category: ThreatCategory.Vulnerability,
        languages: ['go'],
        pattern: 'db\\.(?:Query|QueryRow|Exec)(?:Context)?\\s*\\(.*(?:fmt\\.Sprintf|"\\s*\\+)',
        cweId: 'CWE-89',
        owaspCategory: 'A03:2021-Injection',
        fixSuggestion: 'Use parameterized queries with placeholders.'
      },
      {
        id: 'sql-inj-csharp',
        name: 'SQL Injection in C#',
        description: 'String concatenation used in SQL commands.',
        severity: ThreatSeverity.Critical,
        category: ThreatCategory.Vulnerability,
        languages: ['csharp'],
        pattern: 'new\\s+SqlCommand\\s*\\(.*\\+.*|\\.CommandText\\s*=\\s*.*\\+',
        cweId: 'CWE-89',
        owaspCategory: 'A03:2021-Injection',
        fixSuggestion: 'Use SqlParameter for passing arguments.'
      },

      {
        id: 'xss-innerhtml',
        name: 'Cross-Site Scripting (XSS) via innerHTML',
        description: 'Potential XSS vulnerability through innerHTML assignment.',
        severity: ThreatSeverity.High,
        category: ThreatCategory.Vulnerability,
        languages: ['javascript', 'typescript', 'javascriptreact', 'typescriptreact'],
        pattern: '\\.innerHTML\\s*(\\+?=)(?!=)',
        cweId: 'CWE-79',
        owaspCategory: 'A03:2021-Injection',
        fixSuggestion: 'Use textContent or securely sanitize input before assignment.',
        fix: { title: 'Use textContent instead', description: 'Replace innerHTML with textContent to prevent XSS', replacement: '.textContent $1' }
      },
      {
        id: 'xss-dangerouslysetinnerhtml',
        name: 'Cross-Site Scripting (XSS) via dangerouslySetInnerHTML',
        description: 'Using dangerouslySetInnerHTML can expose the application to XSS.',
        severity: ThreatSeverity.High,
        category: ThreatCategory.Vulnerability,
        languages: ['javascriptreact', 'typescriptreact'],
        pattern: 'dangerouslySetInnerHTML',
        cweId: 'CWE-79',
        owaspCategory: 'A03:2021-Injection',
        fixSuggestion: 'Avoid dangerouslySetInnerHTML if possible, or ensure input is fully sanitized.'
      },
      {
        id: 'xss-py-markup',
        name: 'Cross-Site Scripting (XSS) in Python',
        description: 'Markup without escaping or using safe filter.',
        severity: ThreatSeverity.High,
        category: ThreatCategory.Vulnerability,
        languages: ['python'],
        pattern: 'Markup\\s*\\(.*\\+|\\|safe',
        cweId: 'CWE-79',
        owaspCategory: 'A03:2021-Injection',
        fixSuggestion: 'Ensure user input is properly escaped before rendering.'
      },

      {
        id: 'cmd-inj-js',
        name: 'Command Injection in JS/TS',
        description: 'Executing shell commands with variable concatenation.',
        severity: ThreatSeverity.Critical,
        category: ThreatCategory.Vulnerability,
        languages: ['javascript', 'typescript'],
        pattern: '(?:(?:child_process|childProcess|cp)[\'"]?\\)?\\.|(?<![\\w.]))exec(?:Sync)?\\s*\\(.*(?:\\+|\\$\\{)',
        cweId: 'CWE-78',
        owaspCategory: 'A03:2021-Injection',
        fixSuggestion: 'Use child_process.execFile or spawn with array of arguments instead of string.',
        fix: { title: 'Use execFile with args array', description: 'Avoid shell interpretation by using execFile' }
      },
      {
        id: 'cmd-inj-py',
        name: 'Command Injection in Python',
        description: 'Executing shell commands with unsafe variables.',
        severity: ThreatSeverity.Critical,
        category: ThreatCategory.Vulnerability,
        languages: ['python'],
        pattern: 'os\\.system\\s*\\(.*\\+|os\\.system\\s*\\(.*f[\'"]|subprocess\\.call\\s*\\(.*shell\\s*=\\s*True|os\\.popen\\s*\\(',
        cweId: 'CWE-78',
        owaspCategory: 'A03:2021-Injection',
        fixSuggestion: 'Use subprocess.run with a list of arguments and shell=False.',
        fix: { title: 'Use subprocess with list args', description: 'Pass arguments as a list with shell=False' }
      },
      {
        id: 'cmd-inj-java',
        name: 'Command Injection in Java',
        description: 'Runtime.exec with variable concatenation.',
        severity: ThreatSeverity.Critical,
        category: ThreatCategory.Vulnerability,
        languages: ['java'],
        pattern: 'Runtime.*exec.*\\+',
        cweId: 'CWE-78',
        owaspCategory: 'A03:2021-Injection',
        fixSuggestion: 'Use ProcessBuilder with separate arguments instead of Runtime.exec.'
      },
      {
        id: 'cmd-inj-ruby',
        name: 'Command Injection in Ruby',
        description: 'Executing shell commands using backticks or system() with user input.',
        severity: ThreatSeverity.Critical,
        category: ThreatCategory.Vulnerability,
        languages: ['ruby'],
        pattern: 'system\\s*\\(.*\\#\\{|`.*\\#\\{',
        cweId: 'CWE-78',
        owaspCategory: 'A03:2021-Injection',
        fixSuggestion: 'Use system with multiple arguments instead of a single string.'
      },

      {
        id: 'ssrf-cloud-metadata',
        name: 'SSRF Cloud Metadata Fetching',
        description: 'Attempting to fetch cloud metadata IP.',
        severity: ThreatSeverity.Critical,
        category: ThreatCategory.Vulnerability,
        languages: ['all'],
        pattern: '169\\.254\\.169\\.254',
        cweId: 'CWE-918',
        owaspCategory: 'A10:2021-Server-Side Request Forgery',
        fixSuggestion: 'Never fetch internal IPs via user-controlled inputs.'
      },
      {
        id: 'ssrf-js-fetch',
        name: 'Potential SSRF in JS Fetch',
        description: 'Fetching user-controlled URL directly without validation.',
        severity: ThreatSeverity.High,
        category: ThreatCategory.Vulnerability,
        languages: ['javascript', 'typescript'],
        pattern: 'fetch\\s*\\(\\s*req\\.(?:query|body)',
        cweId: 'CWE-918',
        owaspCategory: 'A10:2021-Server-Side Request Forgery',
        fixSuggestion: 'Validate URLs against an allowlist before fetching.'
      },

      {
        id: 'buffer-overflow-c',
        name: 'Buffer Overflow / Unsafe Functions in C/C++',
        description: 'Use of unsafe functions like strcpy, sprintf, or gets.',
        severity: ThreatSeverity.Critical,
        category: ThreatCategory.Vulnerability,
        languages: ['c', 'cpp'],
        pattern: '\\b(?:strcpy|sprintf|gets|strcat)\\s*\\(',
        cweId: 'CWE-120',
        owaspCategory: 'A06:2021-Vulnerable and Outdated Components',
        fixSuggestion: 'Use safer alternatives like strncpy, snprintf, or std::string.'
      },

      {
        id: 'proto-pollution-js',
        name: 'Prototype Pollution',
        description: 'Assignment to __proto__ or constructor.prototype.',
        severity: ThreatSeverity.High,
        category: ThreatCategory.Vulnerability,
        languages: ['javascript', 'typescript'],
        pattern: '\\[\\s*[\'"]__proto__[\'"]\\s*\\]|\\.prototype\\.',
        cweId: 'CWE-1321',
        owaspCategory: 'A08:2021-Software and Data Integrity Failures',
        fixSuggestion: 'Validate JSON and object keys, or use Object.create(null).'
      },

      {
        id: 'jwt-none-algo',
        name: 'Insecure JWT Algorithm',
        description: 'JWT using the "none" algorithm.',
        severity: ThreatSeverity.Critical,
        category: ThreatCategory.Configuration,
        languages: ['all'],
        pattern: '[\'"]alg[\'"]\\s*:\\s*[\'"]none[\'"]',
        cweId: 'CWE-327',
        owaspCategory: 'A02:2021-Cryptographic Failures',
        fixSuggestion: 'Use strong algorithms like HS256 or RS256.'
      },

      {
        id: 'eval-js',
        name: 'Dangerous Function: eval()',
        description: 'Use of eval() can lead to remote code execution.',
        severity: ThreatSeverity.Critical,
        category: ThreatCategory.Vulnerability,
        languages: ['javascript', 'typescript'],
        pattern: '\\beval\\s*\\(',
        cweId: 'CWE-95',
        owaspCategory: 'A03:2021-Injection',
        fixSuggestion: 'Avoid eval(), use safe alternatives like JSON.parse().',
        fix: { title: 'Replace eval with JSON.parse', description: 'Use JSON.parse for data. There is no safe drop-in replacement for evaluating arbitrary expressions.' }
      },
      {
        id: 'eval-exec-py',
        name: 'Dangerous Function: eval()/exec() in Python',
        description: 'Use of eval() or exec() can lead to code execution.',
        severity: ThreatSeverity.Critical,
        category: ThreatCategory.Vulnerability,
        languages: ['python'],
        pattern: '\\beval\\s*\\(|\\bexec\\s*\\(',
        cweId: 'CWE-95',
        owaspCategory: 'A03:2021-Injection',
        fixSuggestion: 'Avoid eval()/exec(), use ast.literal_eval() for safe parsing.'
      },
      {
        id: 'ruby-send',
        name: 'Dangerous Function: send() in Ruby',
        description: 'Unsafe use of send() with user input can lead to code execution.',
        severity: ThreatSeverity.High,
        category: ThreatCategory.Vulnerability,
        languages: ['ruby'],
        pattern: '\\.send\\s*\\(\\s*params\\[',
        cweId: 'CWE-95',
        owaspCategory: 'A03:2021-Injection',
        fixSuggestion: 'Validate method names against an allowlist before using send.'
      },

      {
        id: 'weak-crypto-js',
        name: 'Weak Cryptography (MD5/SHA1)',
        description: 'Use of broken cryptographic algorithms MD5 or SHA1.',
        severity: ThreatSeverity.High,
        category: ThreatCategory.Vulnerability,
        languages: ['javascript', 'typescript'],
        pattern: 'createHash\\s*\\(\\s*([\'"])(?:md5|sha1)\\1',
        cweId: 'CWE-327',
        owaspCategory: 'A02:2021-Cryptographic Failures',
        fixSuggestion: 'Use SHA-256 or stronger algorithms.',
        fix: { title: 'Use SHA-256', description: 'Replace MD5/SHA1 with SHA-256', replacement: 'createHash($1sha256$1' }
      },
      {
        id: 'weak-crypto-py',
        name: 'Weak Cryptography (MD5/SHA1)',
        description: 'Use of broken cryptographic algorithms MD5 or SHA1.',
        severity: ThreatSeverity.High,
        category: ThreatCategory.Vulnerability,
        languages: ['python'],
        pattern: 'hashlib\\.(?:md5|sha1)\\s*\\(',
        cweId: 'CWE-327',
        owaspCategory: 'A02:2021-Cryptographic Failures',
        fixSuggestion: 'Use SHA-256 or stronger algorithms.'
      },

      {
        id: 'insecure-http',
        name: 'Insecure HTTP Transmission',
        description: 'Use of unencrypted HTTP protocol.',
        severity: ThreatSeverity.Medium,
        category: ThreatCategory.Configuration,
        languages: ['all'],
        pattern: '(?<!xmlns(?::[\\w.-]+)?=)([\'"])http:\\/\\/(?!localhost|127\\.0\\.0\\.1|0\\.0\\.0\\.0|www\\.w3\\.org|schemas\\.|json-schema\\.org|xmlns\\.|java\\.sun\\.com|maven\\.apache\\.org)',
        cweId: 'CWE-319',
        owaspCategory: 'A02:2021-Cryptographic Failures',
        fixSuggestion: 'Replace http:// with https://',
        fix: { title: 'Use HTTPS', description: 'Replace http:// with https:// in the URL', replacement: '$1https://' }
      },
      {
        id: 'hardcoded-ip',
        name: 'Hardcoded IP Address',
        description: 'Hardcoded IP addresses may lead to maintenance and security issues.',
        severity: ThreatSeverity.Low,
        category: ThreatCategory.Configuration,
        languages: ['all'],
        pattern: '[\'"](?:(?!127\\.0\\.0\\.1|0\\.0\\.0\\.0|255\\.255\\.255\\.255)\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})[\'"]',
        cweId: 'CWE-547',
        owaspCategory: 'A02:2021-Cryptographic Failures',
        fixSuggestion: 'Use configuration files or environment variables for IP addresses.'
      },

      {
        id: 'insecure-deserialization-py',
        name: 'Insecure Deserialization (pickle)',
        description: 'Using pickle to deserialize untrusted data can lead to RCE.',
        severity: ThreatSeverity.Critical,
        category: ThreatCategory.Vulnerability,
        languages: ['python'],
        pattern: 'pickle\\.loads?\\s*\\(',
        cweId: 'CWE-502',
        owaspCategory: 'A08:2021-Software and Data Integrity Failures',
        fixSuggestion: 'Use safer serialization formats like JSON.'
      },
      {
        id: 'insecure-deserialization-yaml-py',
        name: 'Insecure YAML Deserialization',
        description: 'Using yaml.load without SafeLoader can lead to RCE.',
        severity: ThreatSeverity.Critical,
        category: ThreatCategory.Vulnerability,
        languages: ['python'],
        pattern: 'yaml\\.load\\s*\\([^,]+(?!(?:,\\s*Loader=yaml\\.SafeLoader))\\)',
        cweId: 'CWE-502',
        owaspCategory: 'A08:2021-Software and Data Integrity Failures',
        fixSuggestion: 'Use yaml.safe_load() instead of yaml.load().'
      },
      {
        id: 'insecure-deserialization-java',
        name: 'Insecure Deserialization (Java)',
        description: 'Unsafe ObjectInputStream readObject can lead to RCE.',
        severity: ThreatSeverity.Critical,
        category: ThreatCategory.Vulnerability,
        languages: ['java'],
        pattern: 'ObjectInputStream.*readObject\\s*\\(',
        cweId: 'CWE-502',
        owaspCategory: 'A08:2021-Software and Data Integrity Failures',
        fixSuggestion: 'Implement strict object lookahead or avoid Java serialization.'
      },
      {
        id: 'insecure-deserialization-csharp',
        name: 'Insecure Deserialization (C#)',
        description: 'Unsafe use of BinaryFormatter can lead to RCE.',
        severity: ThreatSeverity.Critical,
        category: ThreatCategory.Vulnerability,
        languages: ['csharp'],
        pattern: 'BinaryFormatter\\.Deserialize\\s*\\(',
        cweId: 'CWE-502',
        owaspCategory: 'A08:2021-Software and Data Integrity Failures',
        fixSuggestion: 'Use System.Text.Json instead of BinaryFormatter.'
      },

      {
        id: 'path-traversal',
        name: 'Path Traversal',
        description: 'Directly passing user input to file access functions.',
        severity: ThreatSeverity.High,
        category: ThreatCategory.Vulnerability,
        languages: ['all'],
        pattern: 'readFile.*req\\.|readFileSync.*req\\.|open\\(.*request\\.',
        cweId: 'CWE-22',
        owaspCategory: 'A01:2021-Broken Access Control',
        fixSuggestion: 'Use path normalization and restrict access to a safe directory.'
      },

      {
        id: 'cors-misconfig',
        name: 'CORS Misconfiguration',
        description: 'Allowing all origins in CORS configuration.',
        severity: ThreatSeverity.Medium,
        category: ThreatCategory.Configuration,
        languages: ['javascript', 'typescript'],
        pattern: 'Access-Control-Allow-Origin.*\\*|cors\\(\\)',
        cweId: 'CWE-942',
        owaspCategory: 'A01:2021-Broken Access Control',
        fixSuggestion: 'Restrict CORS origins to a specific list of trusted domains.'
      },

      {
        id: 'insecure-random-js',
        name: 'Insecure Randomness',
        description: 'Math.random is not cryptographically secure.',
        severity: ThreatSeverity.Medium,
        category: ThreatCategory.Vulnerability,
        languages: ['javascript', 'typescript'],
        pattern: 'Math\\.random\\s*\\(',
        cweId: 'CWE-330',
        owaspCategory: 'A02:2021-Cryptographic Failures',
        fixSuggestion: 'Use crypto.getRandomValues or crypto.randomBytes.'
      },
      {
        id: 'insecure-random-py',
        name: 'Insecure Randomness',
        description: 'The standard random module is not cryptographically secure.',
        severity: ThreatSeverity.Medium,
        category: ThreatCategory.Vulnerability,
        languages: ['python'],
        pattern: '\\brandom\\.(random|randint|choice)\\s*\\(',
        cweId: 'CWE-330',
        owaspCategory: 'A02:2021-Cryptographic Failures',
        fixSuggestion: 'Use the secrets module for secure random generation.'
      },
      {
        id: 'insecure-random-java',
        name: 'Insecure Randomness',
        description: 'java.util.Random is not cryptographically secure.',
        severity: ThreatSeverity.Medium,
        category: ThreatCategory.Vulnerability,
        languages: ['java'],
        pattern: 'new\\s+Random\\s*\\(',
        cweId: 'CWE-330',
        owaspCategory: 'A02:2021-Cryptographic Failures',
        fixSuggestion: 'Use java.security.SecureRandom instead.'
      },

      {
        id: 'info-exposure-stack',
        name: 'Information Exposure (Stack Trace)',
        description: 'Exposing stack traces can reveal system details to attackers.',
        severity: ThreatSeverity.Medium,
        category: ThreatCategory.Vulnerability,
        languages: ['all'],
        pattern: 'stack.*response|err\\.stack|traceback\\.format_exc',
        cweId: 'CWE-209',
        owaspCategory: 'A05:2021-Security Misconfiguration',
        fixSuggestion: 'Log stack traces internally and return generic errors to users.'
      },
      {
        id: 'info-exposure-log',
        name: 'Information Exposure (Logging Secrets)',
        description: 'Logging sensitive information like passwords or tokens.',
        severity: ThreatSeverity.High,
        category: ThreatCategory.Vulnerability,
        languages: ['javascript', 'typescript', 'python', 'java', 'go'],
        pattern: '(?:console\\.log|logger\\.info|print|System\\.out\\.println|log\\.Printf).*[\'"]?(?:password|token|secret|key)[\'"]?',
        cweId: 'CWE-209',
        owaspCategory: 'A05:2021-Security Misconfiguration',
        fixSuggestion: 'Remove logging of sensitive variables or use data masking.'
      },

      {
        id: 'xxe-py',
        name: 'XML External Entity (XXE)',
        description: 'Parsing XML without disabling external entities.',
        severity: ThreatSeverity.High,
        category: ThreatCategory.Vulnerability,
        languages: ['python'],
        pattern: 'etree\\.parse\\s*\\(',
        cweId: 'CWE-611',
        owaspCategory: 'A05:2021-Security Misconfiguration',
        fixSuggestion: 'Use defusedxml or explicitly disable external entity resolution.'
      },
      {
        id: 'xxe-java',
        name: 'XML External Entity (XXE)',
        description: 'Parsing XML without disabling external entities.',
        severity: ThreatSeverity.High,
        category: ThreatCategory.Vulnerability,
        languages: ['java'],
        pattern: 'DocumentBuilderFactory\\.newInstance',
        cweId: 'CWE-611',
        owaspCategory: 'A05:2021-Security Misconfiguration',
        fixSuggestion: 'Configure DocumentBuilderFactory to disallow DOCTYPE declarations.'
      },

      {
        id: 'insecure-cookie-js',
        name: 'Insecure Cookie Configuration',
        description: 'Setting a cookie without the Secure flag.',
        severity: ThreatSeverity.Medium,
        category: ThreatCategory.Configuration,
        languages: ['javascript', 'typescript'],
        pattern: 'cookie.*secure\\s*:\\s*false',
        cweId: 'CWE-614',
        owaspCategory: 'A05:2021-Security Misconfiguration',
        fixSuggestion: 'Always set the Secure flag to true for cookies.'
      }
    ];
  }
}
