import { SecurityRule, ThreatSeverity, ThreatCategory } from '../core/types';
import * as https from 'https';

export class RuleDatabase {
  private rules: SecurityRule[];
  
  constructor() {
    this.rules = this.initializeRules();
  }
  
  initialize(): void {
    this.rules = this.initializeRules();
  }

  public async loadCustomWorkspaceRules(workspaceUri: string): Promise<void> {
    try {
      const vscode = require('vscode');
      const uri = vscode.Uri.joinPath(vscode.Uri.parse(workspaceUri), '.threatlens.json');
      const data = await vscode.workspace.fs.readFile(uri);
      const jsonStr = Buffer.from(data).toString('utf8');
      const customRules = JSON.parse(jsonStr);
      
      if (Array.isArray(customRules)) {
        const formatted = customRules.map((r: any) => ({
          ...r,
          id: r.id || `custom-${Date.now()}-${Math.random().toString(36).substr(2, 5)}`,
          category: r.category || ThreatCategory.Configuration,
          name: `[Custom] ${r.name || 'Unnamed Rule'}`
        }));
        
        this.rules = this.rules.filter(r => !r.name.startsWith('[Custom]'));
        this.rules = [...this.rules, ...formatted];
      }
    } catch (e) {
    }
  }

  public async fetchDynamicRules(url: string): Promise<boolean> {
    return new Promise((resolve) => {
      https.get(url, (res) => {
        let data = '';
        res.on('data', (chunk) => data += chunk);
        res.on('end', () => {
          try {
            const remoteRules = JSON.parse(data);
            if (Array.isArray(remoteRules)) {
              this.rules = [...this.rules, ...remoteRules];
              resolve(true);
            }
          } catch (e) {
            resolve(false);
          }
        });
      }).on('error', () => resolve(false));
    });
  }
  
  getRulesForLanguage(languageId: string): SecurityRule[] {
    return this.rules.filter(rule => 
      rule.languages.includes('all') || 
      rule.languages.includes(languageId)
    );
  }
  
  getAllRules(): SecurityRule[] {
    return this.rules;
  }
  
  getRuleById(id: string): SecurityRule | undefined {
    return this.rules.find(rule => rule.id === id);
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
        pattern: 'query\\s*\\(.*[`\'"]\\s*SELECT.*\\+|query\\s*\\(.*\\$\\{',
        cweId: 'CWE-89',
        owaspCategory: 'A03:2021-Injection',
        fixSuggestion: 'Use parameterized queries or prepared statements.',
        fix: { title: 'Use parameterized query', description: 'Replace string concatenation with parameterized query placeholder', replacement: 'db.query("SELECT * FROM users WHERE id = ?", [userInput]);' }
      },
      {
        id: 'sql-inj-py',
        name: 'SQL Injection in Python',
        description: 'f-string or string formatting used in SQL execution.',
        severity: ThreatSeverity.Critical,
        category: ThreatCategory.Vulnerability,
        languages: ['python'],
        pattern: 'execute\\s*\\(\\s*f[\'"].*SELECT|cursor\\.execute\\s*\\(.*%\\s*\\(',
        cweId: 'CWE-89',
        owaspCategory: 'A03:2021-Injection',
        fixSuggestion: 'Use parameterized queries with parameterized binding.',
        fix: { title: 'Use parameterized query', description: 'Use %s placeholders with tuple parameters', replacement: 'cursor.execute("SELECT * FROM users WHERE id = %s", (user_input,))' }
      },
      {
        id: 'sql-inj-java',
        name: 'SQL Injection in Java',
        description: 'String concatenation used in SQL execution.',
        severity: ThreatSeverity.Critical,
        category: ThreatCategory.Vulnerability,
        languages: ['java'],
        pattern: 'Statement.*execute.*\\+.*[\'"]|createQuery.*\\+',
        cweId: 'CWE-89',
        owaspCategory: 'A03:2021-Injection',
        fixSuggestion: 'Use PreparedStatement instead of Statement with string concatenation.',
        fix: { title: 'Use PreparedStatement', description: 'Replace Statement with PreparedStatement', replacement: 'PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?"); ps.setString(1, userInput);' }
      },
      {
        id: 'sql-inj-go',
        name: 'SQL Injection in Go',
        description: 'String formatting used in SQL execution.',
        severity: ThreatSeverity.Critical,
        category: ThreatCategory.Vulnerability,
        languages: ['go'],
        pattern: 'db\\.Query\\s*\\(.*fmt\\.Sprintf.*SELECT|db\\.Exec\\s*\\(.*\\+',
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
        pattern: '\\.innerHTML\\s*=',
        cweId: 'CWE-79',
        owaspCategory: 'A03:2021-Injection',
        fixSuggestion: 'Use textContent or securely sanitize input before assignment.',
        fix: { title: 'Use textContent instead', description: 'Replace innerHTML with textContent to prevent XSS', replacement: 'element.textContent = sanitizedInput;' }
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
        pattern: 'exec\\s*\\(.*\\+|exec\\s*\\(.*\\$\\{',
        cweId: 'CWE-78',
        owaspCategory: 'A03:2021-Injection',
        fixSuggestion: 'Use child_process.execFile or spawn with array of arguments instead of string.',
        fix: { title: 'Use execFile with args array', description: 'Avoid shell interpretation by using execFile', replacement: 'const { execFile } = require("child_process"); execFile(cmd, args, callback);' }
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
        fix: { title: 'Use subprocess with list args', description: 'Pass arguments as a list with shell=False', replacement: 'subprocess.run(["cmd", arg1, arg2], shell=False, check=True)' }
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
        fix: { title: 'Replace eval with JSON.parse', description: 'Use JSON.parse for data or Function constructor for expressions', replacement: 'const result = JSON.parse(userInput);' }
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
        pattern: 'createHash\\s*\\(\\s*[\'"](?:md5|sha1)[\'"\\)]',
        cweId: 'CWE-327',
        owaspCategory: 'A02:2021-Cryptographic Failures',
        fixSuggestion: 'Use SHA-256 or stronger algorithms.',
        fix: { title: 'Use SHA-256', description: 'Replace MD5/SHA1 with SHA-256', replacement: 'const hash = crypto.createHash("sha256").update(data).digest("hex");' }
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
        pattern: '[\'"]http:\\/\\/(?!localhost|127\\.0\\.0\\.1|0\\.0\\.0\\.0)',
        cweId: 'CWE-319',
        owaspCategory: 'A02:2021-Cryptographic Failures',
        fixSuggestion: 'Replace http:// with https://',
        fix: { title: 'Use HTTPS', description: 'Replace http:// with https:// in the URL', replacement: '"https://"' }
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
