const fs = require('fs');
const path = require('path');

const { RuleDatabase } = require('./out/rules/ruleDatabase');
const { SecretDetectionEngine } = require('./out/engines/secretDetection');
const { VulnerabilityEngine } = require('./out/engines/vulnerabilityDetection');

console.log("=========================================================================");
console.log("               THREATLENS STATIC ANALYSIS ENGINE BENCHMARK               ");
console.log("=========================================================================");

const ruleDb = new RuleDatabase();
const secretEngine = new SecretDetectionEngine();
const vulnEngine = new VulnerabilityEngine(ruleDb);

function testFile(filePath, languageId) {
    console.log(`\n📄 Scanning File: ${filePath} (${languageId})`);
    console.log("-------------------------------------------------------------------------");

    const text = fs.readFileSync(filePath, 'utf8');

    const secrets = secretEngine.scanDocument(text, languageId);
    const vulns = vulnEngine.scanDocument(text, languageId);

    const allFindings = [...secrets, ...vulns];

    console.log(`Found ${allFindings.length} Security Threat(s):\n`);

    allFindings.forEach((f, idx) => {
        const lineNo = f.line + 1;
        const sevColor = f.severity === 'Critical' || f.severity === 'High' ? '🔴' : '⚠️';
        console.log(`${idx + 1}. ${sevColor} [${f.severity}] ${f.rule}`);
        console.log(`   Line ${lineNo}: ${f.message}`);
        if (f.cweId || f.cwe) console.log(`   CWE: ${f.cweId || f.cwe}`);
        if (f.fixSuggestion || (f.fix && f.fix.description)) {
            console.log(`   💡 Fix: ${f.fixSuggestion || f.fix.description}`);
        }
        console.log("");
    });
}

testFile(path.join(__dirname, 'test_vulnerable_app.js'), 'javascript');
testFile(path.join(__dirname, 'test_vulnerable_app.py'), 'python');

console.log("=========================================================================");
console.log("                     BENCHMARK SCAN COMPLETED CLEANLY                    ");
console.log("=========================================================================");
