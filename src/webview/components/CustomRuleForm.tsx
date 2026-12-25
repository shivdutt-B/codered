import React, { useEffect, useState } from 'react';
import { post } from './shared';

const emptyRule = { name: '', pattern: '', severity: 'Medium', languages: '', fixSuggestion: '' };

export default function CustomRuleForm() {
  const [rule, setRule] = useState(emptyRule);

  // The extension validates and writes the file, so only clear the form once it confirms.
  useEffect(() => {
    const onMessage = (event: MessageEvent) => {
      if (event.data.command === 'customRuleSaved') setRule(emptyRule);
    };
    window.addEventListener('message', onMessage);
    return () => window.removeEventListener('message', onMessage);
  }, []);

  const field = (name: keyof typeof emptyRule) => ({
    value: rule[name],
    onChange: (event: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => setRule({ ...rule, [name]: event.target.value })
  });

  const submit = (event: React.FormEvent) => {
    event.preventDefault();
    const languages = rule.languages.split(',').map(language => language.trim()).filter(Boolean);
    post('addCustomRule', {
      rule: {
        name: rule.name.trim(),
        pattern: rule.pattern,
        severity: rule.severity,
        languages: languages.length > 0 ? languages : ['all'],
        ...(rule.fixSuggestion.trim() ? { fixSuggestion: rule.fixSuggestion.trim() } : {})
      }
    });
  };

  return (
    <form className="rule-form" onSubmit={submit}>
      <label>Name<input type="text" required placeholder="No console.log" {...field('name')} /></label>
      <label>Pattern<span className="muted">Regular expression, matched against each line, ignoring case</span><input type="text" required spellCheck={false} placeholder="console\.log\(" {...field('pattern')} /></label>
      <label>Severity<select {...field('severity')}>{['Critical', 'High', 'Medium', 'Low', 'Info'].map(severity => <option key={severity}>{severity}</option>)}</select></label>
      <label>Languages<span className="muted">VS Code language IDs separated by commas. Leave empty for all.</span><input type="text" placeholder="javascript, python" {...field('languages')} /></label>
      <label>How to fix it<span className="muted">Optional</span><input type="text" {...field('fixSuggestion')} /></label>
      <button className="primary" type="submit">Add rule</button>
    </form>
  );
}
