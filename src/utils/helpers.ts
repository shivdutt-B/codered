const C_LIKE_LANGUAGES = new Set([
  'javascript', 'typescript', 'javascriptreact', 'typescriptreact', 'java', 'c', 'cpp', 'csharp',
  'go', 'rust', 'swift', 'kotlin', 'dart', 'scala', 'css', 'scss', 'less', 'json', 'jsonc'
]);

/**
 * Marks which lines contain nothing but comments.
 * ponytail: line-based, so only blocks that open at the start of a line are tracked. Use a tokenizer if that falls short.
 */
export function findCommentLines(lines: string[], languageId: string): boolean[] {
  // '#' starts a directive in C and a private field in JS, not a comment.
  const hashComments = !C_LIKE_LANGUAGES.has(languageId);
  let blockEnd: string | null = null;

  return lines.map(line => {
    let rest = line.trim();
    if (!blockEnd) {
      if (rest.startsWith('//') || (hashComments && rest.startsWith('#')) || rest === '*' || rest.startsWith('* ')) return true;
      if (rest.startsWith('/*')) blockEnd = '*/';
      else if (rest.startsWith('<!--')) blockEnd = '-->';
      else return false;
      rest = rest.slice(2);
    }

    const end = rest.indexOf(blockEnd);
    if (end < 0) return true;
    rest = rest.slice(end + blockEnd.length).trim();
    blockEnd = null;
    return rest === '' || rest.startsWith('//');
  });
}
