import ts from "typescript";

// Parse without type checking so only literal arguments of direct t() calls
// count, with the same escape handling as the TypeScript source.
export function literalTranslationKeys(fileName, source) {
  const file = ts.createSourceFile(fileName, source, ts.ScriptTarget.Latest);
  const keys = [];
  function visit(node) {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "t") {
      const key = node.arguments[0];
      if (key && ts.isStringLiteralLike(key)) keys.push(key.text);
    }
    ts.forEachChild(node, visit);
  }
  visit(file);
  return keys;
}

// JSON.parse keeps only the last value. Inspect the original properties so
// differently escaped spellings of the same key are compared by decoded text.
export function duplicateDictionaryKeys(fileName, source) {
  const root = ts.parseJsonText(fileName, source).statements[0]?.expression;
  if (!root || !ts.isObjectLiteralExpression(root)) return [];
  const seen = new Set();
  const duplicates = new Set();
  for (const property of root.properties) {
    if (!ts.isPropertyAssignment(property) || !ts.isStringLiteral(property.name)) continue;
    const key = property.name.text;
    if (seen.has(key)) duplicates.add(key);
    seen.add(key);
  }
  return [...duplicates];
}

// The UI renders flat <b> and <code> spans. Count complete pairs so translators
// can reorder phrases, but reject stray, crossed or nested tags.
function formattingTags(text) {
  const tags = text.match(/<\/?(?:b|code)>/g) ?? [];
  const spans = text.match(/<(b|code)>.*?<\/\1>/g) ?? [];
  return tags.length === spans.length * 2 ? tags.sort().join(",") : null;
}

export function preservesFormatting(key, value) {
  const expected = formattingTags(key);
  return expected !== null && expected === formattingTags(value);
}

// Keep the literal Go template examples ({{.Title}}, {{json .Value}}) as well
// as UI variables ({count}). Translations can reorder them but must keep repeats.
export function placeholders(text) {
  return (text.match(/\{\{[^{}]+\}\}|\{\w+\}/g) ?? []).sort().join(",");
}
