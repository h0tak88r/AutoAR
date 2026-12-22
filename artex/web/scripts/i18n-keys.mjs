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
