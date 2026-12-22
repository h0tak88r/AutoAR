import { parse, type Root } from "postcss";

export function readThemePreset(css: string, file: string) {
  const root = parse(css);
  const comments = root.nodes
    .filter((node) => node.type === "comment")
    .map((comment) => comment.text)
    .join("\n");

  const fallback = file.replace(/\.css$/, "");
  let label = comments.match(/^[ \t]*\*?[ \t]*label:(.*)$/m)?.[1].trim();
  let value = comments.match(/^[ \t]*\*?[ \t]*value:(.*)$/m)?.[1].trim();

  if (!label) {
    console.warn(`⚠️ No 'label:' found in ${file}, using filename as fallback.`);
    label = fallback;
  }
  if (!value) {
    console.warn(`⚠️ No 'value:' found in ${file}, using filename as fallback.`);
    value = fallback;
  }

  return { label, value, primary: readThemeColors(root, value) };
}

export function readThemeColors(css: string | Root, preset?: string): { light: string; dark: string } {
  const root = typeof css === "string" ? parse(css) : css;
  const light = preset ? `:root[data-theme-preset="${preset}"]` : ":root";
  const dark = preset ? `.dark${light}` : ".dark";
  const primary = { light: "", dark: "" };

  root.walkDecls("--primary", (declaration) => {
    const rule = declaration.parent;
    if (rule?.type !== "rule" || rule.parent?.type !== "root") return;

    if (rule.selectors.includes(light)) primary.light = declaration.value.trim();
    if (rule.selectors.includes(dark)) primary.dark = declaration.value.trim();
  });

  return primary;
}
