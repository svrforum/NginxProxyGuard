#!/usr/bin/env node
// Fails when a text in src/i18n/locales has no reader. A text counts as read
// when a string in the source names its key, with or without the namespace, or
// a template could (`https.cause.${code}` reads every https.cause.*). It errs
// on the side of "read". Runs as part of `npm run lint`.
//
//   node scripts/unused-text.mjs            list them, exit 1 if there are any
//   node scripts/unused-text.mjs --delete   take them out of both languages
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const src = process.env.UI_SRC || join(dirname(fileURLToPath(import.meta.url)), '..', 'src');
const locales = join(src, 'i18n', 'locales');

const files = (dir) => readdirSync(dir).flatMap((name) => {
  const path = join(dir, name);
  if (path === locales) return [];
  return statSync(path).isDirectory() ? files(path) : /\.tsx?$/.test(name) ? [path] : [];
});

const loaded = new Set(); // namespaces a component asks for, or names in a key
const names = new Set(); // whole keys, as written
const patterns = new Set(); // keys with a part filled in at run time
const lists = new Set(); // keys read as a whole, with everything below them
const bare = (text) => text.replace(/^[a-zA-Z0-9]+:/, '');
const escape = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

const template = (node) => {
  const parts = [node.head.text, ...node.templateSpans.map((span) => span.literal.text)];
  parts[0] = bare(parts[0]);
  // `${a}.${b}` would read everything.
  if (parts.join('').replace(/[^a-zA-Z]/g, '').length < 4 || !parts.join('').includes('.')) return null;
  return parts.map(escape).join('.+');
};

const visit = (node) => {
  const start = ts.isStringLiteralLike(node) ? node.text : ts.isTemplateExpression(node) ? node.head.text : null;
  if (start !== null) loaded.add(start.split(':')[0]);
  if (ts.isStringLiteralLike(node)) names.add(bare(node.text));
  else if (ts.isTemplateExpression(node)) {
    const pattern = template(node);
    if (pattern) patterns.add(pattern);
  }
  if (ts.isCallExpression(node) && node.arguments.length > 1 && node.arguments[1].getText().includes('returnObjects')) {
    const key = node.arguments[0];
    if (ts.isStringLiteralLike(key)) lists.add(escape(bare(key.text)));
    else if (ts.isTemplateExpression(key)) lists.add(template(key) ?? '(?!)');
  }
  ts.forEachChild(node, visit);
};
for (const path of files(src).filter((p) => !p.startsWith(join(src, 'i18n')))) visit(ts.createSourceFile(path, readFileSync(path, 'utf8'), ts.ScriptTarget.Latest, true));

const whole = new RegExp(`^(?:${[...patterns, ...[...names].filter((n) => /[a-zA-Z]\.$/.test(n)).map((n) => `${escape(n)}.+`)].join('|')})$`);
const under = new RegExp(`^(?:${[...lists].join('|') || '(?!)'})(?:\\.|$)`);
const read = (key, namespace) => {
  if (!loaded.has(namespace)) return false;
  const base = key.replace(/_(?:ordinal_)?(?:zero|one|two|few|many|other)$/, '');
  return [key, base].some((k) => names.has(k) || whole.test(k) || under.test(k));
};

let unused = 0;
const prune = (object, prefix, namespace, report) => Object.fromEntries(Object.entries(object).flatMap(([name, value]) => {
  const key = prefix + name;
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    const rest = prune(value, `${key}.`, namespace, report);
    return Object.keys(rest).length > 0 ? [[name, rest]] : [];
  }
  if (read(key, namespace)) return [[name, value]];
  report(key);
  return [];
}));

for (const language of readdirSync(locales)) {
  for (const file of readdirSync(join(locales, language))) {
    const path = join(locales, language, file);
    const text = readFileSync(path, 'utf8');
    const kept = prune(JSON.parse(text), '', file.replace('.json', ''), (key) => {
      unused++;
      if (!process.argv.includes('--delete')) console.log(`${language}/${file.replace('.json', '')}:${key}`);
    });
    if (process.argv.includes('--delete')) writeFileSync(path, JSON.stringify(kept, null, 2) + (text.endsWith('\n') ? '\n' : ''));
  }
}
if (unused > 0 && !process.argv.includes('--delete')) {
  console.error(`\n${unused} texts have no reader. Take them out with: node scripts/unused-text.mjs --delete`);
  process.exit(1);
}
console.log(process.argv.includes('--delete') ? `${unused} texts deleted.` : 'Every text has a reader.');
