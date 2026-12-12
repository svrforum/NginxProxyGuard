#!/usr/bin/env node
// Fails when UI source goes around the design tokens: palette-scale colour
// utilities, `dark:` variants, gradients, emoji in JSX, `transition-all`, a
// raw <select>/<textarea> where a shared component exists, or a radius/shadow
// from Tailwind's own scale instead of the role scale. Runs as part of
// `npm run lint`. The tokens live in src/index.css, the components that map
// them to classes in src/components/ui/.
//
//   node scripts/check-design-tokens.mjs            list violations, exit 1 if any
//   node scripts/check-design-tokens.mjs --summary  counts per folder, always exit 0
//
// A line is exempt when it, or the line above it, carries
// `design-tokens-allow: <reason>`. components/ui/ is where the tokens are mapped
// to classes, so the colour, dark: and raw-control rules do not apply there.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const root = process.env.UI_SRC || join(here, '..', 'src');
const summary = process.argv.includes('--summary');

const HUES =
  'slate|gray|zinc|stone|neutral|primary|indigo|blue|sky|cyan|teal|emerald|green|lime|yellow|amber|orange|red|rose|pink|fuchsia|purple|violet';
const PROPS =
  'bg|text|border|ring|divide|outline|fill|stroke|from|via|to|placeholder|decoration|caret|accent|shadow';

const rules = [
  {
    id: 'palette-colour',
    hint: 'use a semantic token (bg-surface, text-fg-muted, border-subtle, …)',
    re: new RegExp(`\\b(?:${PROPS})-(?:${HUES})-[0-9]{2,3}\\b`),
    ext: ['.tsx', '.ts'],
    skipUi: true,
  },
  { id: 'dark-variant', hint: 'tokens already switch with the theme', re: /\bdark:/, ext: ['.tsx'], skipUi: true },
  { id: 'gradient', hint: 'flat surfaces only', re: /bg-gradient|bg-linear|\bfrom-|\bvia-/, ext: ['.tsx'] },
  { id: 'emoji', hint: 'use an icon from components/ui/icons', re: /[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u, ext: ['.tsx'] },
  { id: 'transition-all', hint: 'name the properties that change', re: /transition-all/, ext: ['.tsx'] },
  { id: 'raw-control', hint: 'use Select / Textarea from components/ui', re: /<(?:select|textarea)\b/, ext: ['.tsx'], skipUi: true },
  {
    id: 'off-scale',
    hint: 'radius: rounded-badge/control/section/card/modal/full; shadow: shadow-raised/modal or none',
    re: /(?<![-\w/.])(?:rounded(?:-[trblse]{1,2})?(?:-(?:sm|md|lg|xl|2xl|3xl))?|shadow(?:-(?:sm|md|lg|xl|2xl))?)(?=[\s'"`}]|$)/,
    ext: ['.tsx'],
    skipUi: true,
    skipComments: true,
  },
];

const ALLOW = /design-tokens-allow:/;
const COMMENT = /^\s*(?:\/\/|\/\*|\*)/;

function* walk(dir) {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) yield* walk(path);
    else yield path;
  }
}

const hits = [];
for (const file of walk(root)) {
  const rel = relative(root, file).split(sep).join('/');
  const active = rules.filter((r) => r.ext.some((e) => rel.endsWith(e)) && !(r.skipUi && rel.startsWith('components/ui/')));
  if (active.length === 0) continue;
  const lines = readFileSync(file, 'utf8').split('\n');
  lines.forEach((line, i) => {
    if (ALLOW.test(line) || (i > 0 && ALLOW.test(lines[i - 1]))) return;
    const comment = COMMENT.test(line);
    for (const rule of active) {
      if (rule.skipComments && comment) continue;
      if (rule.re.test(line)) hits.push({ rel, line: i + 1, rule });
    }
  });
}

if (summary) {
  const groups = new Map();
  for (const { rel, rule } of hits) {
    const parts = rel.split('/');
    const key = parts.length > 2 ? parts.slice(0, 2).join('/') : parts.length > 1 ? parts[0] + '/(files)' : '(root)';
    const row = groups.get(key) ?? {};
    row[rule.id] = (row[rule.id] ?? 0) + 1;
    groups.set(key, row);
  }
  const total = {};
  for (const { rule } of hits) total[rule.id] = (total[rule.id] ?? 0) + 1;
  const fmt = (row) => rules.map((r) => `${r.id}=${row[r.id] ?? 0}`).join('  ');
  for (const [key, row] of [...groups].sort()) console.log(key.padEnd(40), fmt(row));
  console.log('TOTAL'.padEnd(40), fmt(total));
  process.exit(0);
}

for (const { rel, line, rule } of hits) console.log(`src/${rel}:${line}  ${rule.id}  — ${rule.hint}`);
if (hits.length > 0) {
  console.error(`\n${hits.length} design-token violation(s). Tokens: src/index.css; components: src/components/ui/.`);
  process.exit(1);
}
console.log('design tokens: ok');
