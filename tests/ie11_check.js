const acorn = require('acorn'); const fs = require('fs');
const html = fs.readFileSync(process.argv[2], 'utf8');
const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => m[1]);
let ok = true;
for (const src of scripts) {
  try { acorn.parse(src, { ecmaVersion: 5 }); console.log('ES5 syntax OK (' + src.length + ' chars)'); }
  catch (e) { ok = false; console.log('NOT ES5: ' + e.message + ' -> ' + src.split('\n')[e.loc.line-1].trim().slice(0,120)); }
}
// IE11-unsupported APIs
const bad = ['Math.log10','.remove()','Array.from','.includes(','.startsWith(','.endsWith(','Object.assign','new Set','new Map','fetch(','.closest(','Promise','.find(','.findIndex(','padStart','String.raw','.repeat('];
for (const src of scripts) for (const b of bad) if (src.includes(b)) { ok = false; console.log('IE11-unsupported API used: ' + b); }
if (/var\(--/.test(html)) { ok = false; console.log('CSS custom properties used'); }
if (/display:\s*grid/.test(html)) { ok = false; console.log('CSS grid used'); }
console.log(ok ? 'IE11 COMPATIBILITY CHECK PASSED' : 'IE11 COMPATIBILITY CHECK FAILED'); process.exit(ok?0:1);
