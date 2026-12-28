// Embeds transat_bbs.c and the real output of --selftest into index.html (idempotent).
// Usage: node tools/embed.js index.html transat_bbs.c selftest.txt   (or: make embed)
const fs = require('fs');
const [htmlPath, cPath, selftestPath] = process.argv.slice(2);
if (!selftestPath) { console.error('usage: node tools/embed.js index.html transat_bbs.c selftest.txt'); process.exit(2); }
let html = fs.readFileSync(htmlPath, 'utf8');
const c = fs.readFileSync(cPath, 'utf8').replace(/\r\n/g, '\n').replace(/\n$/, '');
const st = fs.readFileSync(selftestPath, 'utf8').replace(/\r\n/g, '\n').replace(/\n$/, '');
if (/<\/script/i.test(c)) throw new Error('the C source contains </script');
const open = '<script type="text/plain" id="c-source">\n';
const i = html.indexOf(open), j = html.indexOf('\n</script>', i + open.length);
if (i < 0 || j < 0) throw new Error('c-source block not found');
html = html.slice(0, i + open.length) + c + html.slice(j);
html = html.replace(/const C_SELFTEST = ".*?";\n/, () => `const C_SELFTEST = ${JSON.stringify(st)};\n`);
fs.writeFileSync(htmlPath, html);
console.log(`${htmlPath}: ${html.length} bytes; C source: ${c.split('\n').length} lines`);
