import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const WEB_DIR = path.resolve(__dirname, '..', 'web');

test('web/_headers enforces zero-upload CSP and framing protections', () => {
  const headers = fs.readFileSync(path.join(WEB_DIR, '_headers'), 'utf8');
  assert.match(headers, /Content-Security-Policy:.*connect-src 'none'/i);
  assert.match(headers, /Content-Security-Policy:.*script-src 'self'/i);
  assert.match(headers, /Content-Security-Policy:.*style-src 'self'/i);
  assert.match(headers, /X-Frame-Options:\s*DENY/i);
  assert.match(headers, /X-Content-Type-Options:\s*nosniff/i);
});

test('web/index.html and web/404.html have zero external asset tags and zero inline handlers', () => {
  for (const name of ['index.html', '404.html']) {
    const html = fs.readFileSync(path.join(WEB_DIR, name), 'utf8');
    assert.doesNotMatch(html, /<script[^>]+src=["']https?:\/\//i, `${name} must not load external scripts`);
    assert.doesNotMatch(html, /<link[^>]+href=["']https?:\/\//i, `${name} must not load external stylesheets or fonts`);
    assert.doesNotMatch(html, /\son[a-z]+\s*=/i, `${name} must not contain inline event handlers`);
  }
  const indexHtml = fs.readFileSync(path.join(WEB_DIR, 'index.html'), 'utf8');
  assert.match(indexHtml, /role="tab"/);
  assert.match(indexHtml, /role="tabpanel"/);
});

test('web/app.js avoids DOM XSS sinks and passes node --check', () => {
  const appPath = path.join(WEB_DIR, 'app.js');
  const js = fs.readFileSync(appPath, 'utf8');
  assert.doesNotMatch(js, /\.innerHTML\s*=/);
  assert.doesNotMatch(js, /\.outerHTML\s*=/);
  assert.doesNotMatch(js, /insertAdjacentHTML\s*\(/);
  assert.doesNotMatch(js, /document\.write\s*\(/);
  assert.doesNotMatch(js, /\beval\s*\(/);
  execFileSync(process.execPath, ['--check', appPath], { stdio: 'pipe' });
});
