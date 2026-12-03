import test from 'node:test';
import assert from 'node:assert/strict';
import { secureServiceUrl } from '../src/security.js';

test('allows HTTPS remote services', () => {
  assert.equal(
    secureServiceUrl('https://api.example.com/'),
    'https://api.example.com'
  );
});

test('allows HTTP loopback development services', () => {
  for (const url of [
    'http://localhost:3180/',
    'http://127.0.0.1:3180/',
    'http://[::1]:3180/'
  ]) {
    assert.ok(secureServiceUrl(url).startsWith('http://'));
  }
});

test('rejects remote HTTP services', () => {
  for (const url of [
    'http://example.com',
    'http://192.168.1.10:3180',
    'http://10.0.0.2'
  ]) {
    assert.throws(() => secureServiceUrl(url), /must use HTTPS/);
  }
});

test('rejects invalid URLs and embedded credentials', () => {
  assert.throws(() => secureServiceUrl('not-a-url'));
  assert.throws(
    () => secureServiceUrl('https://user:pass@example.com'),
    /embedded credentials/
  );
});
