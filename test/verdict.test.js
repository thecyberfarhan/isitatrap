import { test } from 'node:test';
import assert from 'node:assert/strict';
import { verdict, sortFindings } from '../src/verdict.js';

const f = (severity) => ({ severity });

test('any red flag makes it red', () => assert.equal(verdict([f('low'), f('high')]).level, 'red'));
test('two warnings make it amber "be careful"', () => assert.equal(verdict([f('medium'), f('medium')]).title, 'Be careful'));
test('one warning is amber but mild', () => assert.match(verdict([f('medium'), f('low'), f('low')]).title, /one thing/));
test('notes alone stay green', () => assert.equal(verdict([f('low'), f('low')]).level, 'green'));
test('nothing is green', () => assert.equal(verdict([]).level, 'green'));
test('sorts worst first', () => assert.deepEqual(sortFindings([f('low'), f('high'), f('medium')]).map((x) => x.severity), ['high', 'medium', 'low']));
