import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeMessage, extractIndicators, parseRepo, parseDomain } from '../src/message.js';

const ids = (text) => analyzeMessage(text).map((f) => f.id).sort();

test('flags a classic pay-to-join internship offer', () => {
  const msg = `Dear Candidate, congratulations! You have been directly selected for our remote internship.
  To confirm your seat, pay the one-time registration fee of PKR 2,500 within 24 hours.
  Join our WhatsApp group for onboarding: https://chat.whatsapp.com/AbCdEf`;
  assert.deepEqual(ids(msg), ['fee', 'generic', 'nointerview', 'offplatform', 'urgency'].sort());
});

test('flags task scams and crypto payouts', () => {
  const msg = 'Earn 500 per day by completing simple online tasks: like YouTube videos and get your daily commission in USDT.';
  const got = ids(msg);
  for (const id of ['task', 'crypto', 'pay']) assert.ok(got.includes(id), `expected ${id} in ${got}`);
});

test('flags a fake coding-test lure', () => {
  const msg = 'Before the technical round, please clone the repo https://github.com/acme-hiring/test-dapp and run npm install, then npm start.';
  assert.ok(ids(msg).includes('runcode'));
  assert.deepEqual(extractIndicators(msg).repos, ['acme-hiring/test-dapp']);
});

test('flags a free email sender and early ID requests', () => {
  const msg = 'Send a copy of your CNIC and bank account details to hr.globaltech@gmail.com to process your offer.';
  const got = ids(msg);
  assert.ok(got.includes('freemail'));
  assert.ok(got.includes('personal'));
});

test('stays quiet on a normal interview invite', () => {
  const msg = `Hi Farhan, thanks for applying to the Security Analyst role at Example Corp.
  We'd like to invite you to a 45 minute video interview with our security lead next Tuesday.
  Please pick a time that suits you: https://calendly.com/example-corp/interview
  Best, Sara (sara@example.com)`;
  assert.deepEqual(analyzeMessage(msg), []);
});

test('extracts company domains but not platforms or free mail', () => {
  const ind = extractIndicators('Write to jobs@acme-careers.co or hr@gmail.com, see https://www.acme-careers.co/apply and https://linkedin.com/company/acme');
  assert.deepEqual(ind.domains, ['acme-careers.co']);
});

test('parses repo and domain inputs in the forms people paste them', () => {
  assert.deepEqual(parseRepo('https://github.com/acme/test-task.git'), { owner: 'acme', repo: 'test-task' });
  assert.deepEqual(parseRepo('github.com/acme/test-task/tree/main/src'), { owner: 'acme', repo: 'test-task' });
  assert.deepEqual(parseRepo('acme/test-task'), { owner: 'acme', repo: 'test-task' });
  assert.equal(parseRepo('not a repo'), null);
  assert.equal(parseDomain('HR@Acme-Careers.co'), 'acme-careers.co');
  assert.equal(parseDomain('https://www.example.com/jobs?id=1'), 'example.com');
  assert.equal(parseDomain('nonsense'), null);
});
