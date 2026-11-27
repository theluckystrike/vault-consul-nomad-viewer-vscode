'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

const {
  parseHashiConfig,
  detectFormat,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
} = require('../src/hashiview');
const { HashiViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const sampleNomad = fs.readFileSync(path.join(__dirname, '..', 'samples', 'payments.nomad.hcl'), 'utf8');
const sampleVault = fs.readFileSync(path.join(__dirname, '..', 'samples', 'vault.hcl'), 'utf8');
const samplePolicy = fs.readFileSync(path.join(__dirname, '..', 'samples', 'policy.hcl'), 'utf8');
const sampleConsul = fs.readFileSync(path.join(__dirname, '..', 'samples', 'consul.hcl'), 'utf8');

describe('hashiview parser and auditor', () => {
  it('detects Nomad, Vault Server, Vault ACL Policy and Consul formats', () => {
    assert.equal(detectFormat(sampleNomad, 'payments.nomad.hcl'), 'Nomad Job');
    assert.equal(detectFormat(sampleVault, 'vault.hcl'), 'Vault Server');
    assert.equal(detectFormat(samplePolicy, 'policy.hcl'), 'Vault ACL Policy');
    assert.equal(detectFormat(sampleConsul, 'consul.hcl'), 'Consul Config');
  });

  it('parses Nomad job/group/task topology and flags privileged, raw_exec and latest image', () => {
    const parsed = parseHashiConfig(sampleNomad, 'payments.nomad.hcl');
    assert.equal(parsed.meta.format, 'Nomad Job');
    assert.equal(parsed.meta.primarySubject, 'payments-api');
    assert.ok(parsed.stats.rowCount >= 5);
    assert.ok(parsed.stats.topoCount >= 4);
    assert.ok(parsed.stats.aclCount >= 2);
    const rules = parsed.findings.map((f) => f.rule);
    assert.ok(rules.includes('nomad-privileged-task'));
    assert.ok(rules.includes('nomad-raw-exec-driver'));
    assert.ok(rules.includes('nomad-unpinned-image'));
    assert.ok(rules.includes('nomad-missing-resources'));
  });

  it('parses Vault server config and flags tls_disable, disable_mlock and file storage', () => {
    const parsed = parseHashiConfig(sampleVault, 'vault.hcl');
    assert.equal(parsed.meta.format, 'Vault Server');
    const rules = parsed.findings.map((f) => f.rule);
    assert.ok(rules.includes('vault-tls-disabled'));
    assert.ok(rules.includes('vault-disable-mlock'));
    assert.ok(rules.includes('vault-file-storage-ha'));
  });

  it('parses Vault ACL policy and flags wildcard sudo', () => {
    const parsed = parseHashiConfig(samplePolicy, 'policy.hcl');
    assert.equal(parsed.meta.format, 'Vault ACL Policy');
    assert.equal(parsed.stats.aclCount, 2);
    const rules = parsed.findings.map((f) => f.rule);
    assert.ok(rules.includes('vault-wildcard-sudo-acl'));
  });

  it('parses Consul config and flags default_policy allow, verify_incoming false and missing encrypt', () => {
    const parsed = parseHashiConfig(sampleConsul, 'consul.hcl');
    assert.equal(parsed.meta.format, 'Consul Config');
    const rules = parsed.findings.map((f) => f.rule);
    assert.ok(rules.includes('consul-acl-default-allow'));
    assert.ok(rules.includes('consul-verify-incoming-disabled'));
    assert.ok(rules.includes('consul-wildcard-client-addr'));
    assert.ok(rules.includes('consul-missing-gossip-encrypt'));
  });

  it('filters view model rows by kind and text', () => {
    const parsed = parseHashiConfig(sampleNomad, 'payments.nomad.hcl');
    const vm = new HashiViewModel(parsed, 'payments.nomad.hcl', Buffer.byteLength(sampleNomad));
    assert.equal(vm.totalCount(), parsed.rows.length);
    const fCount = vm.setFilter({ kind: 'findings', text: '' });
    assert.ok(fCount >= 2);
    const tCount = vm.setFilter({ kind: 'task', text: 'server' });
    assert.equal(tCount, 1);
    const det = vm.detail(vm.rows(0, 10)[0].index);
    assert.equal(det.name, 'server');
  });

  it('generates audit, diff, CSV and Markdown inventory reports', () => {
    const p1 = parseHashiConfig(sampleNomad, 'payments.nomad.hcl');
    const p2 = parseHashiConfig(sampleVault, 'vault.hcl');
    const audit = buildAuditMarkdown([{ fileName: 'payments.nomad.hcl', parsed: p1 }]);
    assert.match(audit, /Vault, Consul & Nomad Security Audit/);
    assert.match(audit, /nomad-privileged-task/);
    const diff = buildDiffMarkdown('payments.nomad.hcl', p1, 'vault.hcl', p2);
    assert.match(diff, /HashiCorp HCL Config Diff/);
    const csv = buildInventoryCsv(p1);
    assert.match(csv, /line,name,scope,kind,value,posture,risk/);
    const md = buildInventoryMarkdown(p1, 'payments.nomad.hcl');
    assert.match(md, /HashiCorp Inventory: payments\.nomad\.hcl/);
  });

  it('renders strict CSP HTML with nonce', () => {
    const policy = csp('vscode-resource:', 'abc123');
    assert.match(policy, /default-src 'none'/);
    assert.match(policy, /script-src 'nonce-abc123'/);
    const html = editorHtml({ cspSource: 'vscode-resource:', script: 'viewer.js', styleUri: 'viewer.css', title: 'payments.nomad.hcl', nonce: 'abc123' });
    assert.match(html, /Content-Security-Policy/);
    assert.match(html, /payments\.nomad\.hcl/);
  });
});
