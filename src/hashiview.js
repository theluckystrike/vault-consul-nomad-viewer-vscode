'use strict';
// Offline HashiCorp HCL parser & security auditor for Nomad jobs, Vault server/ACL policies and Consul configs.
// Zero network calls, zero subprocesses, pure JavaScript.

function stripComments(line) {
  let inStr = false;
  let quote = '';
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (inStr) {
      if (ch === '\\') { i += 1; continue; }
      if (ch === quote) inStr = false;
    } else {
      if (ch === '"' || ch === "'") { inStr = true; quote = ch; }
      else if (ch === '#' || (ch === '/' && line[i + 1] === '/')) return line.slice(0, i);
    }
  }
  return line;
}

function unquote(s) {
  const t = String(s || '').trim();
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) {
    return t.slice(1, -1);
  }
  return t;
}

function parseList(val) {
  const m = String(val || '').match(/\[([^\]]*)\]/);
  if (!m) return [];
  return m[1].split(',').map((x) => unquote(x.trim())).filter(Boolean);
}

function detectFormat(text, fileName = '') {
  const lower = String(fileName || '').toLowerCase();
  const src = String(text || '');
  if (/\.nomad(\.hcl)?$/i.test(lower) || /^\s*job\s+"[^"]+"\s*\{/m.test(src)) return 'Nomad Job';
  if (/policy/i.test(lower) || (/^\s*path\s+"[^"]+"\s*\{/m.test(src) && /\bcapabilities\s*=/m.test(src))) return 'Vault ACL Policy';
  if (/vault/i.test(lower) || /^\s*(storage|listener|seal)\s+"[^"]+"\s*\{/m.test(src) || /\bdisable_mlock\b/m.test(src)) return 'Vault Server';
  if (/consul/i.test(lower) || /^\s*(connect|acl|telemetry|service|services)\s*\{/m.test(src) || /\bdatacenter\s*=/m.test(src)) return 'Consul Config';
  if (/^\s*path\s+"[^"]+"\s*\{/m.test(src)) return 'Vault ACL Policy';
  return 'HashiCorp HCL';
}

function parseHclBlocks(text) {
  const lines = String(text || '').replace(/\r\n/g, '\n').split('\n');
  const root = { type: 'root', labels: [], line: 1, attrs: {}, attrLines: {}, children: [], rawLines: [] };
  const stack = [root];

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const rawLine = lines[i];
    const clean = stripComments(rawLine).trim();
    if (!clean) continue;

    const current = stack[stack.length - 1];
    current.rawLines.push(rawLine);

    // Closing brace on its own line
    if (clean === '}' || clean === '},') {
      if (stack.length > 1) stack.pop();
      continue;
    }

    // Block header: e.g. job "payments" {  or  listener "tcp" {  or  connect {
    const blockMatch = clean.match(/^([A-Za-z0-9_.-]+)((?:\s+"[^"]*"|\s+[A-Za-z0-9_.-]+)*)\s*\{(.*)$/);
    if (blockMatch && !clean.includes('=')) {
      const bType = blockMatch[1];
      const labelPart = blockMatch[2] || '';
      const labels = [];
      const reLbl = /"([^"]*)"|([A-Za-z0-9_.-]+)/g;
      let lm;
      while ((lm = reLbl.exec(labelPart)) !== null) {
        labels.push(lm[1] !== undefined ? lm[1] : lm[2]);
      }
      const blk = {
        type: bType,
        labels,
        line: lineNo,
        attrs: {},
        attrLines: {},
        children: [],
        rawLines: [rawLine],
      };
      current.children.push(blk);
      const rest = blockMatch[3].trim();
      if (rest.endsWith('}')) {
        // Inline single-line block: e.g. sidecar_service { }
        const inner = rest.slice(0, -1).trim();
        const inlineKv = inner.match(/^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/);
        if (inlineKv) {
          blk.attrs[inlineKv[1]] = inlineKv[2].trim();
          blk.attrLines[inlineKv[1]] = lineNo;
        }
      } else {
        stack.push(blk);
      }
      continue;
    }

    // Attribute assignment: key = value
    const kvMatch = clean.match(/^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/);
    if (kvMatch) {
      const key = kvMatch[1];
      let val = kvMatch[2].trim();
      // Handle key = { ... } single-line or multi-line map
      if (val === '{') {
        const blk = { type: key, labels: [], line: lineNo, attrs: {}, attrLines: {}, children: [], rawLines: [rawLine] };
        current.children.push(blk);
        stack.push(blk);
        continue;
      }
      if (val.endsWith('}') && !val.startsWith('{')) {
        val = val.slice(0, -1).trim();
        current.attrs[key] = val;
        current.attrLines[key] = lineNo;
        if (stack.length > 1) stack.pop();
        continue;
      }
      current.attrs[key] = val;
      current.attrLines[key] = lineNo;
    }
  }
  return { root, totalLines: lines.length };
}

function parseHashiConfig(bufOrStr, fileName = 'config.hcl') {
  const text = Buffer.isBuffer(bufOrStr) ? bufOrStr.toString('utf8') : String(bufOrStr || '');
  const format = detectFormat(text, fileName);
  const { root, totalLines } = parseHclBlocks(text);

  const rows = [];
  const topoItems = [];
  const aclItems = [];
  const hygieneItems = [];
  const findings = [];
  const meta = {
    format,
    fileName,
    datacenter: '',
    primarySubject: '',
    tlsStatus: 'Not specified',
    aclStatus: 'Not specified',
  };

  let rowIdx = 0;

  function addFinding(severity, category, rule, line, target, message, rowRef) {
    const f = { severity, category, rule, line, target, message };
    findings.push(f);
    if (rowRef) {
      rowRef.findings.push(f);
      if (severity === 'error') rowRef.errorCount += 1;
      else rowRef.warningCount += 1;
      rowRef.risk = rowRef.errorCount > 0 ? `${rowRef.errorCount} error(s)` : `${rowRef.warningCount} warning(s)`;
    }
    hygieneItems.push({ line, target, check: rule, status: severity, detail: message });
  }

  function addRow({ line, name, scope, kind, value, security, badge, raw, attrs }) {
    rowIdx += 1;
    const row = {
      index: rowIdx,
      line,
      name,
      scope,
      kind,
      value,
      security: security || 'OK',
      badge: badge || '',
      risk: 'Clean',
      errorCount: 0,
      warningCount: 0,
      raw: raw || '',
      findings: [],
      attrs: attrs || [],
    };
    rows.push(row);
    return row;
  }

  // Helper to check hardcoded tokens/secrets in any attrs map
  function checkSecrets(attrs, attrLines, targetName, rowRef) {
    for (const [k, v] of Object.entries(attrs)) {
      const kl = k.toLowerCase();
      const val = unquote(v);
      if (/(token|secret|password|encrypt|api_key|private_key)/i.test(kl) && val && !val.startsWith('$') && !val.startsWith('env(') && !val.includes('{{') && val.length >= 6 && !/^(true|false|default|file:\/\/)/i.test(val)) {
        addFinding('error', 'Secrets', 'hashi-hardcoded-secret', attrLines[k] || rowRef.line, targetName, `Hardcoded secret or token in "${k}" attribute. Inject via Vault agent, environment variable, or secret file.`, rowRef);
      }
    }
  }

  // Top-level attributes (common in Vault & Consul configs)
  if (Object.keys(root.attrs).length > 0) {
    const dc = unquote(root.attrs.datacenter || root.attrs.region || '');
    if (dc) meta.datacenter = dc;
    const topAttrs = Object.entries(root.attrs).map(([key, value]) => ({ key, value: unquote(value) }));
    const topRow = addRow({
      line: 1,
      name: format === 'Consul Config' ? (unquote(root.attrs.node_name) || 'consul-agent') : (format === 'Vault Server' ? 'vault-server' : 'global-settings'),
      scope: 'root',
      kind: 'general',
      value: topAttrs.slice(0, 3).map((a) => `${a.key}=${a.value}`).join(', '),
      security: 'Global config',
      badge: 'GLOBAL',
      raw: topAttrs.map((a) => `${a.key} = ${a.value}`).join('\n'),
      attrs: topAttrs,
    });
    meta.primarySubject = topRow.name;
    checkSecrets(root.attrs, root.attrLines, topRow.name, topRow);

    if (String(root.attrs.disable_mlock || '').trim() === 'true') {
      addFinding('warning', 'Vault Hygiene', 'vault-disable-mlock', root.attrLines.disable_mlock || 1, topRow.name, 'disable_mlock = true allows Vault memory to swap to disk. Disable swap or set disable_mlock = false in production.', topRow);
    }
    if (String(root.attrs.ui || '').trim() === 'true') {
      hygieneItems.push({ line: root.attrLines.ui || 1, target: topRow.name, check: 'ui-enabled', status: 'ok', detail: 'Web UI is enabled; ensure TLS and reverse-proxy access controls are enforced.' });
    }
    if (root.attrs.client_addr && /0\.0\.0\.0/.test(root.attrs.client_addr)) {
      addFinding('warning', 'Network', 'consul-wildcard-client-addr', root.attrLines.client_addr || 1, topRow.name, 'client_addr binds to 0.0.0.0, exposing HTTP/DNS APIs on all interfaces.', topRow);
    }
    if (root.attrs.verify_incoming && String(root.attrs.verify_incoming).trim() === 'false') {
      meta.tlsStatus = 'Weak (verify_incoming=false)';
      addFinding('error', 'TLS', 'consul-verify-incoming-disabled', root.attrLines.verify_incoming || 1, topRow.name, 'verify_incoming = false allows unauthenticated client TLS connections.', topRow);
    }
    if (root.attrs.verify_outgoing && String(root.attrs.verify_outgoing).trim() === 'false') {
      meta.tlsStatus = 'Weak (verify_outgoing=false)';
      addFinding('error', 'TLS', 'consul-verify-outgoing-disabled', root.attrLines.verify_outgoing || 1, topRow.name, 'verify_outgoing = false disables server certificate verification for outbound RPC.', topRow);
    }
    if (root.attrs.verify_incoming === 'true' && root.attrs.verify_outgoing === 'true') {
      meta.tlsStatus = 'mTLS enforced';
      hygieneItems.push({ line: root.attrLines.verify_incoming || 1, target: topRow.name, check: 'consul-mtls', status: 'ok', detail: 'Both verify_incoming and verify_outgoing are enabled.' });
    }
    if (format === 'Consul Config' && !root.attrs.encrypt && !root.attrs.encrypt_verify_incoming) {
      addFinding('warning', 'Encryption', 'consul-missing-gossip-encrypt', 1, topRow.name, 'Consul config does not define a gossip encrypt key or encrypt_verify_incoming setting.', topRow);
    }
  }

  // Walk top-level blocks
  for (const blk of root.children) {
    // 1. NOMAD JOB
    if (blk.type === 'job') {
      const jobName = blk.labels[0] || 'unnamed-job';
      meta.primarySubject = jobName;
      const jobType = unquote(blk.attrs.type || 'service');
      const dcs = parseList(blk.attrs.datacenters || '');
      if (dcs.length) meta.datacenter = dcs.join(', ');
      const jobRow = addRow({
        line: blk.line,
        name: jobName,
        scope: 'nomad:job',
        kind: 'job',
        value: `type=${jobType}${dcs.length ? `, dc=[${dcs.join(',')}]` : ''}`,
        security: `Namespace ${unquote(blk.attrs.namespace || 'default')}`,
        badge: 'JOB',
        raw: blk.rawLines.slice(0, 12).join('\n'),
        attrs: [
          { key: 'job', value: jobName },
          { key: 'type', value: jobType },
          { key: 'datacenters', value: dcs.join(', ') || 'default' },
          { key: 'namespace', value: unquote(blk.attrs.namespace || 'default') },
        ],
      });

      const groups = blk.children.filter((c) => c.type === 'group');
      for (const grp of groups) {
        const grpName = grp.labels[0] || 'group';
        const count = unquote(grp.attrs.count || '1');
        const netBlk = grp.children.find((c) => c.type === 'network');
        const netMode = netBlk ? unquote(netBlk.attrs.mode || 'host') : 'host';
        const grpRow = addRow({
          line: grp.line,
          name: grpName,
          scope: `job/${jobName}`,
          kind: 'group',
          value: `count=${count}, network=${netMode}`,
          security: netMode === 'bridge' ? 'Bridge isolated' : 'Host network',
          badge: 'GROUP',
          raw: grp.rawLines.slice(0, 14).join('\n'),
          attrs: [
            { key: 'group', value: grpName },
            { key: 'count', value: count },
            { key: 'network_mode', value: netMode },
          ],
        });
        topoItems.push({ line: grp.line, source: `job:${jobName}`, relation: 'contains-group', target: `group:${grpName}`, detail: `count=${count}, network=${netMode}` });

        // Services in group
        for (const svc of grp.children.filter((c) => c.type === 'service')) {
          const svcName = unquote(svc.attrs.name || svc.labels[0] || `${grpName}-svc`);
          const port = unquote(svc.attrs.port || 'unspecified');
          const hasConnect = svc.children.some((c) => c.type === 'connect');
          const svcRow = addRow({
            line: svc.line,
            name: svcName,
            scope: `group/${grpName}`,
            kind: 'service',
            value: `port=${port}, connect=${hasConnect ? 'enabled' : 'off'}`,
            security: hasConnect ? 'Consul Connect mTLS' : 'Plain service',
            badge: 'SERVICE',
            raw: svc.rawLines.slice(0, 12).join('\n'),
            attrs: [
              { key: 'service', value: svcName },
              { key: 'port', value: port },
              { key: 'connect', value: hasConnect ? 'enabled' : 'disabled' },
              { key: 'provider', value: unquote(svc.attrs.provider || 'consul') },
            ],
          });
          topoItems.push({ line: svc.line, source: `group:${grpName}`, relation: 'exposes-service', target: `svc:${svcName}`, detail: `port=${port}, connect=${hasConnect}` });
          aclItems.push({ line: svc.line, subject: svcName, kind: 'Nomad Service', permissions: hasConnect ? 'connect sidecar mTLS' : 'direct port', detail: `port=${port}, group=${grpName}` });
          if (!hasConnect && netMode !== 'bridge') {
            addFinding('warning', 'Service Mesh', 'nomad-service-no-connect', svc.line, svcName, 'Service does not enable Consul Connect sidecar proxy; traffic between services is unencrypted unless handled at app layer.', svcRow);
          }
        }

        // Tasks in group
        for (const tsk of grp.children.filter((c) => c.type === 'task')) {
          const tskName = tsk.labels[0] || 'task';
          const driver = unquote(tsk.attrs.driver || 'unknown');
          const cfgBlk = tsk.children.find((c) => c.type === 'config');
          const resBlk = tsk.children.find((c) => c.type === 'resources');
          const vaultBlk = tsk.children.find((c) => c.type === 'vault');
          const envBlk = tsk.children.find((c) => c.type === 'env');
          const image = cfgBlk ? unquote(cfgBlk.attrs.image || '') : '';
          const privileged = cfgBlk ? String(cfgBlk.attrs.privileged || '').trim() === 'true' : false;
          const cpu = resBlk ? unquote(resBlk.attrs.cpu || 'default') : 'unspecified';
          const mem = resBlk ? unquote(resBlk.attrs.memory || 'default') : 'unspecified';
          const vaultPolicies = vaultBlk ? parseList(vaultBlk.attrs.policies || '') : [];

          const tskRow = addRow({
            line: tsk.line,
            name: tskName,
            scope: `group/${grpName}`,
            kind: 'task',
            value: `driver=${driver}${image ? `, image=${image}` : ''}`,
            security: privileged ? 'Privileged container' : (vaultPolicies.length ? `Vault policies: ${vaultPolicies.join(',')}` : 'Standard'),
            badge: driver.toUpperCase(),
            raw: tsk.rawLines.slice(0, 18).join('\n'),
            attrs: [
              { key: 'task', value: tskName },
              { key: 'driver', value: driver },
              { key: 'image', value: image || 'n/a' },
              { key: 'cpu', value: cpu },
              { key: 'memory_mb', value: mem },
              { key: 'privileged', value: String(privileged) },
              { key: 'vault_policies', value: vaultPolicies.join(', ') || 'none' },
            ],
          });

          topoItems.push({ line: tsk.line, source: `group:${grpName}`, relation: `runs-${driver}`, target: `task:${tskName}`, detail: image || `cpu=${cpu}, mem=${mem}` });
          if (vaultPolicies.length) {
            meta.aclStatus = `Vault policies (${vaultPolicies.length})`;
            aclItems.push({ line: vaultBlk.line, subject: `task:${tskName}`, kind: 'Vault Integration', permissions: vaultPolicies.join(', '), detail: `change_mode=${unquote(vaultBlk.attrs.change_mode || 'restart')}` });
          }

          if (driver === 'raw_exec') {
            addFinding('error', 'Nomad Driver', 'nomad-raw-exec-driver', tsk.line, tskName, 'Task uses raw_exec driver with no filesystem or process isolation on the host.', tskRow);
          }
          if (privileged) {
            addFinding('error', 'Container Security', 'nomad-privileged-task', (cfgBlk && cfgBlk.attrLines.privileged) || tsk.line, tskName, 'Task runs with privileged = true, granting root capabilities on the host node.', tskRow);
          }
          if (image && (/:latest$/i.test(image) || !image.includes(':'))) {
            addFinding('warning', 'Supply Chain', 'nomad-unpinned-image', (cfgBlk && cfgBlk.attrLines.image) || tsk.line, tskName, `Container image "${image}" is not pinned to an immutable tag or digest.`, tskRow);
          }
          if (!resBlk) {
            addFinding('warning', 'Reliability', 'nomad-missing-resources', tsk.line, tskName, 'Task omits a resources { cpu, memory } block, risking noisy-neighbor exhaustion.', tskRow);
          }
          if (envBlk) checkSecrets(envBlk.attrs, envBlk.attrLines, `task:${tskName}`, tskRow);
          if (cfgBlk) checkSecrets(cfgBlk.attrs, cfgBlk.attrLines, `task:${tskName}`, tskRow);
        }
      }
      if (!groups.length) {
        addFinding('warning', 'Nomad Structure', 'nomad-empty-job', blk.line, jobName, 'Job block defines no group blocks.', jobRow);
      }
      continue;
    }

    // 2. VAULT ACL POLICY PATH
    if (blk.type === 'path') {
      const pathPattern = blk.labels[0] || '*';
      if (!meta.primarySubject) meta.primarySubject = pathPattern;
      const caps = parseList(blk.attrs.capabilities || '');
      const hasSudo = caps.includes('sudo');
      const hasWildcard = pathPattern === '*' || pathPattern === '/*' || pathPattern.startsWith('sys/*') || pathPattern.startsWith('auth/*');
      meta.aclStatus = `${aclItems.length + 1} ACL path(s)`;

      const pathRow = addRow({
        line: blk.line,
        name: pathPattern,
        scope: 'vault:acl',
        kind: 'policy',
        value: `capabilities=[${caps.join(', ')}]`,
        security: hasSudo ? 'Elevated (sudo)' : (caps.includes('deny') ? 'Explicit deny' : 'Scoped'),
        badge: hasSudo ? 'SUDO' : 'ACL',
        raw: blk.rawLines.slice(0, 12).join('\n'),
        attrs: [
          { key: 'path', value: pathPattern },
          { key: 'capabilities', value: caps.join(', ') || 'none' },
          { key: 'wildcard', value: String(pathPattern.includes('*') || pathPattern.includes('+')) },
        ],
      });
      aclItems.push({ line: blk.line, subject: pathPattern, kind: 'Vault ACL Path', permissions: caps.join(', ') || 'none', detail: hasSudo ? 'Grants root-equivalent sudo capability' : 'Standard path rule' });

      if (hasSudo && hasWildcard) {
        addFinding('error', 'Vault ACL', 'vault-wildcard-sudo-acl', blk.line, pathPattern, `Path "${pathPattern}" grants "sudo" on a broad wildcard prefix. Scope sudo to exact admin paths.`, pathRow);
      } else if (hasSudo) {
        addFinding('warning', 'Vault ACL', 'vault-sudo-capability', blk.line, pathPattern, `Path "${pathPattern}" grants "sudo" capability. Verify least-privilege justification.`, pathRow);
      }
      if (pathPattern === '*' && (caps.includes('create') || caps.includes('update') || caps.includes('delete'))) {
        addFinding('error', 'Vault ACL', 'vault-root-wildcard-write', blk.line, pathPattern, 'Global wildcard path "*" allows write/delete operations across all Vault secrets engines.', pathRow);
      }
      if (!caps.length) {
        addFinding('warning', 'Vault ACL', 'vault-empty-capabilities', blk.line, pathPattern, `Path "${pathPattern}" defines no capabilities.`, pathRow);
      }
      continue;
    }

    // 3. VAULT LISTENER / STORAGE / SEAL
    if (blk.type === 'listener' || blk.type === 'storage' || blk.type === 'seal') {
      const subtype = blk.labels[0] || blk.type;
      const addr = unquote(blk.attrs.address || blk.attrs.path || blk.attrs.key_id || subtype);
      const tlsDisabled = String(blk.attrs.tls_disable || '').trim() === 'true' || String(blk.attrs.tls_disable || '').trim() === '1';
      if (blk.type === 'listener') {
        meta.tlsStatus = tlsDisabled ? 'Disabled (plaintext)' : 'TLS enabled';
      }
      const blkRow = addRow({
        line: blk.line,
        name: `${blk.type}:${subtype}`,
        scope: 'vault:server',
        kind: blk.type === 'listener' ? 'service' : 'hygiene',
        value: addr,
        security: blk.type === 'listener' ? (tlsDisabled ? 'TLS disabled' : 'TLS configured') : `Backend ${subtype}`,
        badge: blk.type.toUpperCase(),
        raw: blk.rawLines.slice(0, 14).join('\n'),
        attrs: Object.entries(blk.attrs).map(([key, value]) => ({ key, value: unquote(value) })),
      });
      topoItems.push({ line: blk.line, source: 'vault-server', relation: blk.type, target: `${subtype}:${addr}`, detail: blk.type === 'listener' ? (tlsDisabled ? 'plaintext' : 'tls') : subtype });
      checkSecrets(blk.attrs, blk.attrLines, `${blk.type}:${subtype}`, blkRow);

      if (blk.type === 'listener' && tlsDisabled) {
        addFinding('error', 'TLS', 'vault-tls-disabled', blk.attrLines.tls_disable || blk.line, `${blk.type}:${subtype}`, 'Vault listener has tls_disable enabled. Never serve Vault tokens or secrets over plaintext HTTP.', blkRow);
      }
      if (blk.type === 'listener' && !tlsDisabled && !blk.attrs.tls_cert_file) {
        addFinding('warning', 'TLS', 'vault-listener-missing-cert', blk.line, `${blk.type}:${subtype}`, 'Vault listener does not declare tls_cert_file.', blkRow);
      }
      if (blk.type === 'storage' && subtype === 'file') {
        addFinding('warning', 'Vault Storage', 'vault-file-storage-ha', blk.line, 'storage:file', 'File storage backend does not support high availability; prefer integrated raft storage in production.', blkRow);
      }
      continue;
    }

    // 4. CONSUL ACL / TLS / CONNECT / SERVICE
    if (blk.type === 'acl' || blk.type === 'tls' || blk.type === 'connect' || blk.type === 'service') {
      const name = blk.labels[0] || unquote(blk.attrs.name || blk.type);
      const attrsArr = Object.entries(blk.attrs).map(([key, value]) => ({ key, value: unquote(value) }));
      const cRow = addRow({
        line: blk.line,
        name: `${blk.type}:${name}`,
        scope: 'consul:agent',
        kind: blk.type === 'acl' ? 'policy' : (blk.type === 'service' ? 'service' : 'hygiene'),
        value: attrsArr.slice(0, 3).map((a) => `${a.key}=${a.value}`).join(', ') || blk.type,
        security: blk.type === 'acl' ? `default_policy=${unquote(blk.attrs.default_policy || 'unspecified')}` : blk.type.toUpperCase(),
        badge: blk.type.toUpperCase(),
        raw: blk.rawLines.slice(0, 14).join('\n'),
        attrs: attrsArr,
      });
      checkSecrets(blk.attrs, blk.attrLines, `${blk.type}:${name}`, cRow);

      if (blk.type === 'acl') {
        const enabled = String(blk.attrs.enabled || '').trim() === 'true';
        const defPol = unquote(blk.attrs.default_policy || '');
        meta.aclStatus = enabled ? `ACL enabled (default=${defPol || 'unset'})` : 'ACL disabled';
        aclItems.push({ line: blk.line, subject: 'consul:acl', kind: 'Consul ACL', permissions: `enabled=${enabled}, default_policy=${defPol || 'unset'}`, detail: `enable_token_persistence=${unquote(blk.attrs.enable_token_persistence || 'false')}` });
        if (!enabled) {
          addFinding('error', 'Consul ACL', 'consul-acl-disabled', blk.line, 'consul:acl', 'Consul ACL system is disabled; all agents and API clients have unrestricted cluster access.', cRow);
        }
        if (defPol === 'allow') {
          addFinding('error', 'Consul ACL', 'consul-acl-default-allow', blk.attrLines.default_policy || blk.line, 'consul:acl', 'Consul ACL default_policy = "allow" permits unauthenticated requests by default. Set default_policy = "deny".', cRow);
        }
      }
      if (blk.type === 'connect') {
        const enabled = String(blk.attrs.enabled || '').trim() === 'true';
        topoItems.push({ line: blk.line, source: 'consul-agent', relation: 'connect-mesh', target: enabled ? 'enabled' : 'disabled', detail: 'Consul Connect service mesh' });
        hygieneItems.push({ line: blk.line, target: 'consul:connect', check: 'consul-connect-enabled', status: enabled ? 'ok' : 'warning', detail: enabled ? 'Consul Connect service mesh is enabled.' : 'Consul Connect is disabled.' });
      }
      if (blk.type === 'service') {
        const port = unquote(blk.attrs.port || 'n/a');
        topoItems.push({ line: blk.line, source: 'consul-agent', relation: 'registers-service', target: `svc:${name}`, detail: `port=${port}` });
        aclItems.push({ line: blk.line, subject: name, kind: 'Consul Service', permissions: `port=${port}`, detail: `tags=${unquote(blk.attrs.tags || '[]')}` });
      }
      continue;
    }

    // Fallback generic HCL block
    const genName = blk.labels.length ? `${blk.type}:${blk.labels.join('.')}` : blk.type;
    const genAttrs = Object.entries(blk.attrs).map(([key, value]) => ({ key, value: unquote(value) }));
    const gRow = addRow({
      line: blk.line,
      name: genName,
      scope: 'hcl:block',
      kind: 'general',
      value: genAttrs.slice(0, 3).map((a) => `${a.key}=${a.value}`).join(', ') || 'block',
      security: 'HCL block',
      badge: blk.type.toUpperCase(),
      raw: blk.rawLines.slice(0, 12).join('\n'),
      attrs: genAttrs,
    });
    checkSecrets(blk.attrs, blk.attrLines, genName, gRow);
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta,
    totalLines,
    rows,
    topoItems,
    aclItems,
    hygieneItems,
    findings,
    stats: {
      rowCount: rows.length,
      topoCount: topoItems.length,
      aclCount: aclItems.length,
      hygieneCount: hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const lines = ['# Vault, Consul & Nomad Security Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const e of entries) {
    totalErrors += e.parsed.stats.findingErrors;
    totalWarnings += e.parsed.stats.findingWarnings;
  }
  lines.push(`- **Files audited:** ${entries.length}`);
  lines.push(`- **Errors:** ${totalErrors}`);
  lines.push(`- **Warnings:** ${totalWarnings}`);
  lines.push('');

  for (const e of entries) {
    const p = e.parsed;
    lines.push(`## ${e.fileName} (${p.meta.format})`);
    lines.push(`- Entries: ${p.stats.rowCount} | Topology edges: ${p.stats.topoCount} | ACL/Services: ${p.stats.aclCount} | TLS: ${p.meta.tlsStatus}`);
    if (!p.findings.length) {
      lines.push('- No static hygiene findings.');
    } else {
      lines.push('');
      lines.push('| Severity | Category | Rule | Line | Target | Finding |');
      lines.push('| --- | --- | --- | ---: | --- | --- |');
      for (const f of p.findings) {
        lines.push(`| ${f.severity.toUpperCase()} | ${f.category} | \`${f.rule}\` | ${f.line} | \`${f.target}\` | ${f.message.replace(/\|/g, '/')} |`);
      }
    }
    lines.push('');
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const leftKeys = new Map(leftParsed.rows.map((r) => [`${r.kind}:${r.name}`, r]));
  const rightKeys = new Map(rightParsed.rows.map((r) => [`${r.kind}:${r.name}`, r]));
  const added = [];
  const removed = [];
  const changed = [];

  for (const [k, r] of rightKeys.entries()) {
    if (!leftKeys.has(k)) added.push(r);
    else if (leftKeys.get(k).value !== r.value || leftKeys.get(k).security !== r.security) {
      changed.push({ before: leftKeys.get(k), after: r });
    }
  }
  for (const [k, r] of leftKeys.entries()) {
    if (!rightKeys.has(k)) removed.push(r);
  }

  const lines = [
    '# HashiCorp HCL Config Diff',
    '',
    `- **Baseline:** \`${leftName}\` (${leftParsed.meta.format}, ${leftParsed.stats.rowCount} entries, ${leftParsed.stats.findingErrors} errors)`,
    `- **Target:** \`${rightName}\` (${rightParsed.meta.format}, ${rightParsed.stats.rowCount} entries, ${rightParsed.stats.findingErrors} errors)`,
    `- **Added:** ${added.length} | **Removed:** ${removed.length} | **Changed:** ${changed.length}`,
    '',
    '## Added Entries',
    ...(added.length ? added.map((r) => `- \`${r.name}\` (${r.scope}): ${r.value}`) : ['- None']),
    '',
    '## Removed Entries',
    ...(removed.length ? removed.map((r) => `- \`${r.name}\` (${r.scope}): ${r.value}`) : ['- None']),
    '',
    '## Changed Entries',
    ...(changed.length ? changed.map((c) => `- \`${c.after.name}\`: \`${c.before.value}\` -> \`${c.after.value}\``) : ['- None']),
    '',
  ];
  return lines.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const lines = ['line,name,scope,kind,value,posture,risk'];
  for (const r of parsed.rows) {
    lines.push([r.line, r.name, r.scope, r.kind, r.value, r.security, r.risk].map(csvCell).join(','));
  }
  return lines.join('\n') + '\n';
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [
    `# HashiCorp Inventory: ${fileName}`,
    '',
    `- **Format:** ${parsed.meta.format}`,
    `- **Entries:** ${parsed.stats.rowCount}`,
    `- **Topology edges:** ${parsed.stats.topoCount}`,
    `- **ACL / Services:** ${parsed.stats.aclCount}`,
    `- **Findings:** ${parsed.stats.findingErrors} error(s), ${parsed.stats.findingWarnings} warning(s)`,
    '',
    '| Line | Entry | Scope | Kind | Summary | Posture | Status |',
    '| ---: | --- | --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    lines.push(`| ${r.line} | \`${r.name}\` | \`${r.scope}\` | ${r.kind} | ${r.value.replace(/\|/g, '/')} | ${r.security} | ${r.risk} |`);
  }
  lines.push('');
  return lines.join('\n');
}

module.exports = {
  parseHashiConfig,
  detectFormat,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
};
