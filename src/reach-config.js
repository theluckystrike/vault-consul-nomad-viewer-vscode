'use strict';
module.exports = {
  prefix: 'zovoHashiview',
  triesKey: 'zovoHashiview.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditHashiConfig', title: 'Audit Vault, Consul & Nomad security', command: 'zovoHashiview.auditHashiConfig' },
    { id: 'diffHashiConfigs', title: 'Compare two HashiCorp HCL configs', command: 'zovoHashiview.diffHashiConfigs' },
    { id: 'exportHashiInventory', title: 'Export Vault, Consul & Nomad inventory', command: 'zovoHashiview.exportHashiInventory' },
  ],
};
