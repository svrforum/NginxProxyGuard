// Well-known community blocklists with detailed info — shared across the
// list and the preset catalog action card.
export const PRESET_LISTS = [
  {
    name: 'Spamhaus DROP',
    url: 'https://www.spamhaus.org/drop/drop.txt',
    type: 'cidr',
    description: 'presets.spamhaus.description',
    detail: 'presets.spamhaus.detail',
    site: 'https://www.spamhaus.org/drop/',
  },
  {
    name: 'FireHOL Level 1',
    url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset',
    type: 'cidr',
    description: 'presets.firehol.description',
    detail: 'presets.firehol.detail',
    site: 'https://github.com/firehol/blocklist-ipsets',
  },
  {
    name: 'Blocklist.de',
    url: 'https://lists.blocklist.de/lists/all.txt',
    type: 'ip',
    description: 'presets.blocklistde.description',
    detail: 'presets.blocklistde.detail',
    site: 'https://www.blocklist.de/',
  },
  {
    name: 'IPsum Level 3',
    url: 'https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt',
    type: 'ip',
    description: 'presets.ipsum.description',
    detail: 'presets.ipsum.detail',
    site: 'https://github.com/stamparm/ipsum',
  },
  {
    name: 'Emerging Threats',
    url: 'https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt',
    type: 'ip',
    description: 'presets.emergingthreats.description',
    detail: 'presets.emergingthreats.detail',
    site: 'https://rules.emergingthreats.net/',
  },
] as const;
