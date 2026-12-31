// What GET /api/settings/values answers on a server where nothing was saved yet.
const defaults = {
  CVE_RADAR: 'on', CVE_RADAR_INTERVAL_MINUTES: '5', CVE_RADAR_CRITICAL_MIN: '9', CVE_RADAR_HIGH_MIN: '7', CVE_RADAR_EXTRA_KEYWORDS: '', CVE_RADAR_AI_REVIEW: 'on', RACE_PASS: 'on',
  POCDAY: 'on', POCDAY_HOST_CAP: '2000', POCDAY_FETCH_HOSTS: '', NUCLEI_TEMPLATE_AUTORUN: 'on', NUCLEI_TEMPLATE_AUTORUN_MIN_SEVERITY: 'medium', NUCLEI_TEMPLATE_AUTORUN_DRAFTS: 'off', POC_SCAN_BRIDGE: 'on',
  PROGRAM_MONITOR: 'on', PROGRAM_MONITOR_PLATFORMS: '', PROGRAM_WATCH_INTERVAL: '5m', DISCLOSURE_WATCH: 'on', DISCLOSURE_WATCH_PROGRAMS: 'private', DISCLOSURE_WATCH_INTERVAL: '1h', H1_SCOPE_WATCH: 'on', NUCLEI_TEMPLATE_WATCH: 'on', NUCLEI_TEMPLATE_WATCH_INTERVAL_MINUTES: '30', SCOPE_AUTOPILOT: 'on', RESCAN_DIGEST: 'on',
  AUTOAR_HUNT_ALLOW_HOSTS: '', AUTOAR_PUBLIC_URL: '', ARTEX_TASK_BUDGET_TOKENS: '0', ARTEX_TASK_BUDGET_TURNS: '0', ARTEX_TASK_BUDGET_COST: '0', ARTEX_INTENT_BUDGET_TOKENS: '0', ARTEX_INTENT_BUDGET_TURNS: '0',
  ARTEX_INTENT_BUDGET_COST: '0', AUTOAR_HUNT_MAX_BROWSERS: '6', AUTOAR_HUNT_MEMORY: '6g', MENU_PICTURE: '',
};

// set: name -> value saved here, or [value, from, under].
module.exports = (set = {}, more = {}) => ({
  values: Object.fromEntries(Object.entries(defaults).map(([name, value]) => {
    const [v, from, under] = name in set ? [set[name]].flat() : [value, 'default'];
    return [name, { value: v, from: from || 'saved', under: under ?? value }];
  })),
  lacks: {}, autopilot_on: false, public: { address: 'https://autoar.example.com', why_not: '' },
  rescan_digest: { rescan_enabled: false, rescan_interval_hours: 168, rescan_on_new_assets: true, rescan_max_concurrent: 2, rescan_scan_type: 'domain_run', digest_enabled: false, digest_interval_hours: 168 },
  ...more,
});
