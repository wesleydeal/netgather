export interface CountEntry {
  key: string;
  label: string;
  count: number;
}

export interface NetLoc {
  sourceKind: 'switch' | 'wireless';
  netDeviceId: number;
  netDeviceName: string;
  portName: string;
  vlanId?: number;
  ssid?: string;
  radio?: string;
  rssi?: number;
  ip?: string;
  lastSeenAt: string;
  mac: string;
  shortLabel: string;
}

export interface DeviceSummary {
  id: string;
  platform: string;
  hostname: string;
  fqdn: string;
  domain: string;
  role: string;
  roleDetected: string;
  roleOverride: string;
  status: 'active' | 'stale' | 'missing' | 'retired';
  primaryUser: string;
  primaryUserShort: string;
  currentUser: string;
  currentUserShort: string;
  building: string;
  room: string;
  osName: string;
  osVersion: string;
  osBuild: string;
  osLabel: string;
  isEol: boolean;
  ramBytes: number;
  diskTotal: number;
  diskFree: number;
  diskFreePct: number;
  primaryIp: string;
  primaryMac: string;
  model: string;
  serial: string;
  secureBoot: boolean | null;
  latestKb: string;
  latestKbDate: string;
  staleKb: boolean;
  lowDisk: boolean;
  clockDrift: boolean;
  timeOffsetMs: number | null;
  timeSyncOk: boolean | null;
  retired: boolean;
  retiredReporting: boolean;
  lastSeenAt: string;
  isVirtual: boolean;
  hypervisorHost: string;
  hypervisorKind: string;
  hypervisorHostId: string;
  hypervisorName: string;
  intuneEnrolled: boolean;
  intuneComplianceState: string;
  intuneEncrypted: boolean | null;
  ownership: string;
  deviceCategory: string;
  manufacturer: string;
  bootMode: string;
  flags: string[] | null;
  netLoc?: NetLoc;
}

export interface FleetCounts {
  attention: number;
  total: number;
  active: number;
  stale: number;
  missing: number;
  retired: number;
  retiredReporting: number;
  quarantine: number;
  desktops: number;
  servers: number;
  appliances: number;
  labs: number;
  eol: number;
  noSb: number;
  staleKb: number;
  lowDisk: number;
  clockDrift: number;
  netErrors: number;
  netTotal: number;
  buildings: CountEntry[];
  platforms: CountEntry[];
  lastIngest: string;
}

export interface NetDeviceBrief {
  id: number;
  name: string;
  host: string;
  kind: 'switch' | 'smartzone';
  building: string;
  model: string;
  lastError: string;
  portCount: number;
  upPortCount: number;
  apCount: number;
  clientCount: number;
}

export interface BootstrapData {
  userEmail: string;
  csrfToken: string;
  devMode: boolean;
  syncedAt: string;
  counts: FleetCounts;
  devices: DeviceSummary[];
  networkDevices: NetDeviceBrief[];
}

export interface DeviceDetailResponse {
  device: {
    id: string;
    hostname: string;
    fqdn: string;
    domain: string;
    smbiosUuid: string;
    serial: string;
    platform: string;
    isVirtual: boolean;
    hypervisorHost: string;
    hypervisorKind: string;
    hypervisorHostId: string;
    hypervisorName: string;
    vmName: string;
    manufacturer: string;
    model: string;
    bios: string;
    cpuModel: string;
    cpuCores: number;
    cpuThreads: number;
    ramBytes: number;
    osName: string;
    osVersion: string;
    osBuild: string;
    osLabel: string;
    bootMode: string;
    secureBoot: boolean | null;
    role: string;
    roleDetected: string;
    roleOverride: string;
    room: string;
    owner: string;
    notes: string;
    building: string;
    status: 'active' | 'stale' | 'missing' | 'retired';
    isEol: boolean;
    retired: boolean;
    retiredReporting: boolean;
    primaryUser: string;
    primaryUserComputed: string;
    primaryUserOverride: string;
    currentUser: string;
    primaryIp: string;
    ipFromNetwork: boolean;
    primaryMac: string;
    diskTotal: number;
    diskFree: number;
    diskFreePct: number;
    lowDisk: boolean;
    timeSource: string;
    timeOffsetMs: number | null;
    clockDrift: boolean;
    firstSeenAt: string;
    lastSeenAt: string;
    intuneComplianceState: string;
    intuneEncrypted: boolean | null;
    intuneLastSyncAt: string;
    deviceCategory: string;
  };
  netLoc: NetLoc | null;
  hostedVms: { id: string; hostname: string; vmName: string; status: string }[];
  updates: { date: string; items: { kb: string; linkable: boolean }[] }[] | null;
  updateCount: number;
  software: {
    id: number;
    name: string;
    version: string;
    publisher: string;
    arch: string;
    scope: string;
    installUser: string;
    isRuntime: boolean;
  }[];
  nics: {
    name: string;
    mac: string;
    type: string;
    ipv4: string;
    gateway: string;
    dhcp: string;
    speedMbps: number;
    isVirtual: boolean;
    linkUp: boolean;
  }[];
  profiles: {
    username: string;
    canonicalUser: string;
    lastUse: string;
    logons: number;
    ignored: boolean;
    isPrimary: boolean;
  }[];
  changes: { date: string; category: string; summary: string }[];
}

export interface SoftwareItem {
  id: number;
  name: string;
  version: string;
  publisher: string;
  arch: string;
  isRuntime: boolean;
  machine: number;
  user: number;
  deviceCount: number;
  deviceIds: string[];
}

export interface UserEntry {
  username: string;
  short: string;
  aliases: string[];
  deviceCount: number;
  primaryCount: number;
  appCount: number;
  lastUse: string;
  devices: {
    id: string;
    hostname: string;
    role: string;
    building: string;
    room: string;
    lastUse: string;
    logons: number;
    primary: boolean;
    isShared: boolean;
    status: string;
    rawUsername: string;
  }[];
  apps: {
    deviceId: string;
    hostname: string;
    name: string;
    version: string;
  }[];
}

export interface NetDevice {
  id: number;
  name: string;
  displayName: string;
  host: string;
  kind: 'switch' | 'smartzone';
  profile: string;
  port: number;
  building: string;
  modelHint: string;
  enabled: boolean;
  sysName: string;
  model: string;
  firmware: string;
  uptimeSeconds: number;
  lastPolledAt: string;
  lastSuccessAt: string;
  lastError: string;
  portCount: number;
  upPortCount: number;
  macCount: number;
  apCount: number;
  clientCount: number;
}

export interface NetAP {
  id: number;
  controllerId: number;
  controllerName: string;
  apMac: string;
  name: string;
  model: string;
  serial: string;
  ip: string;
  zoneName: string;
  apGroup: string;
  status: string;
  firmware: string;
  clientCount: number;
  switchId: number;
  switchName: string;
  switchPort: string;
}

export interface MACSighting {
  mac: string;
  vendor: string;
  sourceKind: 'switch' | 'wireless' | 'arp';
  netDeviceId: number;
  netDeviceName: string;
  portName: string;
  ifIndex: number;
  vlanId: number;
  apMac: string;
  ssid: string;
  radio: string;
  rssi: number;
  ip: string;
  hostname: string;
  isUplink: boolean;
  portMacCount: number;
  lastSeenAt: string;
  windowsDeviceId: string;
  windowsDeviceHost: string;
}

export interface SwitchPort {
  ifIndex: number;
  ifName: string;
  ifAlias: string;
  adminUp: boolean;
  linkUp: boolean;
  speedMbps: number;
  pvid: number;
  vlanName: string;
  isUplink: boolean;
  uplinkReason: string;
  lldpSysName: string;
  lldpPortId: string;
  lldpPortDesc: string;
  macCount: number;
  module: string;
  portNum: number;
  role: string;
  peerDeviceId?: number;
  peerName?: string;
  sightings: MACSighting[];
}

export interface TopoNode {
  key: string;
  label: string;
  sub_label?: string;
  kind: 'firewall' | 'switch' | 'unmanaged' | 'ap';
  device_id?: number;
  switch_port?: string;
  depth: number;
  status: string;
  client_count?: number;
  port_summary?: string;
  parent_key?: string;
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface TopoEdge {
  fromKey: string;
  toKey: string;
  x1: number;
  y1: number;
  x2: number;
  y2: number;
  lx: number;
  ly: number;
  labelW: number;
  path: string;
  label: string;
  detail: string;
  kind: string;
  speedMbps: number;
}

export interface QuarantineItem {
  id: number;
  receivedAt: string;
  hostname: string;
  uuid: string;
  serial: string;
  reason: string;
}

export interface SettingsData {
  subnets: { id: number; cidr: string; vlan: string; building: string; label: string }[];
  networkDevices: NetDevice[];
  snmpProfiles: string[];
  szProfiles: string[];
  netPollMin: number;
  intuneConfigured: boolean;
  intunePollMin: number;
  intuneState: {
    lastAttemptAt: string;
    lastSuccessAt: string;
    lastError: string;
    devicesSeen: number;
    devicesSynced: number;
    devicesSkipped: number;
  };
  userAliases: { id: number; kind: string; pattern: string; target: string; note: string }[];
  tokens: { id: string; label: string; prefix: string; createdAt: string; lastUsed: string; revokedAt: string }[];
  ignoredUsers: { id: number; pattern: string; reason: string }[];
  admins: { id: number; email: string; addedBy: string; at: string }[];
  eolRules: { id: number; platform: string; osMatch: string; build: string; isEol: boolean; note: string }[];
  retentionAll: number;
  retentionDay: number;
  retentionWk: number;
}
