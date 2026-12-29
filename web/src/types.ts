export type AdoptionState =
  | "pending_verify"
  | "pairable"
  | "managed"
  | "revoked"
  | "unsupported";

export type Reachability = "online" | "offline" | "unknown";

/** OSFamily is the operating system family of a managed device. It decides
 *  which fixed read-only inspection command runs against that device. */
export type OSFamily = "linux" | "macos" | "windows" | "android";

/** DeviceProtocol is the transport HomeTower uses to reach a device. */
export type DeviceProtocol = "ssh" | "adb-tls" | "adb-tcp";

export type Action =
  | "devices_list"
  | "device_profile"
  | "system_health"
  | "file_upload" | "file_delete" | "file_restore" | "directory_list" | "device_hardware" | "processes_list" | "system_logs"
  | "resource_history" | "network_status" | "alerts_list" | "services_list"
  | "disk_usage"
  | "service_health"
  | "file_read"
  | "config_update"
  | "command_run" | "service_control" | "process_terminate"
  | "file_download"
  | "connection_check";

export interface Volume {
  mount: string;
  filesystem: string;
  totalBytes: number;
  usedBytes: number;
  usedPercent: number;
}

export interface Service {
  name: string;
  state: string;
  enabled: boolean;
  detail: string;
}

export interface Grant {
  client: string;
  deviceId: string;
  actions: Action[];
  revoked: boolean;
  revokedAt?: string;
  remoteCleanupPending: boolean;
}

export interface Device {
  id: string;
  code: string;
  hostname: string;
  address: string;
  platform: string;
  adoption: AdoptionState;
  reachability: Reachability;
  remoteCleanupPending: boolean;
  lastSeen: string;
  volumes: Volume[];
  services: Service[];
  grants: Grant[];
}

export type Decision = "pending" | "approved" | "denied" | "canceled";

export interface Approval {
  commandTarget?: string;
  commandPreview?: string;
  requestId: string;
  client: string;
  deviceId: string;
  action: Action;
  normalizedArgs: string;
  policyVersion: string;
  createdAt: string;
  expiresAt: string;
  singleUse: boolean;
  decision: Decision;
  decidedAt?: string;
  consumedAt?: string;
  canceledAt?: string;
}

export interface AuditEvent {
  id: string;
  time: string;
  clientCode: string;
  deviceCode: string;
  action: string;
  decision: string;
  resultCode: string;
  requestId?: string;
  policyVersion: string;
  durationMs: number;
  note?: string;
}

export interface KeyringCheck {
  name: string;
  ok: boolean;
  detail: string;
}

export interface KeyringStatus {
  available: boolean;
  backend: string;
  demoOnly: boolean;
  locked?: boolean;
  reason: string;
  checks: KeyringCheck[];
}

export interface Status {
  mode: string;
  demoOnly: boolean;
  policyVersion: string;
  emergencyStop: boolean;
  keyring: KeyringStatus;
  webBuilt: boolean;
  deviceCount: number;
  pendingApprovals: number;
  networkProbing: boolean;
  sshKeysRead: boolean;
  externalModelCall: boolean;
}

export interface Session {
  mode: string;
  csrfToken: string;
  policyVersion: string;
}

/* ------------------------------------------------------------------ */
/* M1: real takeover mode                                              */
/* ------------------------------------------------------------------ */

export type CredentialStatus =
  | "none"
  | "stored"
  | "missing"
  | "revoked"
  | "keyring_locked"
  | "keyring_unavailable";

export interface OperationFailure {
  code: string;
  stage: string;
  message: string;
  nextStep: string;
  outcome: string;
  retryable: boolean;
}

export interface WizardStep {
  key: string;
  status: "pending" | "current" | "done" | "blocked" | string;
  detail?: string;
}

export interface OnboardDevice {
  inspectionCard?: InspectionCard;
  sshProfile?: "openwrt";
  id: string;
  code: string;
  alias: string;
  group?: string;
  address: string;
  port: number;
  username: string;
  platform?: string;
  /* The family decides which fixed read-only command an inspection runs; the
     protocol is the transport. Both are detected or defaulted by the backend. */
  osFamily: OSFamily;
  protocol: DeviceProtocol;
  adoption: AdoptionState;
  reachability: Reachability;
  paused?: boolean;
  pausedAt?: string;
  credentialStatus?: CredentialStatus;
  lastFailure?: OperationFailure;
  hostKeyAlgorithm?: string;
  hostKeyFingerprint?: string;
  hostKeyConfirmedAt?: string;
  observedAlgorithm?: string;
  observedFingerprint?: string;
  observedAt?: string;
  keyRef?: string;
  publicKey?: string;
  keyComment?: string;
  unsupportedReason?: string;
  remoteCleanupPending: boolean;
  cleanupNote?: string;
  /* How the removal of the device key from the remote account was confirmed:
     HomeTower read the account file back (remote_verified) or an operator
     declared a manual removal (operator_declared). */
  cleanupVerification?: "remote_verified" | "operator_declared";
  source: string;
  createdAt: string;
  updatedAt: string;
  lastSeen?: string;
}

export type KeyInstallOptions = { expectedFingerprint: string } & (
  | { passwordMode: "remember" | "saved"; localProfile?: never }
  | { localProfile: string; passwordMode?: never }
  | { identity: string; passphrase: string; localProfile?: never; passwordMode?: never }
);

export interface Wizard {
  rootPasswordState?: "saved" | "cleanup";
  sshProfile?: "openwrt";
  deviceId: string;
  code: string;
  alias: string;
  address: string;
  port: number;
  username: string;
  osFamily: OSFamily;
  protocol: DeviceProtocol;
  hostKeyAlgorithm: string;
  hostKeyFingerprint: string;
  keyComment: string;
  authorizedKeyLine: string;
  installCommand: string;
  /* The one platform specific step, for example the macOS Remote Login
     switch. It is absent for a device that needs no preparation. */
  setupHint?: string;
  verifySteps: string[];
  removalCommand: string;
  removalMarkerHint: string;
  steps?: WizardStep[];
  currentStep?: string;
  failure?: OperationFailure;
  sshReachable?: boolean;
  fingerprintVerified?: boolean;
  connectionVerified?: boolean;
  credentialStatus?: CredentialStatus;
  authorizationState?: "none" | "authorized" | string;
  entryModes?: string[];
  resumeAvailable?: boolean;
  paused?: boolean;
}

export interface ProbeResult {
  device: OnboardDevice;
  algorithm: string;
  fingerprint: string;
  observedAt: string;
  failure?: OperationFailure;
}

export interface HostKeyDiff {
  expectedAlgorithm: string;
  expectedFingerprint: string;
  presentedAlgorithm: string;
  presentedFingerprint: string;
}

export interface VerifyResult {
  rootPasswordState?: "saved" | "cleanup" | "not_saved";
  device: OnboardDevice;
  online: boolean;
  hostKeyMismatch?: HostKeyDiff;
  message?: string;
  failure?: OperationFailure;
}

export type InspectionMode = "manual" | "eco" | "balanced" | "realtime" | "custom";

export interface CardSample {
  sampledAtUnixMs: number;
  cached?: boolean;
}

export interface InspectionCard {
  taskOptions?: string[];
  asset?:string; tags?:string;
  alerts?: Alerts;
  systemSeconds?: number;
  diskSeconds?: number;
  historyFailed?: boolean;
  trend?: [number, number][];
  mode: InspectionMode;
  version?: string;
  nextAt?: string;
  stopped?: boolean;
  running?: boolean;
  lowBattery?: boolean;
  lastError?: string;
  system?: CardSample & {
    cpuBusyPercent: number;
    memoryUsedPercent?: number;
    cpuTempC?: number;
    batteryPercent?: number;
    onBattery?: boolean;
  };
  disk?: CardSample & { mount: string; usedPercent: number };
  serviceCount?: number;
  services?: (CardSample & { name: string; state: string })[];
}

export interface InspectionSettings {
  mode: InspectionMode;
  systemSeconds: number;
  diskSeconds: number;
  serviceSeconds: number;
  disk: boolean;
  services: string[];
}

export interface Observation {
  action: "system_health" | "disk_usage" | "service_health";
  service?: string;
  resultCode: string;
  sampledAtUnixMs?: number;
  cached: boolean;
  data?: {
    health?: { cpuBusyPercent: number; memoryAvailableKiB?: number; memoryTotalKiB: number; batteryPercent?: number; onBattery?: boolean };
    volumes?: { mount: string; usedPercent: number }[];
    service?: { state: string; enabled: boolean };
  };
}

export interface InspectionView {
  alerts?: Alerts;
  historyFailed?: boolean;
  settings: InspectionSettings;
  version: string;
  nextAt?: string;
  lastAttempt?: string;
  lastError?: string;
  observations: Observation[];
  running: boolean;
  stopped: boolean;
  lowBattery: boolean;
  onBattery: boolean;
  backingOff: boolean;
}

export interface DeviceDetail {
  inspection?: InspectionView;
  device: OnboardDevice;
  wizard: Wizard;
  grants: AgentGrant[];
  events: AuditEvent[];
  authorizationState: string;
  credentialStatus: CredentialStatus;
}

export interface RevokeResult {
  device: OnboardDevice;
  remoteCleanupPending: boolean;
  cleaned: boolean;
  detail?: string;
  voidedApprovals: number;
  cleanupVerification?: "remote_verified" | "operator_declared";
}

/* ------------------------------------------------------------------ */
/* M2: local agent inspection                                          */
/* ------------------------------------------------------------------ */

export interface AgentClient {
  defaultConnection?: boolean;
  id: string;
  code: string;
  displayName: string;
  revoked: boolean;
  paused?: boolean;
  pausedAt?: string;
  createdAt: string;
  revokedAt?: string;
  allowDiscoveryRead: boolean;
  allowOnboardingRequest: boolean;
}

export interface RegisteredFile {
  allowChange?: boolean;
  fileRef: string;
  deviceId?: string;
  label: string;
  path?: string;
  createdAt: string;
  updatedAt: string;
}

export interface FileReadResult {
  fileRef: string;
  label: string;
  sha256: string;
  sizeBytes: number;
  encoding: string;
  content: string;
  delivery?: string;
}

export interface ClientCheck {
  reason?: string;
  name: string;
  ok: boolean;
  detail: string;
}

export interface ClientOperationPreview {
  action: string;
  approvalRequired: boolean;
  approvalVaries?: boolean;
  available: boolean;
  reason?: string;
  nextStep?: string;
}

export interface ClientPreviewFile {
  fileRef: string;
  label: string;
}

export interface ClientPreviewDevice {
  deviceId: string;
  code: string;
  alias: string;
  label: string;
  platform: string;
  adoption: AdoptionState;
  reachability: Reachability;
  paused?: boolean;
  actions: Action[];
  operations?: ClientOperationPreview[];
  files?: ClientPreviewFile[];
}

export interface ClientPreview {
  clientCode: string;
  clientState: string;
  policyVersion: string;
  mode?: string;
  devices: ClientPreviewDevice[];
  nextStep?: string;
  checks?: ClientCheck[];
}

export interface ClientSelfCheck {
  lastVerifiedAt?: string;
  ok: boolean;
  clientCode: string;
  clientState: string;
  policyVersion: string;
  visibleDevices: number;
  checks: ClientCheck[];
  nextStep?: string;
}

export interface ClientInstructions {
  defaultConnection?: boolean;
  clientCode: string;
  displayName: string;
  clientState: string;
  server: string;
  tokenFile: string;
  tokenNote: string;
  command?: string;
  config: Record<string, unknown>;
  configText: string;
  steps: string[];
  selfCheckTool: string;
  endpoints: string[];
  notice: string;
  actions: string[];
}

export type ProposalStatus = "pending" | "approved" | "rejected" | "expired" | "canceled";

export interface OnboardingProposal {
  id: string;
  clientId: string;
  clientName: string;
  leadId: string;
  leadRef: string;
  deviceName: string;
  vendor: string;
  deviceKind: string;
  osHint: OSFamily | "";
  protocolHint: DeviceProtocol | "";
  port: number;
  suggestedAlias: string;
  suggestedUsername: string;
  note: string;
  status: ProposalStatus;
  deviceId: string;
  createdAt: string;
  expiresAt: string;
  decidedAt?: string;
}

export interface AccessRule {
  rootId?: string;
  action: Action;
  service?: string;
  mode: "deny" | "ask" | "timed" | "permanent" | "limited";
  remaining?: number;
  newUses?: number;
  expiresAt?: string;
  durationSeconds?: 3600 | 86400;
}

export interface AccessSettings {
  expectedVersion: string;
  rules: AccessRule[];
}

export interface AgentGrant {
  accessRules?: AccessRule[];
  clientId: string;
  deviceId: string;
  actions: Action[];
  revoked: boolean;
  revokedAt?: string;
  policyVersion: string;
  updatedAt: string;
}

export interface DevicePolicy {
  deviceId: string;
  allowedMounts: string[];
  allowedServices: string[];
  updatedAt: string;
}

/** What an operator action did, including whether the audit record was written. */
export interface ActionResult {
  credentialCleanupPending?: boolean;
  policyVersion: string;
  voidedApprovals: number;
  cutCalls: number;
  auditWritten: boolean;
  auditError?: string;
}

export interface CreateClientResponse {
  client: AgentClient;
  token: string;
  result: ActionResult;
}

export interface DiscoveryLead {
  id: string;
  deviceName?: string;
  hostname: string;
  address: string;
  port: number;
  serviceType: string;
  source: string;
  vendor?: string;
  macPrefix?: string;
  randomizedMac?: boolean;
  deviceKind?: string;
  osHint?: OSFamily | "";
  protocolHint?: DeviceProtocol | "";
  services?: string[];
  sources?: string[];
  alias?: string;
  group?: string;
  kindOverride?: string;
  osOverride?: OSFamily | "";
  evidence?: string[];
  state: string;
  note?: string;
  discoveredAt: string;
  lastDiscoveredAt?: string;
}

export interface LocalStatus {
  buildVersion?:string;
  mode: string;
  demoOnly: boolean;
  policyVersion: string;
  emergencyStop?: boolean;
  auditWritable?: boolean;
  keyring: KeyringStatus;
  webBuilt: boolean;
  deviceCount: number;
  pendingCleanups: number;
  pendingProposals?: number;
  discoveryEnabled: boolean;
  networkProbing: boolean;
  sshKeysRead: boolean;
  externalModelCall: boolean;
}

export interface AlertRules {days?:number;delay?:number;asset?:string;tags?:string;memo?:string;maintenance?:boolean;webhook?:boolean;cpu:number; memory:number; temp:number; battery:number; disk:number; link:boolean; services:boolean}
export interface AlertEvent {level?:"warning"|"critical"|"recovered"; muted?:boolean;id:string; at:number; key:string; value:number; limit:number; raised:boolean}
export interface Alerts {muteUntil?:number; hookAvailable?:boolean;revision:string;rules:AlertRules;events:AlertEvent[];active:Record<string,boolean>;unread:number;error?:boolean}
