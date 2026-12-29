import { ownerCode } from "./ownerCheck";
import type { Bulletin } from "./components/DiscoveryWatch";
import type {
  Action,
  AccessSettings,
  ActionResult,
  AgentClient,
  AgentGrant,
  Approval,
  AuditEvent,
  ClientInstructions,
  ClientPreview,
  ClientSelfCheck,
  CreateClientResponse,
  Device,
  DeviceDetail,
  DevicePolicy,
  InspectionCard,
  InspectionSettings,
  InspectionView,
  DeviceProtocol,
  DiscoveryLead,
  FileReadResult,
  Grant,
  LocalStatus,
  OnboardDevice,
  OnboardingProposal,
  OSFamily,
  ProbeResult,
  RegisteredFile,
  RevokeResult,
  Session,
  Status,
  KeyInstallOptions,
  VerifyResult,
  Wizard,
} from "./types";

const CSRF_HEADER = "X-HomeTower-CSRF";

let csrfToken = "";
let sessionMode = "";
let csrfRefresh: Promise<void> | null = null;

export function hasToken(): boolean {
  return csrfToken !== "";
}

/** ApiError carries the structured payload of a refused request. */
export class ApiError extends Error {
  readonly payload: Record<string, unknown>;

  constructor(message: string, payload: Record<string, unknown>) {
    super(message);
    this.name = "ApiError";
    this.payload = payload;
  }
}

interface RawResponse {
  ok: boolean;
  status: number;
  statusText: string;
  payload: Record<string, unknown>;
}

async function send(path: string, init: RequestInit | undefined, token: string): Promise<RawResponse> {
  const headers = new Headers(init?.headers ?? {});
  if (init?.body !== undefined) {
    headers.set("Content-Type", "application/json");
  }
  if (token !== "") {
    headers.set(CSRF_HEADER, token);
  }
  const response = await fetch(path, { ...init, headers });
  let payload: Record<string, unknown> = {};
  try {
    payload = (await response.json()) as Record<string, unknown>;
  } catch {
    // Keep an empty payload when the body is not JSON.
  }
  return { ok: response.ok, status: response.status, statusText: response.statusText, payload };
}

function isCSRFRejection(result: RawResponse): boolean {
  if (result.status !== 403) {
    return false;
  }
  if (result.payload.code === "csrf") {
    return true;
  }
  const message = typeof result.payload.error === "string" ? result.payload.error.toLowerCase() : "";
  return message.includes("csrf") && (message.includes("header") || message.includes("token"));
}

/** refreshSessionAfterCSRF exchanges a rejected CSRF token for a fresh one.
 *  A restart rotates the token; the mode must still match so an open tab can
 *  never silently follow the server into a different console mode. */
async function refreshSessionAfterCSRF(): Promise<void> {
  if (csrfRefresh === null) {
    csrfToken = "";
    csrfRefresh = (async () => {
      const result = await send("/api/session", undefined, "");
      if (!result.ok) {
        const message = typeof result.payload.error === "string" ? result.payload.error : result.statusText;
        throw new ApiError(message, result.payload);
      }
      const session = result.payload as unknown as Session;
      if (sessionMode !== "" && session.mode !== sessionMode) {
        throw new ApiError("the console mode changed; reload the page", {
          code: "session_mode_changed",
          mode: session.mode,
        });
      }
      if (typeof session.csrfToken !== "string" || session.csrfToken === "") {
        throw new ApiError("the session did not return a CSRF token", {});
      }
      sessionMode = typeof session.mode === "string" ? session.mode : sessionMode;
      csrfToken = session.csrfToken;
    })().finally(() => {
      csrfRefresh = null;
    });
  }
  await csrfRefresh;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const method = (init?.method ?? "GET").toUpperCase();
  const mutating = method !== "GET" && method !== "HEAD" && method !== "OPTIONS";
  let result = await send(path, init, csrfToken);
  if (!result.ok && mutating && isCSRFRejection(result)) {
    // The server rotated its CSRF token before dispatch. Refresh the session
    // once and retry this single rejected mutation once with the new token.
    await refreshSessionAfterCSRF();
    result = await send(path, init, csrfToken);
  }
  if (mutating && result.status===428 && result.payload.code==="owner_code_required" && path.startsWith("/api/local/")) {
    const code=await ownerCode();
    if(!code) throw new ApiError("Canceled",{code:"owner_canceled"});
    const headers=new Headers(init?.headers);
    headers.set("X-HomeTower-Owner-Code",code);
    result=await send(path,{...init,headers,redirect:"error"},csrfToken);
  }
  if (!result.ok) {
    const message = typeof result.payload.error === "string" ? result.payload.error : result.statusText;
    throw new ApiError(message, result.payload);
  }
  return result.payload as T;
}

function asArray<T>(value: T[] | null | undefined): T[] {
  return Array.isArray(value) ? value : [];
}

function normalizeKeyring(keyring: Status["keyring"] | null | undefined): Status["keyring"] {
  const value = keyring ?? ({} as Status["keyring"]);
  return {
    available: value.available === true,
    backend: typeof value.backend === "string" ? value.backend : "",
    demoOnly: value.demoOnly === true,
    locked: typeof value.locked === "boolean" ? value.locked : undefined,
    reason: typeof value.reason === "string" ? value.reason : "",
    checks: asArray(value.checks),
  };
}

function normalizeStatus(status: Status | null | undefined): Status {
  const value = status ?? ({} as Status);
  return { ...value, keyring: normalizeKeyring(value.keyring) };
}

function normalizeLocalStatus(status: LocalStatus | null | undefined): LocalStatus {
  const value = status ?? ({} as LocalStatus);
  return { ...value, keyring: normalizeKeyring(value.keyring) };
}

function normalizeGrant(grant: AgentGrant | null | undefined): AgentGrant {
  const value = grant ?? ({} as AgentGrant);
  return { ...value, actions: asArray<Action>(value.actions) };
}

function normalizeLegacyGrant(grant: Grant | null | undefined): Grant {
  const value = grant ?? ({} as Grant);
  return { ...value, actions: asArray<Action>(value.actions) };
}

function normalizeDevice(device: Device | null | undefined): Device {
  const value = device ?? ({} as Device);
  return {
    ...value,
    volumes: asArray(value.volumes),
    services: asArray(value.services),
    grants: asArray(value.grants).map(normalizeLegacyGrant),
  };
}

function normalizeOnboardDevice(device: OnboardDevice | null | undefined): OnboardDevice {
  return { ...(device ?? ({} as OnboardDevice)) };
}

function normalizeClient(client: AgentClient | null | undefined): AgentClient {
  const value = client ?? ({} as AgentClient);
  return {
    ...value,
    allowDiscoveryRead: value.allowDiscoveryRead === true,
    allowOnboardingRequest: value.allowOnboardingRequest === true,
  };
}

function normalizePolicy(policy: DevicePolicy | null | undefined): DevicePolicy {
  const value = policy ?? ({} as DevicePolicy);
  return {
    ...value,
    allowedMounts: asArray<string>(value.allowedMounts),
    allowedServices: asArray<string>(value.allowedServices),
  };
}

function normalizeLead(lead: DiscoveryLead | null | undefined): DiscoveryLead {
  const value = lead ?? ({} as DiscoveryLead);
  return {
    ...value,
    services: asArray<string>(value.services),
    sources: asArray<string>(value.sources),
    evidence: asArray<string>(value.evidence),
  };
}

function normalizeWizard(wizard: Wizard | null | undefined): Wizard {
  const value = wizard ?? ({} as Wizard);
  return {
    ...value,
    verifySteps: asArray<string>(value.verifySteps),
    steps: asArray(value.steps),
    entryModes: asArray<string>(value.entryModes),
  };
}

function normalizeDeviceDetail(detail: DeviceDetail | null | undefined): DeviceDetail {
  const value = detail ?? ({} as DeviceDetail);
  return {
    ...value,
    device: normalizeOnboardDevice(value.device),
    wizard: normalizeWizard(value.wizard),
    grants: asArray<AgentGrant>(value.grants).map(normalizeGrant),
    events: asArray<AuditEvent>(value.events),
  };
}

function normalizeVerifyResult(result: VerifyResult | null | undefined): VerifyResult {
  const value = result ?? ({} as VerifyResult);
  return { ...value, device: normalizeOnboardDevice(value.device) };
}

function normalizeProbeResult(result: ProbeResult | null | undefined): ProbeResult {
  const value = result ?? ({} as ProbeResult);
  return { ...value, device: normalizeOnboardDevice(value.device) };
}

function normalizeRevokeResult(result: RevokeResult | null | undefined): RevokeResult {
  const value = result ?? ({} as RevokeResult);
  return { ...value, device: normalizeOnboardDevice(value.device) };
}

export async function loadSession(): Promise<Session> {
  const payload = await request<Session>("/api/session");
  if (sessionMode !== "" && typeof payload.mode === "string" && payload.mode !== sessionMode) {
    throw new ApiError("the console mode changed; reload the page", {
      code: "session_mode_changed",
      mode: payload.mode,
    });
  }
  if (typeof payload.csrfToken !== "string" || payload.csrfToken === "") {
    throw new ApiError("the session did not return a CSRF token", {});
  }
  if (typeof payload.mode === "string") {
    sessionMode = payload.mode;
  }
  csrfToken = payload.csrfToken;
  return payload;
}

export async function fetchStatus(): Promise<Status> {
  const payload = await request<Status>("/api/status");
  return normalizeStatus(payload);
}

export async function fetchDevices(): Promise<Device[]> {
  const payload = await request<{ devices: Device[] | null }>("/api/devices");
  return asArray(payload.devices).map(normalizeDevice);
}

export async function fetchApprovals(): Promise<Approval[]> {
  const payload = await request<{ approvals: Approval[] | null }>("/api/approvals");
  return asArray(payload.approvals);
}

export async function fetchAudit(): Promise<AuditEvent[]> {
  const payload = await request<{ events: AuditEvent[] | null }>("/api/audit");
  return asArray(payload.events);
}

export async function createApproval(
  client: string,
  deviceId: string,
  service: string,
): Promise<Approval> {
  const payload = await request<{ approval: Approval }>("/api/approvals", {
    method: "POST",
    body: JSON.stringify({
      client,
      deviceId,
      action: "service_health",
      args: { service },
    }),
  });
  return payload.approval;
}

export async function decideApproval(
  requestId: string,
  approve: boolean,
): Promise<Approval> {
  const verb = approve ? "approve" : "deny";
  const payload = await request<{ approval: Approval }>(
    `/api/approvals/${encodeURIComponent(requestId)}/${verb}`,
    { method: "POST", body: JSON.stringify({}) },
  );
  return payload.approval;
}

export async function revokeGrant(
  client: string,
  deviceId: string,
): Promise<Grant> {
  const payload = await request<{ grant: Grant }>("/api/grants/revoke", {
    method: "POST",
    body: JSON.stringify({ client, deviceId }),
  });
  return normalizeLegacyGrant(payload.grant);
}

export async function setEmergencyStop(engage: boolean): Promise<boolean> {
  const path = engage ? "/api/emergency-stop" : "/api/emergency-stop/reset";
  const payload = await request<{ emergencyStop: boolean }>(path, {
    method: "POST",
    body: JSON.stringify({}),
  });
  return payload.emergencyStop;
}

/* ------------------------------------------------------------------ */
/* M1: local takeover mode                                             */
/* ------------------------------------------------------------------ */

function post<T>(path: string, body: unknown): Promise<T> {
  return request<T>(path, { method: "POST", body: JSON.stringify(body) });
}

export async function fetchLocalStatus(): Promise<LocalStatus> {
  const payload = await request<LocalStatus>("/api/status");
  return normalizeLocalStatus(payload);
}

export async function fetchLocalDevices(): Promise<OnboardDevice[]> {
  const { devices, inspections } = await request<{
    devices: OnboardDevice[] | null;
    inspections?: Record<string, InspectionCard>;
  }>("/api/local/devices");
  return asArray(devices).map(value => {
    const device = normalizeOnboardDevice(value);
    const card = inspections?.[device.id];
    if (card) device.inspectionCard = card;
    return device;
  });
}

export async function fetchLocalProposals(): Promise<OnboardingProposal[]> {
  const payload = await request<{ proposals: OnboardingProposal[] | null }>("/api/local/proposals");
  return asArray(payload.proposals);
}

export async function approveLocalProposal(
  id: string,
  alias: string,
  username: string,
): Promise<{ proposal: OnboardingProposal; device: OnboardDevice }> {
  const payload = await post<{ proposal: OnboardingProposal; device: OnboardDevice }>(
    `/api/local/proposals/${encodeURIComponent(id)}/approve`,
    { alias, username },
  );
  return { ...payload, device: normalizeOnboardDevice(payload.device) };
}

export async function rejectLocalProposal(id: string): Promise<OnboardingProposal> {
  const payload = await post<{ proposal: OnboardingProposal }>(
    `/api/local/proposals/${encodeURIComponent(id)}/reject`,
    {},
  );
  return payload.proposal;
}

export async function forgetRootPassword(id: string): Promise<void> {
  await post(`/api/local/devices/${encodeURIComponent(id)}/forget-root-password`, {});
}

export async function listSSHProfiles(id: string): Promise<string[]> {
  const payload = await post<{ profiles: string[] }>(`/api/local/devices/${encodeURIComponent(id)}/ssh-profiles`, {});
  return asArray(payload.profiles);
}

export async function correctPlatform(guide: Wizard, osFamily: Wizard["osFamily"]) {
  return post<{ device: OnboardDevice }>(`/api/local/devices/${encodeURIComponent(guide.deviceId)}/platform`, {
    osFamily, expectedOSFamily: guide.osFamily, expectedFingerprint: guide.hostKeyFingerprint ?? "",
  });
}

export async function installLocalKey(id: string, password: string, options?: KeyInstallOptions): Promise<VerifyResult> {
  const payload = await post<{ result: VerifyResult }>(
    `/api/local/devices/${encodeURIComponent(id)}/install-key`,
    (options && "identity" in options) || options?.localProfile || options?.passwordMode === "saved" ? options : { password, ...options },
  );
  return normalizeVerifyResult(payload.result);
}

export async function fetchLocalLeads() {
  const payload = await request<{ leads: DiscoveryLead[] | null } & Bulletin>("/api/local/leads");
  return {
    leads: asArray(payload.leads).map(normalizeLead),
    scope: Array.isArray(payload.scope?.networks) ? payload.scope : undefined,
    changes: payload.changes ?? [],
  };
}

export function selectDiscoveryNetwork(network: string, subnet?: string, intervalSeconds?: number) {
  return post("/api/local/discovery/network", { network, subnet, intervalSeconds });
}

export async function fetchLocalAudit(): Promise<AuditEvent[]> {
  const payload = await request<{ events: AuditEvent[] | null }>("/api/local/audit");
  return asArray(payload.events);
}

export function rotateSSHKey(device: OnboardDevice) {
  return post<{verified: boolean}>(`/api/local/devices/${encodeURIComponent(device.id)}/rotate-key`,
    {confirm: true, fingerprint: device.hostKeyFingerprint, publicKey: device.publicKey});
}

export function importSSH(rows: {alias:string; address:string; user:string; port:number; os:OSFamily; group:string}[]) {
  return post<{count:number}>("/api/local/devices/import", {rows});
}

export async function addLocalDevice(
  alias: string,
  address: string,
  port: number,
  username: string,
  osFamily: OSFamily,
  protocol: DeviceProtocol = osFamily === "android" ? "adb-tls" : "ssh",
  group = "",
  sshProfile?: "openwrt",
): Promise<OnboardDevice> {
  const payload = await post<{ device: OnboardDevice }>("/api/local/devices", {
    alias,
    group,
    sshProfile,
    address,
    port,
    username,
    osFamily,
    protocol,
  });
  return normalizeOnboardDevice(payload.device);
}

export function saveInspection(id: string, version: string, settings: InspectionSettings) {
  return post<{ ok: boolean }>(`/api/local/devices/${encodeURIComponent(id)}/inspection`, { version, settings });
}

export function refreshInspection(id: string, version: string) {
  return post<InspectionView>(`/api/local/devices/${encodeURIComponent(id)}/inspection/refresh`, { version });
}

export async function fetchLocalDeviceDetail(id: string): Promise<DeviceDetail> {
  const payload = await request<DeviceDetail>(
    `/api/local/devices/${encodeURIComponent(id)}`,
  );
  return normalizeDeviceDetail(payload);
}

export async function updateLocalDeviceMetadata(
  id: string,
  alias: string,
  group: string,
): Promise<OnboardDevice> {
  const payload = await request<{ device: OnboardDevice }>(
    `/api/local/devices/${encodeURIComponent(id)}`,
    {
      method: "PATCH",
      body: JSON.stringify({ alias, group }),
    },
  );
  return normalizeOnboardDevice(payload.device);
}

export async function pauseLocalDevice(id: string, reason: string): Promise<OnboardDevice> {
  const payload = await post<{ device: OnboardDevice }>(
    `/api/local/devices/${encodeURIComponent(id)}/pause`,
    { reason },
  );
  return normalizeOnboardDevice(payload.device);
}

export async function resumeLocalDevice(id: string): Promise<OnboardDevice> {
  const payload = await post<{ device: OnboardDevice }>(
    `/api/local/devices/${encodeURIComponent(id)}/resume`,
    {},
  );
  return normalizeOnboardDevice(payload.device);
}

export async function removeLocalDevice(id: string): Promise<OnboardDevice> {
  const payload = await request<{ device: OnboardDevice }>(
    `/api/local/devices/${encodeURIComponent(id)}`,
    { method: "DELETE", body: JSON.stringify({}) },
  );
  return normalizeOnboardDevice(payload.device);
}

export interface LeadCorrection {
  alias?: string;
  group?: string;
  kind?: string;
  osFamily?: string;
}

export async function correctLocalLead(
  id: string,
  correction: LeadCorrection,
): Promise<DiscoveryLead> {
  const payload = await request<{ lead: DiscoveryLead }>(
    `/api/local/leads/${encodeURIComponent(id)}`,
    { method: "PATCH", body: JSON.stringify(correction) },
  );
  return normalizeLead(payload.lead);
}

export async function updateLocalAddress(
  id: string,
  address: string,
  port: number,
): Promise<OnboardDevice> {
  const payload = await post<{ device: OnboardDevice }>(
    `/api/local/devices/${encodeURIComponent(id)}/address`,
    { address, port },
  );
  return normalizeOnboardDevice(payload.device);
}

export async function markLocalUnsupported(
  id: string,
  reason: string,
): Promise<OnboardDevice> {
  const payload = await post<{ device: OnboardDevice }>(
    `/api/local/devices/${encodeURIComponent(id)}/unsupported`,
    { reason },
  );
  return normalizeOnboardDevice(payload.device);
}

export async function probeLocalDevice(id: string): Promise<ProbeResult> {
  const payload = await post<{ probe: ProbeResult }>(
    `/api/local/devices/${encodeURIComponent(id)}/probe`,
    {},
  );
  return normalizeProbeResult(payload.probe);
}

export async function confirmLocalHostKey(
  id: string,
  algorithm: string,
  fingerprint: string,
): Promise<Wizard> {
  const payload = await post<{ wizard: Wizard }>(
    `/api/local/devices/${encodeURIComponent(id)}/confirm`,
    { algorithm, fingerprint },
  );
  return normalizeWizard(payload.wizard);
}

export async function fetchWizard(id: string): Promise<Wizard> {
  const payload = await request<{ wizard: Wizard }>(
    `/api/local/devices/${encodeURIComponent(id)}/wizard`,
  );
  return normalizeWizard(payload.wizard);
}

export async function verifyLocalDevice(id: string): Promise<VerifyResult> {
  const payload = await post<{ result: VerifyResult }>(
    `/api/local/devices/${encodeURIComponent(id)}/verify`,
    {},
  );
  return normalizeVerifyResult(payload.result);
}

export async function reconnectLocalDevice(id: string): Promise<VerifyResult> {
  const payload = await post<{ result: VerifyResult }>(
    `/api/local/devices/${encodeURIComponent(id)}/reconnect`,
    {},
  );
  return normalizeVerifyResult(payload.result);
}

export async function revokeLocalDevice(id: string): Promise<RevokeResult> {
  const payload = await post<{ result: RevokeResult }>(
    `/api/local/devices/${encodeURIComponent(id)}/revoke`,
    {},
  );
  return normalizeRevokeResult(payload.result);
}

export async function retryLocalCleanup(id: string): Promise<RevokeResult> {
  const payload = await post<{ result: RevokeResult }>(
    `/api/local/devices/${encodeURIComponent(id)}/cleanup/retry`,
    {},
  );
  return normalizeRevokeResult(payload.result);
}

export async function confirmLocalCleanup(
  id: string,
  note: string,
): Promise<RevokeResult> {
  const payload = await post<{ result: RevokeResult }>(
    `/api/local/devices/${encodeURIComponent(id)}/cleanup/confirm`,
    { note },
  );
  return normalizeRevokeResult(payload.result);
}

export interface ConnectionActivity {
  deviceId: string;
  clientId?: string;
  scheduled?: boolean;
  action: string;
}

export function fetchConnectionActivity(signal: AbortSignal) {
  return request<{ operations: ConnectionActivity[] }>("/api/local/activity", { signal });
}

export function fetchDiscoveryActivity(signal: AbortSignal) {
  return request<{ enabled: boolean; scanning: boolean; failed: boolean }>("/api/local/discovery", { signal });
}

export async function setLocalDiscovery(enabled: boolean): Promise<boolean> {
  const payload = await post<{ enabled: boolean }>("/api/local/discovery", { enabled });
  return payload.enabled;
}

export async function scanLocalLeads(): Promise<DiscoveryLead[]> {
  const payload = await post<{ leads: DiscoveryLead[] | null }>("/api/local/discovery/scan", {});
  return asArray(payload.leads).map(normalizeLead);
}

export function restoreLead(id: string) {
  return post(`/api/local/leads/${encodeURIComponent(id)}/restore`, {});
}

export async function ignoreLead(id: string): Promise<DiscoveryLead> {
  const payload = await post<{ lead: DiscoveryLead }>(
    `/api/local/leads/${encodeURIComponent(id)}/ignore`,
    {},
  );
  return normalizeLead(payload.lead);
}

export async function markLeadUnsupported(
  id: string,
  reason: string,
): Promise<DiscoveryLead> {
  const payload = await post<{ lead: DiscoveryLead }>(
    `/api/local/leads/${encodeURIComponent(id)}/unsupported`,
    { reason },
  );
  return normalizeLead(payload.lead);
}

/* ------------------------------------------------------------------ */
/* M2: agent clients, grants, preset whitelists and the emergency stop */
/* ------------------------------------------------------------------ */

export async function fetchLocalClients(): Promise<AgentClient[]> {
  const payload = await request<{ clients: AgentClient[] | null }>("/api/local/clients");
  return asArray(payload.clients).map(normalizeClient);
}

export async function prepareDefaultClient() {
  return post<{client: AgentClient; instructions: ClientInstructions}>("/api/local/clients/default", {});
}

export async function createLocalClient(
  displayName: string,
  allowDiscoveryRead = false,
  allowOnboardingRequest = false,
): Promise<CreateClientResponse> {
  const payload = await post<CreateClientResponse>("/api/local/clients", {
    displayName,
    allowDiscoveryRead,
    allowOnboardingRequest,
  });
  return { ...payload, client: normalizeClient(payload.client) };
}

export async function updateLocalClientCapabilities(
  id: string,
  capabilities: { allowDiscoveryRead?: boolean; allowOnboardingRequest?: boolean },
): Promise<{ client: AgentClient; result: ActionResult }> {
  const payload = await post<{ client: AgentClient; result: ActionResult }>(
    `/api/local/clients/${encodeURIComponent(id)}/capabilities`,
    capabilities,
  );
  return { ...payload, client: normalizeClient(payload.client) };
}

export async function revokeLocalClient(
  id: string,
): Promise<{ client: AgentClient; result: ActionResult }> {
  const payload = await post<{ client: AgentClient; result: ActionResult }>(
    `/api/local/clients/${encodeURIComponent(id)}/revoke`,
    {},
  );
  return { ...payload, client: normalizeClient(payload.client) };
}

export async function pauseLocalClient(
  id: string,
): Promise<{ client: AgentClient; result: ActionResult }> {
  const payload = await post<{ client: AgentClient; result: ActionResult }>(
    `/api/local/clients/${encodeURIComponent(id)}/pause`,
    {},
  );
  return { ...payload, client: normalizeClient(payload.client) };
}

export async function resumeLocalClient(
  id: string,
): Promise<{ client: AgentClient; result: ActionResult }> {
  const payload = await post<{ client: AgentClient; result: ActionResult }>(
    `/api/local/clients/${encodeURIComponent(id)}/resume`,
    {},
  );
  return { ...payload, client: normalizeClient(payload.client) };
}

export async function fetchClientInstructions(id: string): Promise<ClientInstructions> {
  return request<ClientInstructions>(`/api/local/clients/${encodeURIComponent(id)}/instructions`);
}

export async function fetchClientPreview(id: string): Promise<ClientPreview> {
  const payload = await request<ClientPreview>(`/api/local/clients/${encodeURIComponent(id)}/preview`);
  return { ...payload, devices: asArray(payload.devices) };
}

export async function runClientSelfCheck(id: string): Promise<ClientSelfCheck> {
  const payload = await request<ClientSelfCheck>(`/api/local/clients/${encodeURIComponent(id)}/self-check`);
  return { ...payload, checks: asArray(payload.checks) };
}

export async function fetchLocalFiles(): Promise<RegisteredFile[]> {
  const payload = await request<{ files: RegisteredFile[] | null }>("/api/local/files");
  return asArray(payload.files);
}

export async function registerLocalFile(
  deviceId: string,
  path: string,
  label: string,
  allowChange = false,
): Promise<RegisteredFile> {
  const payload = await post<{ file: RegisteredFile }>(
    `/api/local/devices/${encodeURIComponent(deviceId)}/files`,
    { path, label, ...(allowChange ? { allowChange } : {}) },
  );
  return payload.file;
}

export async function deleteLocalFile(deviceId: string, fileRef: string): Promise<void> {
  await request<{ removed: boolean }>(
    `/api/local/devices/${encodeURIComponent(deviceId)}/files/${encodeURIComponent(fileRef)}`,
    { method: "DELETE", body: JSON.stringify({}) },
  );
}

export async function readLocalFile(deviceId: string, fileRef: string): Promise<FileReadResult> {
  return request<FileReadResult>(
    `/api/local/devices/${encodeURIComponent(deviceId)}/files/${encodeURIComponent(fileRef)}/read`,
  );
}

export function localFileDownloadURL(deviceId: string, fileRef: string): string {
  return `/api/local/devices/${encodeURIComponent(deviceId)}/files/${encodeURIComponent(fileRef)}/download`;
}

export async function fetchLocalGrants(): Promise<AgentGrant[]> {
  const payload = await request<{ grants: AgentGrant[] | null }>("/api/local/grants");
  return asArray(payload.grants).map(normalizeGrant);
}

export async function setLocalGrant(
  clientId: string,
  deviceId: string,
  actions: Action[],
  access: AccessSettings,
): Promise<{ grant: AgentGrant; result: ActionResult }> {
  const payload = await post<{ grant: AgentGrant; result: ActionResult }>("/api/local/grants", {
    clientId,
    deviceId,
    actions, access,
  });
  return { ...payload, grant: normalizeGrant(payload.grant) };
}

export async function revokeLocalGrant(
  clientId: string,
  deviceId: string,
): Promise<{ grant: AgentGrant; result: ActionResult }> {
  const payload = await post<{ grant: AgentGrant; result: ActionResult }>("/api/local/grants/revoke", {
    clientId,
    deviceId,
  });
  return { ...payload, grant: normalizeGrant(payload.grant) };
}

export async function fetchLocalDevicePolicies(): Promise<DevicePolicy[]> {
  const payload = await request<{ policies: DevicePolicy[] | null }>("/api/local/device-policies");
  return asArray(payload.policies).map(normalizePolicy);
}

export async function setLocalDevicePolicy(
  deviceId: string,
  allowedMounts: string[],
  allowedServices: string[],
): Promise<{ policy: DevicePolicy; result: ActionResult }> {
  const payload = await post<{ policy: DevicePolicy; result: ActionResult }>("/api/local/device-policies", {
    deviceId,
    allowedMounts,
    allowedServices,
  });
  return { ...payload, policy: normalizePolicy(payload.policy) };
}

export async function fetchLocalApprovals(): Promise<Approval[]> {
  const payload = await request<{ approvals: Approval[] | null }>("/api/local/approvals");
  return asArray(payload.approvals);
}

export async function decideLocalApproval(
  requestId: string,
  approve: boolean,
): Promise<Approval> {
  const verb = approve ? "approve" : "deny";
  const payload = await post<{ approval: Approval }>(
    `/api/local/approvals/${encodeURIComponent(requestId)}/${verb}`,
    {},
  );
  return payload.approval;
}

export async function setLocalEmergencyStop(
  engage: boolean,
): Promise<{ emergencyStop: boolean; result: ActionResult }> {
  const path = engage ? "/api/local/emergency-stop" : "/api/local/emergency-stop/reset";
  return post<{ emergencyStop: boolean; result: ActionResult }>(path, {});
}

export async function adoptLead(
  id: string, username: string, alias = "", sshProfile?: "openwrt", port?: number,
): Promise<OnboardDevice> {
  const payload = await post<{ device: OnboardDevice }>(
    `/api/local/leads/${encodeURIComponent(id)}/adopt`,
    { username, alias, sshProfile, port },
  );
  return normalizeOnboardDevice(payload.device);
}

export interface Change {
  requestId: string; fileRef: string; fileLabel: string; kind: string;
  clientCode: string; deviceCode: string; policyVersion: string;
  createdAt: string; expiresAt: string; status: string; resultCode?: string; readBackVerified: boolean;
  before: string; after: string; baseSha256: string; newSha256: string;
}
export const getChanges = () => request<{changes: Change[]}>("/api/local/changes");
export const submitChange = (body: {deviceId?:string; fileRef:string; content:string; baseSha256:string}) => post<Change>("/api/local/changes",body);
export const decideChange = (id:string,op:string) => post<Change>(`/api/local/changes/${encodeURIComponent(id)}/${op}`,{});

export type GroupTarget = { id: string; alias: string; group: string };
export function moveDeviceGroup(targets: GroupTarget[], group: string) {
  return post<{ changed: number }>("/api/local/device-groups", { targets, group });
}

export type ResourcePoint = { at: number; mean: number; last: number; min: number; max: number; count: number };
export type ResourceHistory = { end: number; step: number; series: Record<string, ResourcePoint[]> };
export function fetchResources(id: string, span: string) {
  return request<ResourceHistory>(`/api/local/devices/${encodeURIComponent(id)}/resources?range=${span}`);
}

export type ServiceAction = "list" | "status" | "start" | "stop" | "restart";
export interface ServiceResult {
  logs?: { text: string; level: string }[];
  inventory?: Record<string,string[]>;
  processes?: ProcessRow[];
  rows?: { name: string; state: string }[];
  state?: string;
  token?: string;
  outcome: "listed" | "checked" | "protected" | "preview" | "verified" | "failed" | "unknown" | "changed" | "mismatch";
}
function desktopBinding(device?: OnboardDevice) {
  if (!device || (device.osFamily !== "windows" && device.osFamily !== "macos")) return undefined;
  const { address, port, username, osFamily, updatedAt, hostKeyFingerprint: fingerprint } = device;
  return { address, port, username, osFamily, updatedAt, fingerprint, protocol: device.protocol || "ssh" };
}
export function manageService(id: string, version: string, action: ServiceAction | "inventory" | "processes" | "logs" | "terminate", name: string, confirm = "", device?: OnboardDevice) {
  return post<ServiceResult>(`/api/local/devices/${encodeURIComponent(id)}/services`, { version, action, name, confirm, desktop: desktopBinding(device) });
}
export interface ProcessRow {pid:number;uid:number;name:string;rss:number;state:string;ref?:string}

export interface RemoteVersion { source?:"overwrite"|"delete"|"edit"|"restore"; id:string; name:string; size:number; time:number }
export interface Transfer {
  rootId?:string;
  base?:string;
  backup?:string;
  keep?:number; days?:number;
  action: "prune" | "archive" | "snapshot" | "copy" | "move" | "open" | "edit" | "delete" | "overwrite" | "versions" | "restore" | "list" | "download" | "upload" | "mkdir" | "rename";
  dir: string;
  name?: string;
  dest?: string;
  data?: string;
  confirm?: string;
}
export interface RemoteEntry {
  mode?: string;
  name: string;
  kind: "folder" | "file" | "blocked";
  size: number;
  modified: number;
}
export function transfer(id: string, version: string, q: Transfer, device?: OnboardDevice) {
  return post<{
    entries?: RemoteEntry[];
    versions?: RemoteVersion[];
    base?:string;
    before?:number;
    after?:number;
    limited?: boolean;
    outcome: "binary" | "longName" | "unsupported" | "backupFailed" | "ok" | "unavailable" | "changed" | "exists" | "failed" | "blocked" | "unknown" | "preview" | "large";
    data?: string;
    token?: string;
  }>(`/api/local/devices/${encodeURIComponent(id)}/sftp`, { version, ...q, desktop: desktopBinding(device) });
}

// Interactive keystrokes are never replayed, including across service restarts.
export async function terminalRequest(id: string, body: object, signal?: AbortSignal) {
  const open = (code?:string) => fetch(`/api/local/devices/${encodeURIComponent(id)}/terminal`, {
    method: "POST",
    headers: { "Content-Type": "application/json", [CSRF_HEADER]: csrfToken, ...(code?{"X-HomeTower-Owner-Code":code}:{}) },
    body: JSON.stringify(body),
    signal,
    cache: "no-store",
    redirect: "error",
  });
  let res=await open();
  if(res.status===428 && (await res.json()).code==="owner_code_required"){
   const code=await ownerCode();
   if(code&&!signal?.aborted)res=await open(code);
  }
  if (!res.ok) throw new Error("Terminal request rejected");
  return res;
}

export function deviceCommand(id:string, body:unknown) {
  return post<{auditWritten?:boolean;ok?:boolean;code?:string;commands?: {id:string;text:string;revision:string}[]; token?:string; target?:string; command?:{id:string;text:string;revision:string};data?:{exitCode:number;output:string;truncated:boolean}}>(`/api/local/devices/${encodeURIComponent(id)}/commands`,body);
}

export interface FileRoot {id:string;path:string;writable:boolean}
export function fileRoots(id:string, version:string, action:"list"|"add"|"remove", input:Partial<FileRoot>={}){
  return post<{directories:FileRoot[]}>(`/api/local/devices/${encodeURIComponent(id)}/directories`,{version,action,...input});
}

export function alertHistory(){
  return request<Array<import("./types").AlertEvent & {device:string}>>("/api/local/alerts");
}

export function updateAlerts(id:string,body:unknown){
  return post<import("./types").Alerts>(`/api/local/devices/${encodeURIComponent(id)}/alerts`,body);
}

export interface TeamData {
 version:string;
 pending:{id:string;client:string;device:string;operation:string;purpose?:"inspection"|"diagnosis"|"maintenance"|"verification";expires:string}[];
 stats:{client:string;tool:string;total:number;success:number;pending:number;last:string}[];
}
export function fetchTeam(){return request<TeamData>("/api/local/team")}
export function applyTeam(input:unknown){return post<{changed:number}>("/api/local/team",input)}

export type TaskState = "running" | "queued" | "failed" | "canceled" | "success" | "skipped" | "interrupted";
export function downloadTaskSnapshot(id:string, revision:string) {return post<{content:string}>("/api/local/tasks",{action:"download",id,revision})}
export interface TaskPlan {
  ref?:string; latest?:string;
  id:string; revision:string; operation:string; order:string[]; next:string;
  minutes:number; parallel:number; stopOnFailure:boolean; paused:boolean; skipped:number; stale:boolean;
}
export interface InspectionTask {
  planId?:string;
  caller?:string; operation?:string;
  id: string;
  started: string;
  state: TaskState;
  parallel: number;
  stopOnFailure: boolean;
  targets: {code: string; state: TaskState; result?: string}[];
}
export function fetchTasks() {return request<{tasks: InspectionTask[]; plans?:TaskPlan[]; planError?:boolean}>("/api/local/tasks")}
export function updateTasks(input:unknown) {return post<{id:string}>("/api/local/tasks",input)}

export interface FileProposal {
  id: string;
  client: string;
  device: string;
  operation: "file_upload" | "file_delete" | "file_restore";
  target: string;
  expires: string;
}
export interface FileReview {
  status: "preview" | "completed" | "denied" | "failed" | "unknown";
  token?: string;
  before: string;
  after: string;
  existing: boolean;
  backupTime?: number;
}
export async function fileProposals() {
  const data = await request<{ proposals: FileProposal[] }>("/api/local/file-proposals");
  return data.proposals ?? [];
}
export function decideFileProposal(id: string, action: "preview" | "confirm" | "deny", token?: string) {
  return post<FileReview>("/api/local/file-proposals", {id, action, token});
}

export function maintainSSH(d: OnboardDevice, update: {password: string} | {nextAddress:string;nextPort:number}) {
  return post<{verified:boolean}>(`/api/local/devices/${encodeURIComponent(d.id)}/maintain-ssh`, {
    confirm:true,address:d.address,port:d.port,username:d.username,
    fingerprint:d.hostKeyFingerprint,publicKey:d.publicKey,...update,
  });
}

export function mergeDiscoveryLeads(keep:string,other:string) {
  return post<{merged:boolean}>(`/api/local/leads/${encodeURIComponent(keep)}/merge`,{other,confirm:true});
}

export interface OperationReview {
  id: string; device: string; client: string; operation: "start" | "stop" | "restart" | "terminate";
  target: string; status: string; expires: string; state?: string;
}
export async function operationReviews() {
 const result=await request<{items?:OperationReview[]}>("/api/local/operations");
 return result.items??[];
}
export function reviewOperation(id:string,action:string,confirm:string,reason:string){
 return post<{item:OperationReview;confirm?:string}>("/api/local/operations",{id,action,confirm,reason});
}

export interface PlatformReading {
  limited?: boolean;
  outcome: string;
  tools?: string[];
  cores?: number;
  memoryMiB?: number;
  uptime?: number;
  services?: { name: string; state: string }[];
  files?: { entries?: RemoteEntry[]; data?: string; limited?: boolean };
}
export type PlatformAction = "inspect" | "services" | "list" | "download";
export function platformRead(device: OnboardDevice, action: PlatformAction, dir = "", name = "") {
  const { id, address, port, username, osFamily, updatedAt, hostKeyFingerprint: fingerprint } = device;
  return post<PlatformReading>(`/api/local/devices/${encodeURIComponent(id)}/platform-read`, {
    action, address, port, username, osFamily, updatedAt, fingerprint,
    protocol: device.protocol || "ssh", dir, name,
  });
}


export function pairAndroid(guide: Wizard, pairingPort: number, code: string, signal: AbortSignal) {
  return request<{paired: boolean}>(`/api/local/devices/${encodeURIComponent(guide.deviceId)}/android-pair`, {
    method: "POST", redirect: "error", cache: "no-store", signal,
    body: JSON.stringify({ pairingPort, code, expectedFingerprint: guide.hostKeyFingerprint, confirm: true }),
  });
}
