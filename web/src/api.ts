import type {
  Action,
  ActionResult,
  AgentClient,
  AgentGrant,
  Approval,
  AuditEvent,
  CreateClientResponse,
  Device,
  DevicePolicy,
  DeviceProtocol,
  DiscoveryLead,
  Grant,
  LocalStatus,
  OnboardDevice,
  OSFamily,
  ProbeResult,
  RevokeResult,
  Session,
  Status,
  VerifyResult,
  Wizard,
} from "./types";

const CSRF_HEADER = "X-HomeTower-CSRF";

let csrfToken = "";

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

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers ?? {});
  if (init?.body !== undefined) {
    headers.set("Content-Type", "application/json");
  }
  if (csrfToken !== "") {
    headers.set(CSRF_HEADER, csrfToken);
  }
  const response = await fetch(path, { ...init, headers });
  let payload: Record<string, unknown> = {};
  try {
    payload = (await response.json()) as Record<string, unknown>;
  } catch {
    // Keep an empty payload when the body is not JSON.
  }
  if (!response.ok) {
    const message = typeof payload.error === "string" ? payload.error : response.statusText;
    throw new ApiError(message, payload);
  }
  return payload as T;
}

export async function loadSession(): Promise<Session> {
  const payload = await request<Session>("/api/session");
  csrfToken = payload.csrfToken;
  return payload;
}

export function fetchStatus(): Promise<Status> {
  return request<Status>("/api/status");
}

export async function fetchDevices(): Promise<Device[]> {
  const payload = await request<{ devices: Device[] }>("/api/devices");
  return payload.devices ?? [];
}

export async function fetchApprovals(): Promise<Approval[]> {
  const payload = await request<{ approvals: Approval[] }>("/api/approvals");
  return payload.approvals ?? [];
}

export async function fetchAudit(): Promise<AuditEvent[]> {
  const payload = await request<{ events: AuditEvent[] }>("/api/audit");
  return payload.events ?? [];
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
  return payload.grant;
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

export function fetchLocalStatus(): Promise<LocalStatus> {
  return request<LocalStatus>("/api/status");
}

export async function fetchLocalDevices(): Promise<OnboardDevice[]> {
  const payload = await request<{ devices: OnboardDevice[] }>("/api/local/devices");
  return payload.devices ?? [];
}

export async function fetchLocalLeads(): Promise<DiscoveryLead[]> {
  const payload = await request<{ leads: DiscoveryLead[] }>("/api/local/leads");
  return payload.leads ?? [];
}

export async function fetchLocalAudit(): Promise<AuditEvent[]> {
  const payload = await request<{ events: AuditEvent[] }>("/api/local/audit");
  return payload.events ?? [];
}

export async function addLocalDevice(
  alias: string,
  address: string,
  port: number,
  username: string,
  osFamily: OSFamily,
  protocol: DeviceProtocol = osFamily === "android" ? "adb-tls" : "ssh",
): Promise<OnboardDevice> {
  const payload = await post<{ device: OnboardDevice }>("/api/local/devices", {
    alias,
    address,
    port,
    username,
    osFamily,
    protocol,
  });
  return payload.device;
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
  return payload.device;
}

export async function markLocalUnsupported(
  id: string,
  reason: string,
): Promise<OnboardDevice> {
  const payload = await post<{ device: OnboardDevice }>(
    `/api/local/devices/${encodeURIComponent(id)}/unsupported`,
    { reason },
  );
  return payload.device;
}

export async function probeLocalDevice(id: string): Promise<ProbeResult> {
  const payload = await post<{ probe: ProbeResult }>(
    `/api/local/devices/${encodeURIComponent(id)}/probe`,
    {},
  );
  return payload.probe;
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
  return payload.wizard;
}

export async function fetchWizard(id: string): Promise<Wizard> {
  const payload = await request<{ wizard: Wizard }>(
    `/api/local/devices/${encodeURIComponent(id)}/wizard`,
  );
  return payload.wizard;
}

export async function verifyLocalDevice(id: string): Promise<VerifyResult> {
  const payload = await post<{ result: VerifyResult }>(
    `/api/local/devices/${encodeURIComponent(id)}/verify`,
    {},
  );
  return payload.result;
}

export async function reconnectLocalDevice(id: string): Promise<VerifyResult> {
  const payload = await post<{ result: VerifyResult }>(
    `/api/local/devices/${encodeURIComponent(id)}/reconnect`,
    {},
  );
  return payload.result;
}

export async function revokeLocalDevice(id: string): Promise<RevokeResult> {
  const payload = await post<{ result: RevokeResult }>(
    `/api/local/devices/${encodeURIComponent(id)}/revoke`,
    {},
  );
  return payload.result;
}

export async function retryLocalCleanup(id: string): Promise<RevokeResult> {
  const payload = await post<{ result: RevokeResult }>(
    `/api/local/devices/${encodeURIComponent(id)}/cleanup/retry`,
    {},
  );
  return payload.result;
}

export async function confirmLocalCleanup(
  id: string,
  note: string,
): Promise<RevokeResult> {
  const payload = await post<{ result: RevokeResult }>(
    `/api/local/devices/${encodeURIComponent(id)}/cleanup/confirm`,
    { note },
  );
  return payload.result;
}

export async function setLocalDiscovery(enabled: boolean): Promise<boolean> {
  const payload = await post<{ enabled: boolean }>("/api/local/discovery", { enabled });
  return payload.enabled;
}

export async function scanLocalLeads(): Promise<DiscoveryLead[]> {
  const payload = await post<{ leads: DiscoveryLead[] }>("/api/local/leads/scan", {});
  return payload.leads ?? [];
}

export async function ignoreLead(id: string): Promise<DiscoveryLead> {
  const payload = await post<{ lead: DiscoveryLead }>(
    `/api/local/leads/${encodeURIComponent(id)}/ignore`,
    {},
  );
  return payload.lead;
}

export async function markLeadUnsupported(
  id: string,
  reason: string,
): Promise<DiscoveryLead> {
  const payload = await post<{ lead: DiscoveryLead }>(
    `/api/local/leads/${encodeURIComponent(id)}/unsupported`,
    { reason },
  );
  return payload.lead;
}

/* ------------------------------------------------------------------ */
/* M2: agent clients, grants, preset whitelists and the emergency stop */
/* ------------------------------------------------------------------ */

export async function fetchLocalClients(): Promise<AgentClient[]> {
  const payload = await request<{ clients: AgentClient[] }>("/api/local/clients");
  return payload.clients ?? [];
}

export async function createLocalClient(displayName: string): Promise<CreateClientResponse> {
  return post<CreateClientResponse>("/api/local/clients", { displayName });
}

export async function revokeLocalClient(
  id: string,
): Promise<{ client: AgentClient; result: ActionResult }> {
  return post<{ client: AgentClient; result: ActionResult }>(
    `/api/local/clients/${encodeURIComponent(id)}/revoke`,
    {},
  );
}

export async function fetchLocalGrants(): Promise<AgentGrant[]> {
  const payload = await request<{ grants: AgentGrant[] }>("/api/local/grants");
  return payload.grants ?? [];
}

export async function setLocalGrant(
  clientId: string,
  deviceId: string,
  actions: Action[],
): Promise<{ grant: AgentGrant; result: ActionResult }> {
  return post<{ grant: AgentGrant; result: ActionResult }>("/api/local/grants", {
    clientId,
    deviceId,
    actions,
  });
}

export async function revokeLocalGrant(
  clientId: string,
  deviceId: string,
): Promise<{ grant: AgentGrant; result: ActionResult }> {
  return post<{ grant: AgentGrant; result: ActionResult }>("/api/local/grants/revoke", {
    clientId,
    deviceId,
  });
}

export async function fetchLocalDevicePolicies(): Promise<DevicePolicy[]> {
  const payload = await request<{ policies: DevicePolicy[] }>("/api/local/device-policies");
  return payload.policies ?? [];
}

export async function setLocalDevicePolicy(
  deviceId: string,
  allowedMounts: string[],
  allowedServices: string[],
): Promise<{ policy: DevicePolicy; result: ActionResult }> {
  return post<{ policy: DevicePolicy; result: ActionResult }>("/api/local/device-policies", {
    deviceId,
    allowedMounts,
    allowedServices,
  });
}

export async function fetchLocalApprovals(): Promise<Approval[]> {
  const payload = await request<{ approvals: Approval[] }>("/api/local/approvals");
  return payload.approvals ?? [];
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

export async function adoptLead(id: string, username: string): Promise<OnboardDevice> {
  const payload = await post<{ device: OnboardDevice }>(
    `/api/local/leads/${encodeURIComponent(id)}/adopt`,
    { username },
  );
  return payload.device;
}
