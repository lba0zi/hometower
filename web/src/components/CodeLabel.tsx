import { useT } from "../i18n";
import type { MessageKey, Translate } from "../i18n";

// A new wire value must never inherit an unrelated label (e.g. a result called "approved").
const labels = {
  action: {
    resource_history:"ins.history", network_status:"ins.net",alerts_list:"ins.alerts",services_list:"ins.services",
    file_upload:"sftp.upload",file_delete:"sftp.delete",file_restore:"sftp.restore",directory_list:"m3.directory",device_hardware:"hw.title",processes_list:"mon.proc",system_logs:"mon.logs",
    plan_schedule:"plans.create", plan_skip:"batch.skip", plan_pause:"plans.pause", plan_resume:"plans.resume", plan_remove:"files.delete", snapshot_download:"files.download",
    task_create:"jobs.run",task_status:"jobs.history",
    task_finish:"jobs.history",task_submit:"jobs.run", task_cancel:"batch.stop", approval_status:"team.status", device_capabilities:"ld.verify", command_list:"code.command_run",
    grant_batch:"team.batch", request_access:"team.requests", access_status:"team.status", access_approve:"appr.approve",access_deny:"appr.deny",
    ssh_terminal: "pty.title",
    sftp_prune:"sftp.prune", sftp_copy:"common.copy", sftp_move:"sftp.move", sftp_archive:"m3.archiveZip", sftp_snapshot:"vault.preview",
    sftp_edit:"sftp.edit", sftp_open:"sftp.openText", sftp_delete:"sftp.delete", sftp_overwrite:"sftp.overwrite", sftp_versions:"sftp.versions", sftp_restore:"sftp.restore",
    sftp_list: "sftp.open", sftp_download: "code.file_download", sftp_upload: "sftp.upload", sftp_mkdir: "sftp.mkdir", sftp_rename: "sftp.rename", sftp_preview: "sftp.review",
    service_inventory:"hw.title", alerts_save:"alarm.rules", alerts_ack:"alarm.ack", alerts_clear:"alarm.clear", alerts_mute:"m2.mute", alerts_unmute:"m2.unmute", alerts_transition:"alarm.title",
    service_logs: "mon.logs", service_processes: "mon.proc", service_terminate: "mon.end", service_process_preview: "mon.review",
    service_list: "svc.list", service_status: "svc.status", service_preview: "svc.preview",
    service_start: "svc.start", service_stop: "svc.stop", service_restart: "svc.restart",
    service_control:"ops.service", process_terminate:"ops.process", operation_review:"ops.title",
    service_health: "code.service_health",
    system_health: "code.system_health",
    inspection_settings: "inspect.title",
    disk_usage: "code.disk_usage",
    devices_list: "code.devices_list",
    device_profile: "code.device_profile",
    file_read: "code.file_read",
    file_download: "code.file_download",
    config_update: "code.config_update",
    command_run: "code.command_run",
    config_restore: "code.config_restore",
    change_status: "code.change_status",
    discovered_devices: "code.discovered_devices",
    request_onboarding: "code.request_onboarding",
    client_revoke: "code.client_revoke",
    approval_decide: "code.approval_decide",
    approval_request: "code.approval_request",
    approval_cancel: "code.approval_cancel",
    device_policy_set: "code.device_policy_set",
    lead_correct: "code.lead_correct",
    device_cleanup_review: "code.device_cleanup_review",
    connection_check: "ld.verify",
    onboarding_guide: "ld.guide",
    device_add: "ld.stage.register",
    device_address_change: "ld.editAddress",
    device_cleanup_manual: "ld.declareRemoval",
    device_key_install: "ld.stage.install",
    device_key_rotation: "m1.rotate",
    ssh_identity_use: "m1.identity",
    root_credential_use: "root.reuse",
    root_credential_save: "root.remember",
    root_credential_forget: "root.forget",
    ssh_profile_use: "ssh.profile",
    device_platform: "ssh.correct",
    device_metadata: "detail.save",
    device_pause: "detail.pause",
    device_probe: "ld.probe",
    device_remove: "detail.remove",
    device_resume: "detail.resume",
    device_revoke: "ld.revoke",
    device_revoke_cleanup: "ld.retryCleanup",
    device_unsupported: "ld.markUnsupported",
    host_key_confirm: "ld.confirm",
    lead_adopt: "disc.adopt",
    onboarding_proposal_cancel: "code.approval_cancel",
    onboarding_proposal_approve: "prop.approve",
    onboarding_proposal_reject: "prop.reject",
    onboarding_proposal_expire: "prop.expired",
    client_capabilities: "vault.capabilities",
    client_create: "vault.create",
    client_pause: "vault.pause",
    client_resume: "vault.resume",
    device_policy_change: "code.device_policy_set",
    emergency_stop: "stop.engage",
    emergency_stop_reset: "stop.release",
    file_register: "files.register",
    file_unregister: "files.delete",
    grant_revoke: "detail.authorization.revoke",
    grant_set: "grant.save",
    device_verify: "ld.verify",
    device_reconnect: "ld.reconnect",
    unknown_tool: "code.unknown_tool",
  },
  decision: {
    pending: "appr.decision.pending",
    approved: "appr.decision.approved",
    denied: "appr.decision.denied",
    canceled: "appr.decision.canceled",
    auto_allowed: "code.auto_allowed",
    approval_pending: "appr.decision.pending",
    blocked: "audit.filter.blocked",
    failed: "audit.filter.failed",
    interrupted: "code.interrupted",
  },
  result: {
    ok: "code.ok",
    status_unknown: "code.status_unknown",
    error: "code.error",
    not_found: "code.not_found",
    invalid_args: "code.invalid_args",
    unknown_tool: "code.unknown_tool",
    denied_unknown_client: "code.denied_unknown_client",
    denied_not_authorized: "code.denied_not_authorized",
    denied_grant_revoked: "code.denied_grant_revoked",
    denied_device_unknown: "code.denied_device_unknown",
    denied_device_not_managed: "code.denied_device_not_managed",
    denied_device_offline: "code.denied_device_offline",
    denied_approval_replayed: "code.denied_approval_replayed",
    denied_client_revoked: "code.denied_client_revoked",
    denied_service_not_allowed: "code.denied_service_not_allowed",
    denied_mount_not_allowed: "code.denied_mount_not_allowed",
    denied_policy_changed: "code.denied_policy_changed",
    denied_scope: "code.denied_scope",
    denied_file_not_allowed: "code.denied_file_not_allowed",
    denied_health_unsupported: "code.denied_health_unsupported",
    platform_mismatch: "ssh.mismatch",
    denied_file_unsupported: "code.denied_file_unsupported",
    file_too_large: "code.file_too_large",
    file_invalid_content: "code.file_invalid_content",
    file_not_found: "code.file_not_found",
    denied_symlink: "code.denied_symlink",
    denied_change_not_allowed: "code.denied_change_not_allowed",
    write_backup_failed: "code.write_backup_failed",
    write_failed: "code.write_failed",
    write_verification_failed: "code.write_verification_failed",
    change_not_found: "code.change_not_found",
    blocked_emergency_stop: "code.blocked_emergency_stop",
    audit_unavailable: "code.audit_unavailable",
    denied_host_key_mismatch: "code.denied_host_key_mismatch",
    denied_approval_expired: "code.denied_approval_expired",
    router_key_unconfirmed: "router.keyError",
    ssh_key_rejected: "code.ssh_key_rejected",
    ssh_password_rejected: "code.ssh_password_rejected",
    ssh_password_unavailable: "code.ssh_password_unavailable",
    account_permission_insufficient: "code.account_permission_insufficient",
    probe_command_failed: "code.probe_command_failed",
    ssh_unreachable: "code.ssh_unreachable",
    connection_timeout: "code.connection_timeout",
    approval_pending: "appr.decision.pending",
    denied_emergency_stop: "code.blocked_emergency_stop",
    denied_approval_denied: "appr.decision.denied",
    denied_keyring: "topo.gate.keyring",
    denied_device_paused: "detail.paused",
    denied_client_paused: "vault.paused",
    denied_invalid_argument: "code.invalid_args",
    change_conflict: "code.conflict",
    change_invalid_content: "code.file_invalid_content",
    keyring_locked: "detail.credential.keyring_locked",
    keyring_unavailable: "detail.credential.keyring_unavailable",
    emergency_stop: "code.blocked_emergency_stop",
    device_paused: "detail.paused",
    credential_missing: "detail.credential.missing",
    host_key_mismatch: "code.denied_host_key_mismatch",
  },
  change: {
    pending_approval: "appr.decision.pending",
    approved: "appr.decision.approved",
    denied: "appr.decision.denied",
    canceled: "appr.decision.canceled",
    expired: "prop.expired",
    applying: "code.applying",
    applied: "code.applied",
    conflict: "code.conflict",
    failed: "audit.filter.failed",
    status_unknown: "code.status_unknown",
  },
  service: {
    active: "code.active",
    running: "code.active",
    inactive: "code.inactive",
    dead: "code.inactive",
    stopped: "code.inactive",
    failed: "audit.filter.failed",
    unknown: "common.unknown",
  },
  check: {
    client_identity: "code.client_identity",
    loopback_console: "code.loopback_console",
    audit_writable: "code.audit_writable",
    emergency_stop_released: "code.emergency_stop_released",
    policy_version: "stat.policy.title",
    secure_keyring: "stat.keyring.title",
  },
  adoption: {
    pending_verify: "dev.adoption.pending_verify",
    pairable: "dev.adoption.pairable",
    managed: "dev.adoption.managed",
    revoked: "dev.adoption.revoked",
    unsupported: "dev.adoption.unsupported",
  },
  credential: {
    stored: "detail.credential.stored",
    missing: "detail.credential.missing",
    revoked: "detail.credential.revoked",
    keyring_locked: "detail.credential.keyring_locked",
    keyring_unavailable: "detail.credential.keyring_unavailable",
    none: "detail.credential.none",
  },
  cleanup: {
    remote_verified: "code.remote_verified",
    operator_declared: "code.operator_declared",
  },
  authorization: {
    authorized: "detail.authorization.authorized",
    none: "detail.authorization.none",
  },
} satisfies Record<string, Record<string, MessageKey>>;
type Kind = keyof typeof labels;

export function labelFor(t: Translate, kind: Kind, raw?: string) {
  if (!raw) return t("common.unknown");
  const group: Record<string, MessageKey> = labels[kind];
  const key = Object.hasOwn(group, raw) ? group[raw] : undefined;
  return key ? t(key) : raw;
}

// Approval and grant scopes must expose the exact operation alongside the label.
export function CodeLabel({ kind = "action", raw }: { kind?: Kind; raw?: string }) {
  const t = useT();
  const label = labelFor(t, kind, raw);
  return (
    <span className="code-label">
      <bdi>{label}</bdi>
      {raw && label !== raw && <code dir="ltr">{raw}</code>}
    </span>
  );
}

export function Identifiers({ values }: { values: (string | undefined)[] }) {
  const t = useT();
  return (
    <details className="identifiers">
      <summary>{t("ui.codes")}</summary>
      {values.map(
        (value, i) =>
          value && (
            <code dir="ltr" key={i}>
              {value}
            </code>
          ),
      )}
    </details>
  );
}
