import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";
import { after, test } from "node:test";
import { act, createElement } from "react";
import { JSDOM } from "jsdom";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer } from "vite";

// Vite compiles the app's actual TypeScript and JSX without opening a port.
const vite = await createServer({
  server: { middlewareMode: true, hmr: false, watch: null },
  optimizeDeps: { noDiscovery: true, include: [] },
  appType: "custom",
});
after(() => vite.close());

const { clampPercent, formatBytes, formatStamp, level } = await vite.ssrLoadModule("/src/format.ts");
const { ensureCatalog, normalizeLang, translate } = await vite.ssrLoadModule("/src/i18n/index.ts");
const { default: PendingProposals } = await vite.ssrLoadModule("/src/components/PendingProposals.tsx");

test("capacity formatting and severity handle zero, bad data, and both thresholds", () => {
  assert.equal(formatBytes(0), "0 B");
  assert.equal(formatBytes(1536), "1.5 KiB");
  assert.equal(formatBytes(-1), "-");
  assert.equal(formatBytes(Infinity), "-");
  assert.equal(clampPercent(NaN), 0);
  assert.equal(clampPercent(-1), 0);
  assert.equal(clampPercent(101), 100);
  assert.deepEqual([74.9, 75, 89.9, 90].map(level), ["ok", "warn", "warn", "stop"]);
  assert.equal(formatStamp("0001-01-01T00:00:00Z"), "-");
  assert.equal(formatStamp("unparseable"), "unparseable");
});

test("locale normalization keeps Traditional Chinese and loads its catalog", async () => {
  assert.equal(normalizeLang(" zh_Hant_HK "), "zh-TW");
  assert.equal(normalizeLang("zh"), "zh-CN");
  assert.equal(normalizeLang("unknown"), null);
  await Promise.all([ensureCatalog("zh-TW"), ensureCatalog("zh-TW")]);
  const label = translate("zh-TW", "prop.pendingCount", { count: 7 });
  assert.match(label, /7/);
  assert.doesNotMatch(label, /[{}]/);
  assert.notEqual(label, translate("en", "prop.pendingCount", { count: 7 }));
});

const proposal = {
  id: "fixture-proposal",
  leadId: "fixture-lead",
  clientName: "Synthetic agent",
  deviceName: "<script>fixture</script>",
  suggestedAlias: "Fixture",
  suggestedUsername: "operator",
  expiresAt: "2099-01-01T00:00:00Z",
};

function render(proposals, busy = false) {
  return renderToStaticMarkup(createElement(PendingProposals, {
    proposals,
    leads: [{ id: "fixture-lead", address: "fixture.example", port: 2222 }],
    busy,
    onApprove: async () => assert.fail("approval requires an explicit click"),
    onReject: async () => assert.fail("rejection requires an explicit click"),
  }));
}

test("a pending proposal renders escaped input and an explicit approval control", () => {
  const html = render([proposal]);
  assert.match(html, /fixture[.]example:2222/);
  assert.match(html, /&lt;script&gt;fixture&lt;\/script&gt;/);
  assert.doesNotMatch(html, /<script>/);
  assert.match(html, /<button[^>]*btn-primary[^>]*>Approve and start setup<\/button>/);
  assert.doesNotMatch(html, /<button[^>]*disabled/);
  assert.equal(render([]), "");
});

test("approval is disabled for expired, busy, or username-less proposals", () => {
  for (const html of [
    render([{ ...proposal, expiresAt: "2000-01-01T00:00:00Z" }]),
    render([proposal], true),
    render([{ ...proposal, suggestedUsername: "  " }]),
  ]) {
    assert.match(html, /<button[^>]*btn-primary[^>]*disabled/);
  }
  assert.match(render([proposal], true), /<button[^>]*btn-danger[^>]*disabled/);
});

test("operator edits and clicks issue only the selected mutation, with one CSRF retry", async (t) => {
  const dom = new JSDOM("<main></main>", { url: "http://console.example" });
  const globals = {
    window: dom.window,
    document: dom.window.document,
    IS_REACT_ACT_ENVIRONMENT: true,
  };
  Object.assign(globalThis, globals);
  let root;
  t.after(async () => {
    if (root) await act(() => root.unmount());
    dom.window.close();
    for (const key of Object.keys(globals)) delete globalThis[key];
  });
  const { createRoot } = await import("react-dom/client");
  const { loadSession, approveLocalProposal, rejectLocalProposal } = await vite.ssrLoadModule("/src/api.ts");
  root = createRoot(document.querySelector("main"));

  const id = "fixture proposal/1";
  const path = "/api/local/proposals/fixture%20proposal%2F1";
  const calls = [];
  let sessions = 0;
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const token = init.headers.get("X-HomeTower-CSRF");
    calls.push([url, init.method ?? "GET", token, init.body ? JSON.parse(init.body) : null]);
    if (url === "/api/session") {
      sessions++;
      return Response.json({ mode: "local", csrfToken: `fixture-session-${sessions}` });
    }
    if (url === `${path}/approve` && token === "fixture-session-1") {
      return Response.json({ code: "csrf" }, { status: 403 });
    }
    if (url === `${path}/approve` || url === `${path}/reject`) {
      return Response.json({ proposal: { id }, device: {} });
    }
    assert.fail(`unexpected fetch to ${url}`);
  });

  await loadSession();
  let completion;
  await act(() => root.render(createElement(PendingProposals, {
    proposals: [{ ...proposal, id }],
    leads: [],
    busy: false,
    onApprove: (...args) => (completion = approveLocalProposal(...args)),
    onReject: (...args) => (completion = rejectLocalProposal(...args)),
  })));
  const [alias, username] = document.querySelectorAll("input");
  const [approve, reject] = document.querySelectorAll("button");
  const setValue = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value").set;
  async function edit(field, value) {
    await act(() => {
      setValue.call(field, value);
      field.dispatchEvent(new window.Event("input", { bubbles: true }));
    });
  }

  await edit(alias, "  Fixture alias  ");
  await edit(username, "   ");
  assert.equal(approve.disabled, true);
  approve.click();
  assert.equal(calls.length, 1);

  await edit(username, "  fixture-operator  ");
  assert.equal(approve.disabled, false);
  await act(async () => {
    approve.click();
    await completion;
  });
  await act(async () => {
    reject.click();
    await completion;
  });

  const body = { alias: "Fixture alias", username: "fixture-operator" };
  assert.deepEqual(calls, [
    ["/api/session", "GET", null, null],
    [`${path}/approve`, "POST", "fixture-session-1", body],
    ["/api/session", "GET", null, null],
    [`${path}/approve`, "POST", "fixture-session-2", body],
    [`${path}/reject`, "POST", "fixture-session-2", {}],
  ]);
});

test("discovery renders trusted name, group, evidence and persists a correction", async (t) => {
  const { default: Discovery } = await vite.ssrLoadModule("/src/components/Discovery.tsx");
  const lead = {
    id: "lead-fixture-1",
    alias: "Living Room Printer",
    deviceName: "Office Printer",
    hostname: "printer.example",
    address: "192.0.2.14",
    port: 0,
    serviceType: "_smb._tcp.local.",
    source: "mdns",
    vendor: "Brother",
    deviceKind: "network",
    osHint: "",
    services: ["SMB"],
    sources: ["mdns"],
    evidence: ["source:mdns", "vendor:Brother", "os:txt"],
    group: "Living Room",
    lastDiscoveredAt: "2026-12-22T10:00:00Z",
    discoveredAt: "2026-12-22T10:00:00Z",
    state: "pending",
  };
  const dom = new JSDOM("<main></main>", { url: "http://console.example" });
  const globals = {
    window: dom.window,
    document: dom.window.document,
    IS_REACT_ACT_ENVIRONMENT: true,
  };
  Object.assign(globalThis, globals);
  let root;
  t.after(async () => {
    if (root) await act(() => root.unmount());
    dom.window.close();
    for (const key of Object.keys(globals)) delete globalThis[key];
  });
  const { createRoot } = await import("react-dom/client");
  let resolveCorrection;
  const corrected = new Promise((resolve) => {
    resolveCorrection = resolve;
  });
  const noop = async () => {
    assert.fail("an unrelated action must not run");
  };
  root = createRoot(document.querySelector("main"));
  await act(() =>
    root.render(
      createElement(Discovery, {
        leads: [lead],
        discoveryEnabled: true,
        busy: false,
        onToggle: noop,
        onScan: noop,
        onIgnore: noop,
        onUnsupported: noop,
        onAdopt: noop,
        onCorrect: async (id, correction) => resolveCorrection({ id, correction }),
      }),
    ),
  );
  assert.match(document.body.textContent, /Living Room Printer/);
  assert.match(document.body.textContent, /source:mdns/);
  assert.match(document.body.textContent, /Living Room/);

  const correct = [...document.querySelectorAll("button")].find(
    (button) => button.textContent === "Correct details",
  );
  assert.ok(correct, "a correction button must be rendered");
  await act(() => correct.click());
  const inputs = document.querySelectorAll(".correction-panel input");
  const selects = document.querySelectorAll(".correction-panel select");
  assert.equal(inputs.length, 2);
  const setValue = Object.getOwnPropertyDescriptor(
    dom.window.HTMLInputElement.prototype,
    "value",
  ).set;
  await act(() => {
    setValue.call(inputs[0], "  Hallway Printer  ");
    inputs[0].dispatchEvent(new dom.window.Event("input", { bubbles: true }));
    setValue.call(inputs[1], "Hallway");
    inputs[1].dispatchEvent(new dom.window.Event("input", { bubbles: true }));
  });
  await act(() => {
    selects[1].value = "linux";
    selects[1].dispatchEvent(new dom.window.Event("change", { bubbles: true }));
  });
  const save = [...document.querySelectorAll("button")].find(
    (button) => button.textContent === "Save correction",
  );
  assert.ok(save, "a save correction button must be rendered");
  await act(async () => {
    save.click();
    await corrected;
  });
  const { id, correction } = await corrected;
  assert.equal(id, "lead-fixture-1");
  assert.deepEqual(correction, {
    alias: "Hallway Printer",
    group: "Hallway",
    kind: "network",
    osFamily: "linux",
  });
});

test("device detail shows credential warnings, pause state, grants and history", async () => {
  const { default: DeviceDetail } = await vite.ssrLoadModule("/src/components/DeviceDetail.tsx");
  const device = {
    id: "dev-fixture",
    code: "node-fixture",
    alias: "Studio Box",
    group: "Studio",
    address: "192.0.2.50",
    port: 22,
    username: "hometower",
    platform: "Linux 6.0",
    osFamily: "linux",
    protocol: "ssh",
    adoption: "managed",
    reachability: "online",
    paused: true,
    credentialStatus: "missing",
    hostKeyAlgorithm: "ssh-ed25519",
    hostKeyFingerprint: "SHA256:fixture",
    remoteCleanupPending: false,
    source: "manual",
    createdAt: "2026-12-22T00:00:00Z",
    updatedAt: "2026-12-22T00:00:00Z",
  };
  const detail = {
    device,
    wizard: {
      deviceId: "dev-fixture",
      code: "node-fixture",
      alias: "Studio Box",
      address: "192.0.2.50",
      port: 22,
      username: "hometower",
      osFamily: "linux",
      protocol: "ssh",
      hostKeyAlgorithm: "ssh-ed25519",
      hostKeyFingerprint: "SHA256:fixture",
      keyComment: "fixture",
      authorizedKeyLine: "",
      installCommand: "",
      verifySteps: [],
      removalCommand: "",
      removalMarkerHint: "",
      steps: [],
      entryModes: ["manual", "agent"],
      authorizationState: "authorized",
    },
    grants: [
      {
        clientId: "cli-fixture",
        deviceId: "dev-fixture",
        actions: ["device_profile"],
        revoked: false,
        policyVersion: "m2-local-1",
        updatedAt: "2026-12-22T00:00:00Z",
      },
    ],
    events: [
      {
        id: "aud-fixture",
        time: "2026-12-22T00:00:00Z",
        clientCode: "operator",
        deviceCode: "node-fixture",
        action: "device_pause",
        decision: "blocked",
        resultCode: "ok",
        policyVersion: "m2-local-1",
        durationMs: 0,
        note: "operator paused access",
      },
    ],
    authorizationState: "authorized",
    credentialStatus: "missing",
  };
  const noop = async () => {};
  const html = renderToStaticMarkup(
    createElement(DeviceDetail, {
      detail,
      clients: [{ id: "cli-fixture", code: "client-fixture", displayName: "Synthetic Agent", revoked: false }],
      busy: false,
      onClose: () => {},
      onWizard: noop,
      onUpdateMetadata: noop,
      onPause: noop,
      onResume: noop,
      onRetest: noop,
      onRevoke: noop,
      onRemove: noop,
      onRetryCleanup: noop,
      onDeclareRemoval: noop,
      onRevokeGrant: noop,
      onOpenVault: () => {},
    }),
  );
  assert.match(html, /Studio Box/);
  assert.match(html, /Studio/);
  assert.match(html, /Access paused/);
  assert.match(html, /Device key missing from secure keyring/);
  assert.match(html, /device_pause/);
  assert.match(html, /Synthetic Agent/);
  assert.doesNotMatch(html, /PRIVATE KEY/);
});

test("agent management previews instructions and registered file reads without exposing tokens", async (t) => {
  const { default: Vault } = await vite.ssrLoadModule("/src/components/Vault.tsx");
  const dom = new JSDOM("<main></main>", { url: "http://console.example" });
  const globals = {
    window: dom.window,
    document: dom.window.document,
    IS_REACT_ACT_ENVIRONMENT: true,
  };
  Object.assign(globalThis, globals);
  let root;
  t.after(async () => {
    if (root) await act(() => root.unmount());
    dom.window.close();
    for (const key of Object.keys(globals)) delete globalThis[key];
  });
  const { createRoot } = await import("react-dom/client");
  const noop = async () => {};
  let resolveInstructions;
  const instructionsCalled = new Promise((resolve) => {
    resolveInstructions = resolve;
  });
  let resolveRead;
  const readCalled = new Promise((resolve) => {
    resolveRead = resolve;
  });
  const client = {
    id: "cli-fixture",
    code: "client-fixture",
    displayName: "Synthetic Agent",
    revoked: false,
    paused: false,
    createdAt: "2026-12-22T00:00:00Z",
    allowDiscoveryRead: false,
    allowOnboardingRequest: false,
  };
  const device = {
    id: "dev-fixture",
    code: "node-fixture",
    alias: "Studio Box",
    address: "192.0.2.50",
    port: 22,
    username: "hometower",
    osFamily: "linux",
    protocol: "ssh",
    adoption: "managed",
    reachability: "online",
    remoteCleanupPending: false,
    source: "manual",
    createdAt: "2026-12-22T00:00:00Z",
    updatedAt: "2026-12-22T00:00:00Z",
  };
  const file = {
    fileRef: "file-0123456789ab",
    deviceId: "dev-fixture",
    label: "Display config",
    path: "/srv/example/hometower-pilot/config.json",allowChange:true,
    createdAt: "2026-12-22T00:00:00Z",
    updatedAt: "2026-12-22T00:00:00Z",
  };
  root = createRoot(document.querySelector("main"));
  await act(() =>
    root.render(
      createElement(Vault, {
        clients: [client],
        grants: [{clientId: client.id, deviceId: device.id, revoked: false, actions: ["device_profile"]}],
        policies: [],
        devices: [device, { ...device, id: "other", osFamily: "windows" }],
        files: [file],
        busy: false,
        created: null,
        onStored: () => {},
        onCreateClient: noop,
        onRevokeClient: noop,
        onPauseClient: noop,
        onResumeClient: noop,
        onUpdateCapabilities: noop,
        onSaveGrant: noop,
        onRevokeGrant: noop,
        onSavePolicy: noop,
        onRegisterFile: noop,
        onDeleteFile: noop,
        fileDownloadURL: (deviceId, ref) =>
          `/api/local/devices/${deviceId}/files/${ref}/download`,
        onFetchInstructions: async () => {
          const result = {
            clientCode: "client-fixture",
            displayName: "Synthetic Agent",
            clientState: "active",
            server: "http://127.0.0.1:8080",
            tokenFile: "/path/to/hometower-token",
            tokenNote: "Never put the token in the config.",
            command:
              "hometower-mcp --mode local --server http://127.0.0.1:8080 --token-file /path/to/hometower-token",
            config: {},
            configText:
              '{"mcpServers":{"hometower":{"command":"hometower-mcp","args":["--mode","local","--token-file","/path/to/hometower-token"]}}}',
            steps: ["Call connection_check."],
            selfCheckTool: "connection_check",
            endpoints: ["http://127.0.0.1:8080/api/agent/call"],
            notice: "No token here.",
            actions: ["connection_check"],
          };
          resolveInstructions(result);
          return result;
        },
        onSelfCheck: async () => ({
          ok: true,
          clientCode: "client-fixture",
          clientState: "active",
          policyVersion: "m2-local-1",
          visibleDevices: 1,
          checks: [{ name: "client_identity", ok: true, detail: "active" }],
        }),
        onFetchPreview: async () => ({
          clientCode: "client-fixture",
          clientState: "active",
          policyVersion: "m2-local-1",
          devices: [
            {
              deviceId: "dev-fixture",
              code: "node-fixture",
              alias: "node-fixture",
              label: "node-fixture",
              platform: "Linux",
              adoption: "managed",
              reachability: "online",
              actions: ["file_read"],
              operations: [
                {
                  action: "file_read",
                  approvalRequired: false,
                  available: true,
                },
              ],
              files: [{ fileRef: "file-0123456789ab", label: "Display config" }],
            },
          ],
        }),
        onReadFile: async () => {
          const result = {
            fileRef: "file-0123456789ab",
            label: "Display config",
            sha256: "0".repeat(64),
            sizeBytes: 8,
            encoding: "utf-8",
            content: "hello-ui",
          };
          resolveRead(result);
          return result;
        },
      }),
    ),
  );
  assert.match(document.body.textContent, /Registered files/);
  assert.match(document.body.textContent, /file-0123456789ab/);
  assert.match(document.body.textContent, /Display config/);

  const grant = document.querySelector("#grant");
  const [chooseClient, chooseDevice] = grant.querySelectorAll("select");
  const select = async (el, value) => act(() => {
    el.value = value;
    el.dispatchEvent(new window.Event("change", { bubbles: true }));
  });
  await select(chooseClient, client.id);
  await select(chooseDevice, device.id);
  const health = grant.querySelector('input[value="system_health"]');
  assert.equal(health.checked, false);
  assert.equal(health.disabled, false);
  await act(() => health.click());
  assert.equal(grant.querySelector('input[value="device_profile"]').checked, true);
  assert.equal(health.checked, true);
  await select(chooseDevice, "other");
  assert.equal(health.checked, false);
  assert.equal(health.disabled, true);

  const instructionButton = [...document.querySelectorAll("button")].find(
    (button) => button.textContent === "MCP instructions",
  );
  assert.ok(instructionButton);
  await act(async () => {
    instructionButton.click();
    await instructionsCalled;
  });
  assert.match(document.body.textContent, /--token-file/);
  assert.match(document.body.textContent, /connection_check/);

  const readButton = [...document.querySelectorAll("button")].find(
    (button) => button.textContent === "Read",
  );
  assert.ok(readButton);
  await act(async () => {
    readButton.click();
    await readCalled;
  });
  assert.match(document.body.textContent, /hello-ui/);
  assert.equal(document.querySelector(".change-panel textarea").value,"hello-ui");
  assert.match(document.body.textContent,/Preview changes/);
});

test("the overview exposes only real mode destinations and reports the queue", async () => {
  const { Navigation, Overview } = await vite.ssrLoadModule("/src/components/Workspace.tsx");
  for (const local of [true,false]) {
    const props = {tab:"devices",navigate:assert.fail,pending:3,local};
    const nav = JSDOM.fragment(renderToStaticMarkup(createElement(Navigation, props)));
    assert.equal(nav.querySelectorAll("button").length, local ? 9 : 5);
    assert.equal(Boolean(nav.querySelector('[data-tab="settings"]')),local);
    assert.equal(Boolean(nav.querySelector('[data-tab="tasks"]')),local);
    assert.equal(nav.querySelectorAll("[aria-current=page]").length, 1);
    assert.equal(nav.querySelector(".tab-count").textContent,"3");
    const stats = JSDOM.fragment(renderToStaticMarkup(createElement(Overview,{...props,total:7,online:4})));
    assert.deepEqual([...stats.querySelectorAll(".metrics strong")].map(e=>e.textContent), ["7","4","3"]);
  }
});

test("a host-key discrepancy and confirmation stay outside the device disclosure", async () => {
  const { default: Card } = await vite.ssrLoadModule("/src/components/LocalDeviceCard.tsx");
  const device = {id:"example",alias:"Synthetic host",osFamily:"linux",protocol:"ssh",adoption:"managed",
    hostKeyFingerprint:"old-value",observedFingerprint:"new-value",publicKey:"example-only"};
  const card = JSDOM.fragment(renderToStaticMarkup(createElement(Card,{
    device,busy:false,probe:{device,algorithm:"example",fingerprint:"probe-value"},verifyNote:null,actions:{},
  })));
  const deck=card.querySelector("details");
  assert.equal(deck.open,false);
  assert.match(deck.textContent,/example-only/);
  deck.remove();
  for(const fingerprint of ["old-value","new-value","probe-value"]) assert.ok(card.textContent.includes(fingerprint));
  assert.ok(card.querySelector(".fingerprint button"));
});

test("approval deadlines fail closed without disabling denial", async () => {
  const { default: Approvals } = await vite.ssrLoadModule("/src/components/ApprovalCards.tsx");
  for(const expiresAt of ["2000-01-01T00:00:00Z","invalid",new Date(Date.now()+60000).toISOString()]){
    const approvals=[{requestId:"example",decision:"pending",expiresAt,singleUse:true}];
    const view=JSDOM.fragment(renderToStaticMarkup(createElement(Approvals,{approvals,busy:false,onDecide:assert.fail})));
    assert.equal(view.querySelector(".btn-primary").disabled, !(Date.parse(expiresAt)>Date.now()));
    assert.equal(view.querySelector(".btn-danger").disabled,false);
  }
});

test("registered-file changes bind reads to both the device and the file", async () => {
  const { Changes } = await vite.ssrLoadModule("/src/components/Changes.tsx");
  const read={deviceId:"d1",fileRef:"same",content:"synthetic"};
  for(const deviceId of ["d1","d2"]){
    const files=[{deviceId,fileRef:read.fileRef,allowChange:true}];
    const panel=JSDOM.fragment(renderToStaticMarkup(createElement(Changes,{read,files})));
    assert.equal(Boolean(panel.querySelector("textarea")),deviceId==="d1");
  }
});
test("localized action, audit, and file labels keep exact wire values without interpreting unknown ones", async () => {
  const { labelFor, CodeLabel } = await vite.ssrLoadModule("/src/components/CodeLabel.tsx");
  const { SUPPORTED_LANGS, LangContext } = await vite.ssrLoadModule("/src/i18n/index.ts");
  const { default: Audit } = await vite.ssrLoadModule("/src/components/AuditTimeline.tsx");
  for (const { code } of SUPPORTED_LANGS) {
    await ensureCatalog(code);
    const t = (key) => translate(code, key);
    for (const [kind, value] of [
      ["change", "pending_approval"],
      ["decision", "auto_allowed"],
      ["action", "service_health"],
      ["result", "ok"],
      ["result", "denied_device_paused"],
    ]) {
      assert.notEqual(labelFor(t, kind, value), value);
    }
    for (const raw of ["constructor", "__proto__", "approved", "<i>new</i>"]) {
      assert.equal(labelFor(t, "result", raw), raw);
    }
  }
  const event = { id: "a", action: "service_health", decision: "auto_allowed", resultCode: "ok", durationMs: 1 };
  const view = JSDOM.fragment(
    renderToStaticMarkup(
      createElement(LangContext.Provider, { value: "zh-CN" }, createElement(Audit, { events: [event] })),
    ),
  );
  assert.equal(view.querySelector(".tl-action").textContent, translate("zh-CN", "code.service_health"));
  assert.deepEqual(
    [...view.querySelectorAll(".identifiers code")].map((node) => node.textContent),
    ["service_health", "auto_allowed", "ok"],
  );
  const future = JSDOM.fragment(renderToStaticMarkup(createElement(CodeLabel, { raw: "<i>new</i>" })));
  assert.equal(future.textContent, "<i>new</i>");
  assert.equal(future.querySelector("i"), null);
});

test("approved but unused requests remain readable and do not invite a second decision", async () => {
  const { default: Approvals, needsDecision } = await vite.ssrLoadModule("/src/components/ApprovalCards.tsx");
  const request = {
    requestId: "request-9",
    action: "service_health",
    decision: "approved",
    singleUse: true,
    normalizedArgs: '{"service":"archive-sync"}',
  };
  const approvals = [request, { ...request, requestId: "request-10", decision: "pending" }];
  assert.equal(approvals.filter(needsDecision).length, 1);
  const view = JSDOM.fragment(
    renderToStaticMarkup(createElement(Approvals, { approvals: [request], busy: false, onDecide: assert.fail })),
  );
  assert.equal(view.querySelectorAll("button").length, 0);
  assert.equal(view.querySelector(".code-label code").textContent, request.action);
  assert.equal(view.querySelector(".args").textContent, request.normalizedArgs);
  assert.ok(view.textContent.includes(translate("en", "appr.approvedWaiting")));
});

test("a viewed wizard step never grants access or verifies a connection", async () => {
  const { default: Guide } = await vite.ssrLoadModule("/src/components/TakeoverWizard.tsx");
  function render(authorizationState, connectionVerified, status) {
    const wizard = {
      currentStep: "connection_verified",
      authorizationState,
      connectionVerified,
      hostKeyFingerprint: "synthetic",
      steps: [
        { key: "connection_verified", status },
        { key: "authorization", status },
      ],
    };
    return JSDOM.fragment(renderToStaticMarkup(createElement(Guide, { wizard, onVerify: assert.fail })));
  }
  const granted = render("authorized", true, "pending");
  assert.equal(granted.querySelectorAll(".step.done").length, 2);
  assert.equal(granted.querySelector(".step[aria-pressed=true]").classList.contains("done"), true);
  assert.equal(granted.querySelector("[aria-current]"), null);
  assert.equal(granted.querySelector(".fold button").textContent, translate("en", "detail.retest"));
  for (const state of ["none", undefined, "awaiting_review"]) {
    const pending = render(state, false, "done");
    assert.equal(pending.querySelectorAll(".step.done").length, 0);
    assert.ok(pending.querySelector(".fold").textContent.includes(translate("en", "wiz.unverified")));
    assert.equal(pending.querySelector(".fold button").textContent, translate("en", "ld.verify"));
    assert.equal(pending.textContent.includes(translate("en", "detail.authorization.authorized")), false);
  }
  assert.equal(render("authorized", false, "blocked").querySelectorAll(".step.stop").length, 2);
});

test("the emergency control exposes only the applicable action", async () => {
  const { EmergencyCard } = await vite.ssrLoadModule("/src/components/HeroCards.tsx");
  for (const engaged of [true, false]) {
    const view = JSDOM.fragment(
      renderToStaticMarkup(
        createElement(EmergencyCard, { engaged, busy: false, onEngage: assert.fail, onRelease: assert.fail }),
      ),
    );
    assert.equal(view.querySelectorAll("button").length, 1);
    assert.equal(
      view.querySelector("button").textContent.trim(),
      translate("en", engaged ? "stop.release" : "stop.engage"),
    );
    assert.equal(
      view.querySelector(".stop-title").textContent,
      translate("en", engaged ? "stop.engaged" : "stop.released"),
    );
  }
});

test("the home dial and grid have one map entry and no second device directory", async () => {
  const { Fleet } = await vite.ssrLoadModule("/src/components/Fleet.tsx");
  const { Overview } = await vite.ssrLoadModule("/src/components/Workspace.tsx");
  const devices = ["a", "b"].map(id => ({
    id, alias: "phone " + id, adoption: "managed", reachability: "online", code: id, address: "example",
  }));
  for (const grid of [true, false]) {
    const props = { devices, kind: () => undefined, busy: false, selected: "a", choose: assert.fail, pins: ["b"],
      beacon: { motion: false, day: false, stopped: false, grid, setGrid: assert.fail, openMap: assert.fail } };
    const home = JSDOM.fragment(renderToStaticMarkup(createElement(Fleet, props)));
    assert.equal(home.querySelectorAll(".b-links").length, 1);
    assert.equal(home.querySelector(".b-list, .roster"), null);
    assert.equal(home.querySelector(".b-card[aria-pressed=true]").dataset.slot, "a");
    if (grid) assert.equal(home.querySelector(".b-card").dataset.slot, "b");
  }
  const props = { local: true, pending: 0, online: 1, total: 2, navigate: assert.fail, showBeacon: assert.fail };
  for (const mapOpen of [false, true]) {
    const view = JSDOM.fragment(renderToStaticMarkup(createElement(Overview, { ...props, mapOpen }, createElement("svg"))));
    assert.equal(view.querySelector(".map-switch, .segments"), null);
    assert.equal(!!view.querySelector(".chart"), mapOpen);
    assert.ok(view.querySelector(".beacon-return"));
  }
});

test("map search, grouping, issue filters, compact mode and pinning preserve device identity", async t => {
  const { default: Topology } = await vite.ssrLoadModule("/src/components/Topology.tsx");
  const { useDeviceView } = await vite.ssrLoadModule("/src/components/useDeviceView.ts");
  const dom = new JSDOM("<main></main>", { url: "http://console.example", pretendToBeVisual: true });
  Object.assign(globalThis, { window: dom.window, document: dom.window.document, IS_REACT_ACT_ENVIRONMENT: true });
  const { createRoot } = await import("react-dom/client");
  const main = document.querySelector("main");
  const root = createRoot(main);
  t.after(async () => {
    await act(() => root.unmount());
    dom.window.close();
    for (const key of ["window", "document", "IS_REACT_ACT_ENVIRONMENT"]) delete globalThis[key];
  });
  const requests = [];
  t.mock.method(globalThis, "fetch", async url => { requests.push(url); return Response.json({}); });
  const devices = Array.from({ length: 8 }, (_, i) => ({
    id: "d" + i, code: "HT" + i, alias: i < 2 ? "Twin" : "Extra", address: "host-" + i + ".example",
    group: i === 0 ? "Office" : "Lab", protocol: "ssh", osFamily: "linux", adoption: "managed",
    reachability: i === 0 ? "offline" : "online", paused: i === 3,
  }));
  devices[2].adoption = "pairable";
  devices[4].credentialStatus = "missing";
  devices[5].remoteCleanupPending = true;
  devices[6].inspectionCard = { mode: "balanced", lastError: "timeout" };
  devices[7].adoption = "pending_verify";
  const renderDevice = d => createElement("output", null, d.id);
  function MapView({ devices }) {
    const view = useDeviceView();
    return createElement(Topology, { devices, ...view.mapProps, clients: [], grants: [], events: [],
      navigate: assert.fail, pendingApprovals: 0, renderDevice });
  }
  const render = devices => act(() => root.render(createElement(MapView, { devices })));
  const nodes = () => [...main.querySelectorAll('[data-side="devices"] .cm-node')];
  const click = selector => act(() => main.querySelector(selector).click());
  const search = value => act(() => {
    const input = main.querySelector("input");
    Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value").set.call(input, value);
    input.dispatchEvent(new window.Event("input", { bubbles: true }));
  });
  await render(devices);
  assert.equal(main.querySelector(".cm").dataset.compact, "true");
  await click(".cm-compact");
  assert.equal(main.querySelector(".cm").dataset.compact, "false");
  await search("  TwIN ");
  assert.equal(nodes().length, 2);
  const enter = new window.KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true });
  main.querySelector("input").dispatchEvent(enter);
  assert.equal(enter.defaultPrevented, true);
  assert.equal(document.activeElement, nodes()[0]);
  assert.equal(main.querySelector("output"), null);
  await act(() => nodes()[1].click());
  await click(".cm-detail .pin");
  assert.match(nodes()[0].textContent, /★.*Twin/);
  assert.equal(main.querySelector("output").textContent, "d1");
  await search("host-0");
  assert.equal(nodes().length, 1);
  assert.equal(main.querySelector("output"), null);
  await search("oFFiCe");
  assert.equal(nodes().length, 1);
  await search("no-such-node");
  assert.equal(nodes().length, 0);
  assert.ok(main.querySelector(".cm-empty"));
  await click(".cm-clear");
  for (const [key, count] of [["pending", 2], ["offline", 1], ["online", 4], ["issues", 4], ["paused", 1], ["credential", 1], ["cleanup", 1], ["all", 8]]) {
    await click('[data-filter="' + key + '"]');
    assert.equal(nodes().length, count);
  }
  await act(() => {
    const group = main.querySelector(".cm-group");
    group.value = "Lab";
    group.dispatchEvent(new window.Event("change", { bubbles: true }));
  });
  assert.equal(nodes().length, 7);
  await click('[data-filter="offline"]');
  assert.equal(nodes().length, 0);
  await click(".cm-clear");
  await act(() => nodes()[0].click());
  assert.equal(main.querySelector("output").textContent, "d1");
  await render(devices.filter(d => d.id !== "d1"));
  assert.equal(main.querySelector("output"), null);
  await render(devices);
  assert.equal(main.querySelector("output"), null);
  assert.deepEqual(requests, []);
});

test("grant links only preselect matching IDs and never prepare an authorization change", async () => {
  const { default: Vault } = await vite.ssrLoadModule("/src/components/Vault.tsx");
  const clients = ["a", "b", "retired"].map(id => ({
    id, code: "agent-" + id, displayName: "Same", revoked: id === "retired", createdAt: "2026-10-10T08:00:00Z",
  }));
  const devices = ["a", "b"].map(id => ({ id, alias: "Same", code: "device-" + id, protocol: "ssh", osFamily: "linux" }));
  for (const [clientId, deviceId, wantClient, wantDevice] of [
    ["b", "a", "b", "a"], ["retired", "b", "", "b"], ["a", "missing", "a", ""], ["", "", "", ""],
  ]) {
    const block = JSDOM.fragment(renderToStaticMarkup(createElement(Vault, {
      clients, devices, initialGrant: { clientId, deviceId }, grants: [], files: [], policies: [],
      busy: false, created: null, onSaveGrant: assert.fail,
    }))).querySelector("#grant");
    const [client, device] = block.querySelectorAll("select");
    assert.equal(client.value, wantClient);
    assert.equal(device.value, wantDevice);
    assert.ok(block.querySelector(".read-editor button.btn-primary").disabled);
    assert.equal(block.querySelector(".read-editor input:checked"), null);
  }
});

test("the connection map matches IDs, filters grants, and never treats old readings as live traffic", async t => {
  const { default: Topology } = await vite.ssrLoadModule("/src/components/Topology.tsx");
  const dom = new JSDOM("<main></main>", { url: "http://console.example", pretendToBeVisual: true });
  Object.assign(globalThis, { window: dom.window, document: dom.window.document, IS_REACT_ACT_ENVIRONMENT: true });
  const { createRoot } = await import("react-dom/client");
  const main = document.querySelector("main");
  const root = createRoot(main);
  t.after(async () => {
    await act(() => root.unmount());
    dom.window.close();
    for (const key of ["window", "document", "IS_REACT_ACT_ENVIRONMENT"]) delete globalThis[key];
  });
  const calls = [], links = [];
  t.mock.method(globalThis, "fetch", (url, init) => new Promise(resolve => {
    calls.push({ url, method: init.method ?? "GET", signal: init.signal, resolve });
  }));
  const clients = Array.from({ length: 5 }, (_, i) => ({
    displayName: "Same", id: "c" + i, code: "client-" + i, revoked: i === 2, paused: i === 3,
  }));
  const devices = Array.from({ length: 8 }, (_, i) => ({
    id: "d" + i, code: "unit-" + i, alias: "Same", osFamily: "linux", protocol: "ssh",
    adoption: i === 6 ? "pending_verify" : "managed", paused: i === 5,
    reachability: i === 1 ? "offline" : "online", inspectionCard: { mode: "balanced", version: "rev" },
  }));
  const grant = (i, change = {}) => ({ clientId: "c0", deviceId: "d" + i, actions: ["device_profile"], ...change });
  const grants = [grant(0), grant(1), grant(2, { revoked: true }), grant(3, {
    accessRules: [{ action: "device_profile", mode: "timed", expiresAt: "2000-01-01T00:00:00Z" }],
  }), grant(4, { actions: ["service_health"], accessRules: [
    { action: "service_health", service: "old", mode: "permanent" },
    { action: "service_health", service: "new", mode: "deny" },
  ] }), grant(5), grant(6), grant(7, { clientId: "c1" }), grant(0, { clientId: "c2" }), grant(0, { clientId: "c3" })];
  const props = {
    clients, devices, grants, policies: [{ deviceId: "d4", allowedServices: ["new"] }],
    stale: false, checks: { phases: {}, run: assert.fail }, navigate: assert.fail, pendingApprovals: 3,
    onAccess: (...pair) => links.push(pair),
    events: [{ id: "e", deviceCode: devices[0].code, clientCode: clients[0].code,
      time: "2026-10-10T08:00:00Z", action: "system_health", resultCode: "ok", note: "private-note" }],
  };
  const { useDeviceView } = await vite.ssrLoadModule("/src/components/useDeviceView.ts");
  const { default: Card } = await vite.ssrLoadModule("/src/components/LocalDeviceCard.tsx");
  function MapView(options) {
    const view = useDeviceView();
    const renderDevice = device => createElement(Card, {
      device, stopped: options.emergencyStop, cardChecks: options.checks, actions: {}, busy: false,
      probe: null, verifyNote: null,
    });
    return createElement(Topology, { ...options, ...view.mapProps, renderDevice });
  }
  const render = extra => act(() => root.render(createElement(MapView, { ...props, ...extra })));
  const bank = side => [...main.querySelectorAll('[data-side="' + side + '"] .cm-node')];
  const dots = () => main.querySelectorAll(".cm-pulse").length;
  await render({});
  const agents = bank("agents"), units = bank("devices");
  assert.equal(agents.length, 5);
  assert.equal(units.length, 8);
  assert.equal(units[1].dataset.tone, "offline");
  assert.equal(units[5].dataset.tone, "paused");
  assert.equal(units[6].dataset.tone, "idle");
  assert.equal(agents[2].dataset.tone, "idle");
  assert.equal(agents[3].dataset.tone, "paused");
  assert.equal(dots(), 0);
  await act(() => agents[0].click());
  assert.deepEqual(units.map(u => u.dataset.dim), ["false", "false", "true", "true", "true", "true", "true", "true"]);
  await act(() => units[0].click());
  const historyURL = "/api/local/devices/d0/resources?range=1h";
  const history = calls.filter(c => c.url === historyURL);
  assert.equal(history.length, 1);
  const point = { at: 10000, last: 8, mean: 8, min: 8, max: 8, count: 1 };
  await act(() => history[0].resolve(Response.json({
    end: 11000, step: 60000, series: { cpu: [point], memory: [{ ...point, last: 42 }] },
  })));
  const scope = main.querySelector(".b-quick + .resource-scope");
  assert.equal(scope.querySelector(".rs-stats strong").textContent, "8 %");
  await act(() => scope.querySelector(".rs-metrics button:last-child").click());
  assert.equal(scope.querySelector(".rs-stats strong").textContent, "42 %");
  await act(() => scope.querySelector(".rs-zoom").click());
  assert.equal(scope.dataset.expanded, "true");
  await act(() => scope.dispatchEvent(new window.KeyboardEvent("keydown", { key: "Escape", bubbles: true })));
  assert.equal(scope.dataset.expanded, "false");
  assert.equal(main.querySelectorAll(".cm-event").length, 1);
  assert.equal(main.querySelectorAll(".cm-grant").length, 2); // retained paused grant, no revoked one
  assert.ok(!main.textContent.includes("private-note"));
  await act(() => main.querySelector(".cm-detail h4 button").click());
  assert.deepEqual(links, [["d0", "c0"]]);
  assert.equal(dots(), 0);
  await act(() => calls[0].resolve(Response.json({ operations: [
    { clientId: "c0", deviceId: "d0", action: "system_health" },
  ] })));
  assert.equal(dots(), 2);
  assert.equal(agents[0].dataset.busy, "true");
  assert.equal(agents[1].dataset.busy, "false");
  assert.equal(units[0].dataset.busy, "true");
  await render({ emergencyStop: true });
  assert.equal(dots(), 0);
  assert.ok(units.every(n => n.dataset.tone === "paused"));
  assert.equal(main.querySelector(".cm-detail .b-quick").disabled, true);
  assert.equal(main.querySelector(".resource-scope"), null);
  await render({ grants: [] });
  assert.ok(units.every(n => n.dataset.dim === "true"));
  assert.equal(main.querySelector(".cm-grant"), null);
  await act(() => main.querySelector(".cm-detail").dispatchEvent(new window.KeyboardEvent("keydown", { key: "Escape", bubbles: true })));
  assert.equal(main.querySelector(".cm-detail"), null);
  assert.equal(document.activeElement, units[0]);
  const last = calls.filter(c => c.url === "/api/local/activity").at(-1);
  Object.defineProperty(document, "hidden", { value: true });
  await act(() => document.dispatchEvent(new window.Event("visibilitychange")));
  assert.ok(last.signal.aborted);
  await act(() => last.resolve(Response.json({ operations: [{ deviceId: "d0", action: "system_health" }] })));
  assert.equal(dots(), 0);
  assert.ok(calls.every(c => ["/api/local/activity", historyURL].includes(c.url) && c.method === "GET"));
});

test("a demo connection map uses only its own grants and does not invent SSH links", async () => {
  const { default: Topology } = await vite.ssrLoadModule("/src/components/Topology.tsx");
  const markup = renderToStaticMarkup(createElement(Topology, {
    clients: [{ id: "agent", code: "agent", displayName: "Agent", revoked: false }],
    devices: [{ id: "unit", hostname: "Box", platform: "Android", adoption: "managed", reachability: "online" }],
    grants: [{ clientId: "agent", deviceId: "unit", actions: ["service_health"] }],
    events: [], pendingApprovals: 0, navigate: assert.fail, pins: [], deviceId: "",
  }));
  const fragment = JSDOM.fragment(markup);
  assert.equal(fragment.querySelector('[data-side="agents"] .cm-node').dataset.tone, "managed");
  assert.equal(fragment.querySelector('[data-side="devices"] .cm-type').textContent, "Android");
  assert.equal(fragment.querySelector(".cm-pulse"), null);
  assert.equal(fragment.querySelector(".cm-group"), null);
});

test("chart takes the short arc across north and keeps positions inside the viewport", async () => {
  const { wrap, turn, nearest, position, slots } = await vite.ssrLoadModule("/src/beacon/optics.ts");
  assert.equal(turn(315, 45), 90);
  assert.equal(turn(45, 315), -90);
  assert.equal(wrap(-1, 6), 5);
  for (const [i, angle] of slots.entries()) {
    assert.equal(nearest(angle + 721, slots), i);
    for (const [w, h] of [[320, 400], [768, 860], [1440, 716]]) {
      const [x, y] = position(angle, w, h);
      assert.ok(x > 0 && x < w && y > 0 && y < h);
    }
  }
});

test("the chart selects by id, bounds each sector, and never starts scanning under emergency stop", async () => {
  const { Fleet } = await vite.ssrLoadModule("/src/components/Fleet.tsx");
  const devices = Array.from({ length: 13 }, (_, i) => ({
    id: String(i), code: "device-" + i, alias: "<b>alias</b>", address: "fixture.example",
    reachability: "online", adoption: "managed", platform:"linux",
  }));
  const props = {
    devices,
    kind: d => d.platform, busy: false, selected: "8", choose: assert.fail, pins: [],
    beacon: { day:false, motion:true, stopped:true, discover:assert.fail, scan:assert.fail, openMap:assert.fail, grid:false, setGrid:assert.fail },
  };
  const draw = overrides => JSDOM.fragment(renderToStaticMarkup(createElement(Fleet, {...props, ...overrides})));
  const view = draw({});
  assert.equal(view.querySelectorAll(".b-marker").length, 6);
  assert.ok(view.querySelector(".b-scan").disabled);
  assert.equal(view.querySelector(".b-card[aria-pressed=true]").dataset.slot, "8");
  assert.equal(view.querySelector(".b-marker strong").textContent, "<b>alias</b>");
  const last = draw({selected:"12", beacon:{...props.beacon, discover:undefined}});
  assert.equal(last.querySelectorAll(".b-marker").length, 1);
  assert.equal(last.querySelector(".b-scan"), null);
  const empty=draw({devices:[],empty:"No match"});
  assert.equal(empty.querySelector(".empty").textContent,"No match");
  assert.equal(empty.querySelector("canvas"),null);
});

test("the console, manual, poster and icons share the same self-contained masters", async () => {
  const { default: Mark, StationID } = await vite.ssrLoadModule("/src/components/BrandMark.tsx");
  for (const [file, component, options] of [
    ["../docs/assets/hometower-lockup-dark.svg", StationID, {}],
    ["../docs/assets/hometower-lockup-light.svg", StationID, { light: true }],
    ["../docs/assets/hometower-mark.svg", StationID, { mark: true }],
    ["../docs/assets/hometower-1984.svg", StationID, { poster: true }],
    ["../docs/assets/hometower-favicon.svg", Mark, { icon: true }],
    ["public/favicon.svg", Mark, { icon: true }],
  ]) {
    const asset = await readFile(new URL("../" + file, import.meta.url), "utf8");
    assert.equal(asset, renderToStaticMarkup(createElement(component, options)) + "\n", file);
    const doc = new JSDOM(asset, { contentType: "image/svg+xml" }).window.document;
    assert.equal(doc.querySelector("script, image, foreignObject, a"), null);
    const ids = Array.from(doc.querySelectorAll("[id]"), (n) => n.id);
    assert.equal(new Set(ids).size, ids.length);
    for (const link of doc.querySelectorAll("[href]")) {
      assert.ok(link.getAttribute("href").startsWith("#"));
      assert.ok(doc.getElementById(link.getAttribute("href").slice(1)));
    }
    for (const [, target] of asset.matchAll(/url\(#([\w-]+)\)/g)) assert.ok(doc.getElementById(target));
    if (!options.icon && !options.mark)
      assert.equal(doc.querySelector("text").textContent, "HOME NETWORK SYSTEMS");
    if (options.poster) assert.equal(doc.documentElement.getAttribute("viewBox"), "0 0 800 1000");
  }
});

test("every frame keeps longitudes on both halves and a complete signal orbit", async () => {
  const { meridian, meridians } = await vite.ssrLoadModule("/src/components/BrandMark.tsx");
  const { satellite } = await vite.ssrLoadModule("/src/beacon/optics.ts");
  for (let a = -360; a <= 360; a += 3) {
    const phase = (a * Math.PI) / 180;
    const lines = meridians.map((i) => meridian(i, phase));
    assert.ok(lines.every((d) => /^M0 -96 A[\d.]+ 96 0 0 [01] 0 96$/.test(d)));
    const east = lines.filter((d) => d.endsWith(" 1 0 96")).length;
    assert.ok(Math.abs(east - lines.length / 2) <= 1);
    const [x, y] = satellite(phase).slice(10, -1).split(" ").map(Number);
    assert.ok(Math.abs((x / 155) ** 2 + (y / 36) ** 2 - 1) < 0.001);
  }
});

test("mobile stations have two columns, clear the ident, and preserve clockwise order", async () => {
  const { slots, position } = await vite.ssrLoadModule("/src/beacon/optics.ts");
  const coords = slots.map((angle) => position(angle, 320, 352));
  assert.equal(new Set(coords.map(([x, y]) => x.toFixed() + "/" + y.toFixed())).size, 6);
  assert.ok(coords.every(([, y]) => y - 17 > 352 * 0.59 && y + 17 < 352));
  assert.ok(coords[0][0] < 160 && coords[1][0] > 160);
  for (const [a, b] of [
    [0, 5],
    [5, 4],
    [1, 2],
    [2, 3],
  ])
    assert.ok(coords[b][1] - coords[a][1] > 34);
});

test("the empty device view offers discovery without triggering a scan", async () => {
  const { Fleet } = await vite.ssrLoadModule("/src/components/Fleet.tsx");
  const props = {
    devices: [],
    pins: [],
    empty: "No devices",
    beacon: {
      day: false,
      motion: false,
      stopped: false,
      discover: assert.fail,
      scan: assert.fail,
      openMap: assert.fail, grid: false, setGrid: assert.fail,
    },
  };
  const view = JSDOM.fragment(renderToStaticMarkup(createElement(Fleet, props)));
  assert.ok(view.querySelector(".first-use .ht-station"));
  assert.equal(view.querySelector(".empty").textContent, props.empty);
  assert.equal(view.querySelectorAll(".first-use button").length, 1);
  assert.equal(view.querySelector(".b-marker, .b-scan, .b-steer"), null);
});

test("the small graphic plates distinguish device types without guessing from a label", async () => {
  const { Hardware } = await vite.ssrLoadModule("/src/components/Hardware.tsx");
  const draw = (kind) => renderToStaticMarkup(createElement(Hardware, { kind, online: true }));
  const types = ["nas", "computer", "laptop", "tv", "phone", "network", "unknown"];
  assert.equal(new Set(types.map(draw)).size, types.length);
  assert.equal(draw("nas"), draw("SERVER"));
  assert.equal(draw("nas-office"), draw("unknown"));
  assert.equal(draw(undefined), draw("unknown"));
});

test("broadcast art has a repeatable resting frame without timed effects", async () => {
  const { StationID, Wordmark, default: Mark } = await vite.ssrLoadModule("/src/components/BrandMark.tsx");
  const render = (component, props = {}) => renderToStaticMarkup(createElement(component, props));
  const frame = render(StationID);
  assert.equal(frame, render(StationID));
  const art = JSDOM.fragment(frame);
  assert.equal(art.querySelector("animate, animateMotion, animateTransform, set, script, style"), null);
  assert.ok(art.querySelector("feTurbulence[seed]"));
  assert.ok(art.querySelector("feGaussianBlur"));
  assert.ok(art.querySelector("pattern[patternUnits=userSpaceOnUse]"));
  assert.equal(art.querySelector("text").nextElementSibling, null);
  // No raster, grain or bloom on the reader-facing or small-size marks.
  for (const markup of [
    render(StationID, { light: true }),
    render(Wordmark),
    render(Mark),
    render(Mark, { icon: true }),
  ]) {
    assert.equal(JSDOM.fragment(markup).querySelector("filter, pattern"), null);
  }
});

test("manual longitude changes keep the signal, light trails and wordmark registered", async () => {
  const { StationID } = await vite.ssrLoadModule("/src/components/BrandMark.tsx");
  const frame = (phase) =>
    JSDOM.fragment(renderToStaticMarkup(createElement(StationID, { phase }))).firstElementChild;
  const start = frame(0),
    turned = frame(0.17);
  assert.notEqual(start.outerHTML, turned.outerHTML);
  for (const svg of [start, turned]) {
    for (const path of svg.querySelectorAll(".ht-meridian")) path.removeAttribute("d");
  }
  assert.equal(start.outerHTML, turned.outerHTML);
});

test("the live orbit carries its wake, follows device changes and respects motion controls", async (t) => {
  const { StationID } = await vite.ssrLoadModule("/src/components/BrandMark.tsx");
  const { connectTransmission } = await vite.ssrLoadModule("/src/beacon/transmission.ts");
  const { satellite, SIGNAL_HOME } = await vite.ssrLoadModule("/src/beacon/optics.ts");
  const dom = new JSDOM(
    "<main>" + renderToStaticMarkup(createElement(StationID, { live: true })) + "<output></output></main>",
    { pretendToBeVisual: true },
  );
  const win = dom.window;
  const doc = win.document;
  const main = doc.querySelector("main");
  const calm = new win.EventTarget();
  calm.matches = false;
  win.matchMedia = () => calm;
  Object.defineProperty(win.navigator, "hardwareConcurrency", { value: 8 });
  let intersect;
  win.IntersectionObserver = class {
    constructor(fn) {
      intersect = fn;
    }
    observe() {}
    disconnect() {}
  };
  let pending;
  win.requestAnimationFrame = (callback) => {
    assert.equal(pending, undefined, "a single animation clock per console");
    pending = callback;
    return 1;
  };
  win.cancelAnimationFrame = () => {
    pending = undefined;
  };
  const controller = connectTransmission(main);
  t.after(() => {
    controller.dispose();
    win.close();
  });
  let view = {
    selected: "a",
    bearing: 315,
    aimed: null,
    spin: 0,
    pure: false,
    grid: false,
    motion: true,
    stopped: false,
    scanning: false,
  };
  const update = (values) => {
    view = { ...view, ...values };
    controller.update(view);
  };
  const attr = (selector, name) => main.querySelector(selector).getAttribute(name);
  const head = () => attr(".ht-satellite", "transform");
  const globe = () => attr(".ht-meridian", "d");
  let clock = 0;
  function run(count) {
    const frames = [];
    for (let i = 0; i < count; i++) {
      const step = pending;
      pending = undefined;
      step((clock += 40));
      const position = head().slice(10, -1);
      assert.ok(attr(".ht-trail path", "d").endsWith(position));
      frames.push({
        position,
        x: Number(position.split(" ")[0]),
        text: main.querySelector("output").textContent,
      });
    }
    return frames;
  }
  update({});
  const base = globe();
  run(65);
  assert.notEqual(globe(), base);
  update({ selected: "b", bearing: 90 });
  const sweep = run(50);
  assert.ok(sweep.some((row) => row.x < -150) && sweep.some((row) => row.x > 150));
  assert.equal(sweep.at(-1).text, "090°");
  update({ scanning: true });
  assert.equal(new Set(run(15).map((row) => row.text)).size, 15);
  update({ scanning: false, stopped: true });
  assert.equal(pending, undefined);
  assert.equal(head(), satellite(SIGNAL_HOME));
  assert.equal(globe(), base);
  update({ stopped: false, motion: false });
  assert.equal(pending, undefined);
  update({ pure: true, spin: 0.19 });
  assert.notEqual(globe(), base, "manual rotation is available without autoplay");
  update({ motion: true, grid: true });
  assert.equal(pending, undefined);
  update({ grid: false });
  run(4);
  intersect([{ isIntersecting: false }]);
  assert.equal(pending, undefined);
  intersect([{ isIntersecting: true }]);
  run(4);
  calm.matches = true;
  calm.dispatchEvent(new win.Event("change"));
  assert.equal(pending, undefined);
  calm.matches = false;
  calm.dispatchEvent(new win.Event("change"));
  run(2);
  controller.dispose();
  doc.dispatchEvent(new win.Event("visibilitychange"));
  assert.equal(pending, undefined);
});

test("router hints never confer privileges or turn a web port into SSH", async () => {
  const { routerHint, suggestedSSHPort } = await vite.ssrLoadModule("/src/components/RouterGuide.tsx");
  assert.equal(routerHint(["iStoreOS.local"]), "openwrt");
  assert.equal(routerHint(["edge-OpenWrt"]), "openwrt");
  assert.equal(routerHint(["Cudy TR3000"]), "router");
  assert.equal(routerHint(["Office Printer"]), "");
  assert.equal(suggestedSSHPort({ serviceType: "_https._tcp", port: 443 }), "22");
  assert.equal(suggestedSSHPort({ serviceType: "_ssh._tcp", port: 2222 }), "2222");
});

test("only the chosen lead adopts the explicit OpenWrt profile and edited SSH port", async (t) => {
  const { default: Discovery } = await vite.ssrLoadModule("/src/components/Discovery.tsx");
  const dom = new JSDOM("<main></main>", { url: "http://console.example" });
  const globals = { window: dom.window, document: dom.window.document, IS_REACT_ACT_ENVIRONMENT: true };
  Object.assign(globalThis, globals);
  const { createRoot } = await import("react-dom/client");
  const root = createRoot(document.querySelector("main"));
  t.after(async () => {
    await act(() => root.unmount());
    dom.window.close();
    for (const key of Object.keys(globals)) delete globalThis[key];
  });
  const actions = [];
  const lead = { id: "l1", deviceName: "iStoreOS", address: "router.example", hostname: "gw.example",
    serviceType: "_http._tcp.local.", port: 80, state: "pending", source: "mdns", services: ["Router"] };
  await act(() => root.render(createElement(Discovery, {
    leads: [lead, { ...lead, id: "l2", deviceName: "Cudy TR3000", address: "other.example" }],
    busy: false, discoveryEnabled: true, onAdopt: async (...args) => actions.push(args),
    onToggle: assert.fail, onScan: assert.fail, onIgnore: assert.fail, onUnsupported: assert.fail,
  })));
  const cards = [...document.querySelectorAll(".discovery-card")];
  const card = cards.find((c) => c.querySelector(".device-name").textContent === "iStoreOS");
  const other = cards.find((c) => c !== card);
  assert.equal(card.querySelector(".discovery-user").value, "");
  const toggle = card.querySelector(".router-guide button");
  await act(() => toggle.click());
  assert.equal(actions.length, 0);
  assert.equal(card.querySelector(".discovery-user").value, "root");
  assert.equal(other.querySelector(".discovery-user").value, "");
  const port = card.querySelector(".router-port input");
  const submit = [...card.querySelectorAll("button")].find((b) => b.textContent === translate("en", "disc.adopt"));
  assert.equal(port.value, "22");
  const change = (v) => act(() => {
    Object.getOwnPropertyDescriptor(dom.window.HTMLInputElement.prototype, "value").set.call(port, v);
    port.dispatchEvent(new dom.window.Event("input", { bubbles: true }));
  });
  await change("70000");
  assert.ok(submit.disabled);
  await change("2244");
  await act(() => submit.click());
  assert.deepEqual(actions, [["l1", "root", "iStoreOS", "openwrt", 2244]]);
  await act(() => toggle.click());
  assert.equal(card.querySelector(".discovery-user").value, "");
  assert.equal(card.querySelector(".router-port"), null);
});

test("OpenWrt manual guide shows the exact key and never suggests home directory writes", async () => {
  const { default: Guide } = await vite.ssrLoadModule("/src/components/TakeoverWizard.tsx");
  const wizard = { deviceId: "device", sshProfile: "openwrt", username: "root", port: 22, address: "router.example",
    protocol: "ssh", osFamily: "linux", authorizedKeyLine: "restricted-key-fixture", keyComment: "device-tag",
    hostKeyFingerprint: "fixture", installCommand: "wrong-home-setup", removalCommand: "wrong-home-removal" };
  const html = renderToStaticMarkup(createElement(Guide, { wizard }));
  assert.ok(html.includes("/etc/dropbear/authorized_keys"));
  assert.ok(html.includes("restricted-key-fixture"));
  assert.ok(html.includes("device-tag"));
  assert.doesNotMatch(html, /wrong-home|type="password"/);
});

test("root password storage needs separate consent, never prefills, and can be forgotten", async (t) => {
  const { default: Guide } = await vite.ssrLoadModule("/src/components/TakeoverWizard.tsx");
  const dom = new JSDOM("<main></main>", { url: "http://console.example" });
  const globals = { window: dom.window, document: dom.window.document, IS_REACT_ACT_ENVIRONMENT: true };
  Object.assign(globalThis, globals);
  const { createRoot } = await import("react-dom/client");
  const root = createRoot(document.querySelector("main"));
  t.after(async () => {
    await act(() => root.unmount());
    dom.window.close();
    for (const key of Object.keys(globals)) delete globalThis[key];
  });
  const calls = [];
  const forgotten = [];
  const wizard = { deviceId: "r", username: "root", sshProfile: "openwrt", protocol: "ssh",
    hostKeyFingerprint: "pin", osFamily: "linux", address: "router.example", port: 22 };
  const show = (changes) => act(() => root.render(createElement(Guide, {
    wizard: { ...wizard, ...changes }, busy: false,
    onForgetPassword: async (id) => forgotten.push(id),
    onInstallKey: async (...args) => { calls.push(args); return { online: true, rootPasswordState: "saved" }; },
  })));
  const find = (k) => [...document.querySelectorAll("button")].find((el) => el.textContent === translate("en", k));
  const click = (el) => act(async () => { el.click(); });
  const password = () => document.querySelector('input[type="password"]');
  const consent = () => document.querySelector(".root-choice input");
  const edit = () => act(() => {
    const el = password();
    Object.getOwnPropertyDescriptor(dom.window.HTMLInputElement.prototype, "value").set.call(el, "fixture");
    el.dispatchEvent(new dom.window.Event("input", { bubbles: true }));
  });
  await show({});
  await click(find("router.usePassword"));
  assert.equal(consent().checked, false);
  await edit();
  await click(consent());
  assert.equal(find("wiz.password.submit").disabled, true);
  await click(document.querySelector(".router-ack input"));
  await click(find("wiz.password.submit"));
  assert.deepEqual(calls, [["r", "fixture", { passwordMode: "remember", expectedFingerprint: "pin" }]]);
  assert.equal(password().value, "");
  assert.equal(consent().checked, false);
  await show({ rootPasswordState: "saved" });
  assert.equal(password().value, "");
  const reuse = [...document.querySelectorAll("label")].find((el) => el.textContent.includes(translate("en", "root.reuse")));
  assert.equal(reuse.querySelector("input").checked, false);
  await click(reuse.querySelector("input"));
  assert.equal(password(), null);
  await click(document.querySelector(".router-ack input"));
  await click(find("wiz.password.submit"));
  assert.deepEqual(calls[1], ["r", "", { passwordMode: "saved", expectedFingerprint: "pin" }]);
  await click(find("root.forget"));
  assert.deepEqual(forgotten, []);
  await click(find("detail.remove.confirm"));
  assert.deepEqual(forgotten, ["r"]);
  await show({ username: "guest", sshProfile: undefined });
  assert.equal(consent(), null);
  assert.equal(find("root.forget"), undefined);
  assert.ok(password());
});

test("SSH password errors explain what happened in the router wizard and immediate feedback", async () => {
  const { default: TakeoverWizard } = await vite.ssrLoadModule("/src/components/TakeoverWizard.tsx");
  const { ApiError } = await vite.ssrLoadModule("/src/api.ts");
  const { sshActionError } = await vite.ssrLoadModule("/src/components/RouterGuide.tsx");
  const { LangContext } = await vite.ssrLoadModule("/src/i18n/index.ts");
  await ensureCatalog("zh-CN");
  const tr = (key) => translate("zh-CN", key);
  for (const [code, hint] of [
    ["ssh_password_rejected", "auth.checkRouter"],
    ["ssh_password_unavailable", "auth.manual"],
  ]) {
    const failure = { code, stage: "credentials", message: "legacy-placeholder", nextStep: "old-key-hint" };
    const wizard = {
      deviceId: "router", sshProfile: "openwrt", username: "root", port: 22, address: "router.example",
      protocol: "ssh", osFamily: "linux", hostKeyFingerprint: "fixture", failure,
    };
    const html = renderToStaticMarkup(createElement(LangContext.Provider, { value: "zh-CN" },
      createElement(TakeoverWizard, { wizard })));
    assert.ok(html.includes(tr("code." + code)));
    assert.ok(html.includes(tr(hint)));
    assert.ok(html.includes(tr("auth.noWrite")));
    assert.doesNotMatch(html, /legacy-placeholder|old-key-hint|SSH 密钥被拒绝/);
    const message = sshActionError(tr, new ApiError("legacy-placeholder", { failure }), "fallback");
    assert.ok(message.includes(tr("code." + code)));
    assert.doesNotMatch(message, /legacy-placeholder|fallback/);
  }
  for (const code of ["ssh_key_rejected", "connection_timeout", "ssh_unreachable"]) {
    assert.equal(sshActionError(tr, new ApiError("placeholder", { code }), "fallback"), tr("code." + code));
  }
});

test("home, map and management panel distinguish setup from a successful network probe", async () => {
  const { default: Topology } = await vite.ssrLoadModule("/src/components/Topology.tsx");
  const { Fleet } = await vite.ssrLoadModule("/src/components/Fleet.tsx");
  const { default: Card } = await vite.ssrLoadModule("/src/components/LocalDeviceCard.tsx");
  const { LangContext } = await vite.ssrLoadModule("/src/i18n/index.ts");
  await ensureCatalog("zh-CN");
  const cases = [
    ["pending_verify", "unknown", false, "pending", "未接入", "待核对指纹"],
    ["pairable", "online", false, "pending", "未接入", "待验证连接"],
    ["managed", "online", false, "online", "已接入", "在线"],
    ["managed", "offline", false, "offline", "已接入", "离线"],
    ["managed", "unknown", false, "unknown", "已接入", "待确认"],
    ["managed", "online", true, "paused", "已接入", "访问已暂停"],
    ["revoked", "online", false, "revoked", "已撤销", ""],
    ["unsupported", "online", false, "unsupported", "暂不支持", ""],
  ];
  const devices = cases.map(([adoption, reachability, paused], i) => ({
    id: String(i), alias: "Gateway " + i, code: "HT-" + i, address: "router.example",
    username: "operator", port: 22, protocol: "ssh", osFamily: "linux", adoption, reachability, paused,
  }));
  const props = {
    devices, choose: assert.fail, togglePin: assert.fail, selectDevice: assert.fail,
    clients: [], events: [], grants: [], navigate: assert.fail, pendingApprovals: 0,
    pins: [], kind: () => "router", busy: false,
    renderDevice: device => createElement(Card, { device, actions: {}, busy: false, probe: null, verifyNote: null }),
  };
  const draw = overrides => JSDOM.fragment(renderToStaticMarkup(
    createElement(LangContext.Provider, { value: "zh-CN" }, createElement(overrides.beacon ? Fleet : Topology, { ...props, ...overrides })),
  ));
  for (const [i, [, , , state, label, detail]] of cases.entries()) {
    const selected = String(i);
    const home = draw({ selected, beacon: { day: false, motion: false, stopped: false, openMap: assert.fail, grid: false, setGrid: assert.fail } });
    const map = draw({ deviceId: selected });
    assert.equal(home.querySelector(".b-managed b").textContent, "4");
    assert.equal(home.querySelector(".b-pending b").textContent, "2");
    assert.equal(home.querySelector(".b-online b").textContent, "1");
    for (const node of [
      home.querySelector(".b-marker[aria-pressed=true]"),
      home.querySelector(".b-card[aria-pressed=true]"),
      map.querySelector('.cm-bank[data-side="devices"] .cm-node[aria-pressed=true]'),
      map.querySelector(".cm-detail .chip-row"),
    ]) {
      assert.equal(node.querySelector(".device-status").dataset.link, state);
      const mark = node.querySelector(".device-status .signal-mark");
      assert.equal(mark.getAttribute("aria-hidden"), "true");
      assert.equal(!!mark.querySelector(".signal-orbit"), state === "online");
      assert.equal(!!mark.querySelector(".signal-sweep"), state === "pending");
      assert.equal(node.querySelector(".link-tag").textContent, label);
      assert.equal(node.querySelector(".link-detail")?.textContent ?? "", detail);
      if (node.hasAttribute("aria-label")) {
        assert.ok(node.getAttribute("aria-label").includes(label));
        assert.ok(node.getAttribute("aria-label").includes(detail));
      }
    }
    assert.equal(map.querySelector(".cm-detail header strong").textContent, devices[i].alias);
  }
});

test("home device meters use the inventory by device ID, never request an inspection", async (t) => {
  const { fetchLocalDevices } = await vite.ssrLoadModule("/src/api.ts");
  const { Fleet } = await vite.ssrLoadModule("/src/components/Fleet.tsx");
  const { LangContext } = await vite.ssrLoadModule("/src/i18n/index.ts");
  await ensureCatalog("zh-CN");
  const base = { address: "host.example", protocol: "ssh", reachability: "online", adoption: "managed" };
  const sampledAtUnixMs = 1700000000000;
  const card = {
    mode: "balanced",
    system: { sampledAtUnixMs, cpuBusyPercent: 0, memoryUsedPercent: 48, batteryPercent: 0, cpuTempC: 41 },
    disk: { sampledAtUnixMs: sampledAtUnixMs - 900000, mount: "/var", usedPercent: 39, cached: true },
    serviceCount: 2,
    services: ["a", "b"].map(name => ({ name, state: "active", sampledAtUnixMs })),
  };
  const calls = t.mock.method(globalThis, "fetch", async url => {
    assert.equal(url, "/api/local/devices");
    return Response.json({
      devices: ["a", "b", "c"].map(id => ({ ...base, id, alias: id, code: id })),
      inspections: { b: card, a: { mode: "eco" } },
    });
  });
  const devices = await fetchLocalDevices();
  const draw = (selected, stopped = false) => JSDOM.fragment(renderToStaticMarkup(
    createElement(LangContext.Provider, { value: "zh-CN" }, createElement(Fleet, {
      devices, selected, pins: [], kind: () => "router", beacon: { day: false, motion: false, stopped },
    })),
  )).querySelector(".b-card[aria-pressed=true]");
  assert.match(draw("a").textContent, /暂无巡检结果/);
  assert.equal(draw("c").querySelector(".b-readout"), null);
  const home = draw("b");
  const panel = home.querySelector(".b-readout");
  assert.equal(home.getAttribute("aria-describedby"), panel.id);
  assert.deepEqual([...panel.querySelectorAll("strong")].map(n => n.textContent), ["0%", "48%", "39%", "2/2"]);
  assert.match(panel.textContent, /电量0%/);
  assert.match(panel.textContent, /磁盘 \/var/);
  assert.match(panel.textContent, /来自缓存/);
  assert.equal(Date.parse(panel.querySelector("time").dateTime), sampledAtUnixMs);
  assert.equal(draw("b", true).querySelector(".b-meter"), null);
  const entry = devices[1];
  entry.inspectionCard.services[0].state = "inactive";
  assert.match(draw("b").textContent, /1\/2/);
  assert.match(draw("b").textContent, /a · 未运行/);
  entry.inspectionCard.services.pop();
  entry.inspectionCard.lastError = "error";
  assert.match(draw("b").textContent, /—\/2/);
  assert.match(draw("b").textContent, /巡检异常/);
  for (const adoption of ["revoked", "pending_verify", "unsupported"]) {
    entry.adoption = adoption;
    assert.equal(draw("b").querySelector(".b-readout"), null);
  }
  assert.equal(calls.mock.callCount(), 1);
});

test("MCP copy is opt-in, copies only JSON, and keeps a manual fallback when clipboard access is denied", async (t) => {
  const { MCPSetup, MCPConfig } = await vite.ssrLoadModule("/src/components/MCPSetup.tsx");
  const { ensureCatalog, LangContext } = await vite.ssrLoadModule("/src/i18n/index.ts");
  await ensureCatalog("zh-CN");
  const dom = new JSDOM("<main></main>", { url: "http://console.example" });
  Object.assign(globalThis, {window: dom.window, document: dom.window.document, IS_REACT_ACT_ENVIRONMENT: true});
  const { createRoot } = await import("react-dom/client");
  const root = createRoot(document.querySelector("main"));
  const old = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const writes = [];
  let denied = false;
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: {clipboard: {
    writeText: async (text) => { if (denied) throw Error("denied"); writes.push(text); }
  }}});
  t.after(async () => {
    await act(() => root.unmount());
    dom.window.close();
    if (old) Object.defineProperty(globalThis, "navigator", old);
    else Reflect.deleteProperty(globalThis, "navigator");
    for (const key of ["window","document","IS_REACT_ACT_ENVIRONMENT"]) Reflect.deleteProperty(globalThis, key);
  });
  const config = {mcpServers: {hometower: {command: "hometower-mcp", args: ["--mode", "local", "--keyring-client", "synthetic"]}}};
  const info = {clientState:"active", defaultConnection:true, configText:JSON.stringify(config), steps:["Untranslated text"], tokenNote:"Private note"};
  const client = {id:"synthetic",code:"agent-fixture",defaultConnection:true};
  const request = t.mock.method(globalThis, "fetch", async (path, init) => {
    assert.equal(path, "/api/local/clients/default");
    assert.equal(init.method, "POST");
    assert.deepEqual(JSON.parse(init.body), {});
    return Response.json({client, instructions:info});
  });
  const zh = (element) => createElement(LangContext.Provider, {value:"zh-CN"}, element);
  const render = (current) => act(() => root.render(zh(createElement(MCPSetup, {current,refresh:async()=>true}))));
  await render(undefined);
  const primary = () => document.querySelector(".mcp-quick button");
  assert.equal(request.mock.callCount(), 0);
  assert.equal(primary().textContent, "复制配置给 Agent");
  await act(async()=>primary().click());
  assert.equal(request.mock.callCount(),1);
  assert.deepEqual(writes,[JSON.stringify(config)]);
  assert.match(document.body.textContent,/已复制/);
  await render(client);
  denied=true;
  await act(async()=>primary().click());
  assert.ok(document.querySelector(".mcp-result details").open);
  assert.equal(document.querySelector(".mcp-result pre").textContent, JSON.stringify(config));
  assert.match(document.body.textContent,/复制失败/);
  await render({...client,paused:true});
  assert.ok(primary().disabled);
  assert.equal(document.querySelector(".mcp-result"),null);
  await act(()=>root.render(zh(createElement(MCPConfig,{info:{...info,defaultConnection:false}}))));
  assert.match(document.body.textContent,/复制配置模板/);
  assert.doesNotMatch(document.body.textContent,/Untranslated text|Private note/);
  denied=false;
  await act(async()=>document.querySelector(".mcp-config button").click());
  assert.deepEqual(writes,[JSON.stringify(config),JSON.stringify(config)]);

  const tokenFile = "/path/to/hometower-token";
  const template = {mcpServers:{hometower:{command:"hometower-mcp",args:["--token-file",tokenFile]}}};
  await act(()=>root.render(zh(createElement(MCPConfig,{info:{...info,
    tokenFile,defaultConnection:false,configText:JSON.stringify(template)
  }}))));
  const pathInput = document.querySelector(".mcp-config input");
  const input = async (path) => act(async () => {
    Object.getOwnPropertyDescriptor(dom.window.HTMLInputElement.prototype,"value").set.call(pathInput,path);
    pathInput.dispatchEvent(new dom.window.Event("input",{bubbles:true}));
  });
  await input("not-a-file");
  assert.equal(document.querySelector(".mcp-config button"),null);
  for (const file of ['/folder with spaces/test"$&', "C:\\local folder\\agent.txt"]) {
    await input(file);
    await act(async()=>document.querySelector(".mcp-config button").click());
    assert.deepEqual(JSON.parse(writes.at(-1)).mcpServers.hometower.args,["--token-file",file]);
  }
  assert.equal(request.mock.callCount(),2,"manual paths stay in the browser");
});

test("SSH setup requires explicit profile selection and sends only the alias and pin", async (t) => {
  const { PlatformPicker, ProfileInstall } = await vite.ssrLoadModule("/src/components/SSHSetup.tsx");
  const { correctPlatform, installLocalKey } = await vite.ssrLoadModule("/src/api.ts");
  const dom = new JSDOM("<main></main>", { url: "http://console.example" });
  const calls = [];
  const oldFetch = globalThis.fetch;
  Object.assign(globalThis, {
    window: dom.window,
    document: dom.window.document,
    IS_REACT_ACT_ENVIRONMENT: true,
    fetch: async (path, init) => {
      calls.push([path, init.method, JSON.parse(init.body)]);
      return { ok: true, json: async () => ({ profiles: ["studio"], result: { online: true, device: {} } }) };
    },
  });
  const { createRoot } = await import("react-dom/client");
  const main = dom.window.document.querySelector("main");
  const root = createRoot(main);
  t.after(async () => {
    await act(() => root.unmount());
    dom.window.close();
    globalThis.fetch = oldFetch;
    for (const name of ["window", "document", "IS_REACT_ACT_ENVIRONMENT"]) delete globalThis[name];
  });
  const guide = { protocol: "ssh", resumeAvailable: true, osFamily: "windows", deviceId: "fixture", hostKeyFingerprint: "verified" };
  const choose = (value) => act(async () => {
    const select = main.querySelector("select");
    select.value = value;
    select.dispatchEvent(new dom.window.Event("change", { bubbles: true }));
  });
  await act(() => root.render(createElement(PlatformPicker, { guide, onChange: correctPlatform })));
  assert.equal(main.querySelector("button").disabled, true);
  await choose("linux");
  await act(() => main.querySelector("button").click());
  assert.deepEqual(calls.pop(), ["/api/local/devices/fixture/platform", "POST",
    { osFamily: "linux", expectedOSFamily: "windows", expectedFingerprint: "verified" }]);
  await act(() => root.render(createElement(ProfileInstall, { guide: { ...guide, osFamily: "linux" }, install: installLocalKey })));
  assert.equal(calls.length, 0);
  await act(() => main.querySelector("button").click());
  assert.deepEqual(calls.pop(), ["/api/local/devices/fixture/ssh-profiles", "POST", {}]);
  const install = main.querySelector(".btn-primary");
  assert.equal(install.disabled, true);
  await choose("studio");
  assert.equal(install.disabled, false);
  await act(() => install.click());
  assert.deepEqual(calls, [["/api/local/devices/fixture/install-key", "POST",
    { localProfile: "studio", expectedFingerprint: "verified" }]]);
  calls.length = 0;
  const target = (deviceId) => act(() => root.render(createElement(ProfileInstall, {
    guide: { ...guide, deviceId }, install: installLocalKey,
  })));
  await target("first");
  let resolve;
  const pendingRead = new Promise(done => { resolve = done; });
  const file = main.querySelector('input[type="file"]');
  Object.defineProperty(file, "files", { value: [{ size: 24, text: () => pendingRead }] });
  const phrase = main.querySelector('input[type="password"]');
  phrase.value = "fixture";
  await act(() => main.querySelector("details button").click());
  assert.equal(phrase.value, "");
  await target("next");
  assert.notEqual(main.querySelector('input[type="file"]'), file);
  await act(async () => { resolve("one-time fixture"); await pendingRead; });
  assert.deepEqual(calls, [], "a pending file read must be discarded after switching devices");
});

test("read access scopes services, preserves deadlines and discards stale edits", async (t) => {
  const { AccessEditor, GrantSummary } = await vite.ssrLoadModule("/src/components/ReadAccess.tsx");
  const dom = new JSDOM("<main></main>", { url: "http://console.example" });
  Object.assign(globalThis, { window: dom.window, document: dom.window.document, IS_REACT_ACT_ENVIRONMENT: true });
  const { createRoot } = await import("react-dom/client");
  const main = document.querySelector("main");
  const root = createRoot(main);
  t.after(async () => {
    await act(() => root.unmount());
    dom.window.close();
    for (const key of ["window", "document", "IS_REACT_ACT_ENVIRONMENT"]) delete globalThis[key];
  });
  let saved;
  const expiresAt = new Date(Date.now() + 900000).toISOString();
  const policy = { allowedServices: ["sshd.service", "web.service"], updatedAt: "v1" };
  const grant = {
    actions: ["service_health", "disk_usage", "config_update"], policyVersion: "p1",
    accessRules: [{ action: "disk_usage", mode: "timed", expiresAt }],
  };
  const render = async (id, grant) => act(() => root.render(createElement(AccessEditor, {
    deviceId: id, device: { id, protocol: "ssh", osFamily: "linux" }, clientId: "client-A",
    policy, grant, save: (actions, access) => { saved = { actions, access }; },
  })));
  const select = async (element, value) => act(() => {
    element.value = value;
    element.dispatchEvent(new window.Event("change", { bubbles: true }));
  });
  const service = () => main.querySelector('select[aria-label="sshd.service"]');
  await render("one", grant);
  assert.equal(service().value, "ask");
  await select(service(), "permanent");
  await select(main.querySelector('select[aria-label="web.service"]'), "deny");
  await act(() => main.querySelector("button").click());
  assert.equal(saved.access.expectedVersion, "p1");
  assert.equal(saved.access.rules.length, 3);
  const rules = JSON.parse(JSON.stringify(saved.access.rules));
  assert.deepEqual(rules, [
    { action: "service_health", service: "sshd.service", mode: "permanent" },
    { action: "service_health", service: "web.service", mode: "deny" },
    { action: "disk_usage", mode: "timed", expiresAt },
  ]);
  await render("two", undefined);
  assert.equal(service(), null);
  assert.equal(main.querySelector("button").disabled, true);
  await act(() => main.querySelector('input[value="file_read"]').click());
  assert.equal(main.querySelector("select").value, "ask");
  await select(main.querySelector("select"), "86400");
  await act(() => main.querySelector("button").click());
  assert.deepEqual(JSON.parse(JSON.stringify(saved.access.rules)), [{ action: "file_read", mode: "timed", durationSeconds: 86400 }]);
  await render("one", grant);
  assert.equal(service().value, "ask");
  const html = renderToStaticMarkup(createElement(GrantSummary, { policy, grant: { ...grant, accessRules: rules } }));
  assert.match(html, /sshd.service/);
  assert.match(html, /Always allow/);
  assert.match(html, /Deny/);
});

test("quick inspection is a sibling action on the focused local SSH card and respects stop", async () => {
  const { Fleet } = await vite.ssrLoadModule("/src/components/Fleet.tsx");
  const { LangContext } = await vite.ssrLoadModule("/src/i18n/index.ts");
  await ensureCatalog("zh-CN");
  const ssh = { id: "one", alias: "Gateway", protocol: "ssh", adoption: "managed", reachability: "online",
    inspectionCard: { version: "r1", mode: "manual" } };
  const draw = (device, stopped = false) => JSDOM.fragment(renderToStaticMarkup(
    createElement(LangContext.Provider, { value: "zh-CN" }, createElement(Fleet, {
      devices: [device, { ...ssh, id: "two" }], selected: "one", pins: [], kind: () => "router",
      beacon: { day: false, motion: false, stopped, cardChecks: { phases: {}, blocked: false, run: assert.fail } },
    })),
  ));
  const page = draw(ssh);
  assert.equal(page.querySelectorAll(".b-quick").length, 1);
  const button = page.querySelector(".b-slot[data-slot=one] .b-card + button.b-quick");
  assert.equal(button.textContent, "立即巡检");
  assert.equal(button.getAttribute("aria-label"), "立即巡检 · Gateway");
  assert.equal(button.disabled, false);
  assert.equal(draw(ssh, true).querySelector(".b-quick").disabled, true);
  assert.equal(draw({ ...ssh, paused: true }).querySelector(".b-quick").disabled, true);
  for (const overrides of [{ protocol: "adb-tls" }, { adoption: "pending_verify" }, { adoption: "revoked" }]) {
    assert.equal(draw({ ...ssh, ...overrides }).querySelector(".b-quick"), null);
  }
});

test("quick checks lock per device, refresh the inventory and never replay a failed request", async t => {
  const { QuickInspection, useCardInspections } = await vite.ssrLoadModule("/src/components/QuickInspection.tsx");
  const dom = new JSDOM("<main></main>", { url: "http://console.example" });
  Object.assign(globalThis, { window: dom.window, document: dom.window.document, IS_REACT_ACT_ENVIRONMENT: true });
  const { createRoot } = await import("react-dom/client");
  const main = document.querySelector("main");
  const root = createRoot(main);
  t.after(async () => {
    await act(() => root.unmount());
    dom.window.close();
    for (const key of ["window", "document", "IS_REACT_ACT_ENVIRONMENT"]) delete globalThis[key];
  });
  const requests = [];
  const refresh = t.mock.fn(async () => true);
  t.mock.method(globalThis, "fetch", (url, init) => new Promise(resolve => {
    requests.push({ url, method: init.method, body: JSON.parse(init.body), resolve });
  }));
  function Pair({ blocked, second }) {
    const checks = useCardInspections(refresh, blocked);
    return ["a/b", "c"].map(id => createElement(QuickInspection, {
      key: id, id, name: id, checks, card: { version: id, mode: "eco", ...(id === "c" && second) },
    }));
  }
  const render = (second = {}, blocked = false) => act(() => root.render(createElement(Pair, { second, blocked })));
  await render();
  const [one, two] = main.querySelectorAll(".b-quick");
  assert.equal(requests.length, 0);
  await act(() => { one.click(); one.click(); });
  assert.equal(requests.length, 1);
  assert.equal(requests[0].method, "POST");
  assert.equal(requests[0].url, "/api/local/devices/a%2Fb/inspection/refresh");
  assert.deepEqual(requests[0].body, { version: "a/b" });
  assert.equal(one.disabled, true);
  assert.equal(two.disabled, false);
  await act(() => two.click());
  assert.equal(requests[1].url, "/api/local/devices/c/inspection/refresh");
  await act(() => requests[1].resolve(Response.json({}, { status: 409 })));
  assert.equal(two.dataset.phase, "error");
  assert.equal(one.dataset.phase, "running");
  await act(() => requests[0].resolve(Response.json({ observations: [{ resultCode: "ok", cached: false }] })));
  assert.equal(one.dataset.phase, "updated");
  assert.equal(two.disabled, false);
  await act(() => two.click());
  await act(() => requests[2].resolve(Response.json({ lastError: "offline", observations: [{ resultCode: "ok" }] })));
  assert.equal(two.dataset.phase, "error");
  assert.equal(refresh.mock.callCount(), 3);
  for (const options of [{ stopped: true }, { running: true }, { version: undefined }]) {
    await render(options);
    assert.equal(two.disabled, true);
    await act(() => two.click());
  }
  await render({}, true);
  assert.ok(one.disabled && two.disabled);
  assert.equal(requests.length, 3);
});

test("fleet checks use a bounded snapshot, account for failures and stop before queued devices", async t => {
  const { InspectAll, useCardInspections } = await vite.ssrLoadModule("/src/components/QuickInspection.tsx");
  const dom = new JSDOM("<main></main>", { url: "http://console.example" });
  Object.assign(globalThis, { window: dom.window, document: dom.window.document, IS_REACT_ACT_ENVIRONMENT: true });
  const { createRoot } = await import("react-dom/client");
  const main = document.querySelector("main");
  const root = createRoot(main);
  t.after(async () => {
    await act(() => root.unmount());
    dom.window.close();
    for (const key of ["window", "document", "IS_REACT_ACT_ENVIRONMENT"]) delete globalThis[key];
  });
  const requests = [];
  const refresh = t.mock.fn(async () => true);
  t.mock.method(globalThis, "fetch", (url, init) => new Promise(resolve => {
    requests.push({ url, method: init.method, body: JSON.parse(init.body), resolve });
  }));
  const target = id => ({ id, alias: "unit " + id, protocol: "ssh", adoption: "managed",
    inspectionCard: { version: "v-" + id } });
  const devices = ["a", "b", "c", "d"].map(target).concat([
    { ...target("paused"), paused: true }, { ...target("new"), adoption: "pending_verify" },
    { ...target("adb"), protocol: "adb-tcp" }, { ...target("revoked"), adoption: "revoked" },
    { ...target("busy"), inspectionCard: { version: "1", running: true } },
    { ...target("stopped"), inspectionCard: { version: "1", stopped: true } },
    { ...target("no-revision"), inspectionCard: {} },
  ]);
  function Fleet({ inventory, blocked }) {
    const checks = useCardInspections(refresh, blocked, inventory);
    return createElement(InspectAll, { checks });
  }
  const render = (inventory, blocked = false) => act(() => root.render(createElement(Fleet, { inventory, blocked })));
  const ok = () => Response.json({ observations: [{ resultCode: "ok", cached: false }] });
  await render(devices);
  const button = main.querySelector(".all-trigger");
  const result = main.querySelector(".all-result");
  assert.equal(button.querySelector("b").textContent, "04");
  assert.equal(requests.length, 0);
  await act(() => { button.click(); button.click(); });
  assert.equal(button.disabled, true);
  assert.deepEqual(requests.map(r => [r.method, r.url, r.body]), ["a", "b"].map(id =>
    ["POST", "/api/local/devices/" + id + "/inspection/refresh", { version: "v-" + id }]));
  await render(devices.map(d => d.id === "c" ? { ...d, inspectionCard: { version: "changed" } } : d)
    .concat(target("added-later")));
  await act(() => requests[1].resolve(Response.json({}, { status: 409 })));
  assert.equal(requests.length, 3);
  assert.equal(requests[2].body.version, "v-d");
  assert.equal(result.querySelector("progress").value, 2);
  await act(() => requests[2].resolve(Response.json({ observations: [{ resultCode: "ok", cached: true }] })));
  await act(() => requests[0].resolve(ok()));
  assert.match(result.textContent, /Passed 1 · Failed 2 · Skipped 8/);
  assert.equal(result.querySelector("bdi").textContent, "unit b · unit d");
  assert.equal(refresh.mock.callCount(), 1);
  await act(() => result.querySelector("button").click());
  assert.equal(result.textContent, "");
  await render(devices);
  await act(() => button.click());
  await render(devices, true);
  await render(devices);
  await act(() => { requests[3].resolve(ok()); requests[4].resolve(ok()); });
  assert.equal(requests.length, 5);
  assert.match(result.textContent, /Passed 2 · Failed 0 · Skipped 9/);
  await render(devices, true);
  assert.ok(button.disabled);
  await render(devices.slice(4));
  assert.ok(button.disabled);
  assert.equal(refresh.mock.callCount(), 2);
});

test("the discovery scope follows real scan activity and never starts a scan by rendering", async t => {
  const { DiscoveryScope } = await vite.ssrLoadModule("/src/components/DiscoveryScope.tsx");
  const dom = new JSDOM("<main></main>", { url: "http://console.example", pretendToBeVisual: true });
  Object.assign(globalThis, { window: dom.window, document: dom.window.document, IS_REACT_ACT_ENVIRONMENT: true });
  const { createRoot } = await import("react-dom/client");
  const main = document.querySelector("main");
  const root = createRoot(main);
  t.after(async () => {
    await act(() => root.unmount());
    dom.window.close();
    for (const key of ["window", "document", "IS_REACT_ACT_ENVIRONMENT"]) delete globalThis[key];
  });
  const calls = [];
  t.mock.method(globalThis, "fetch", (url, init) => new Promise(resolve => {
    calls.push({ url, method: init.method ?? "GET", signal: init.signal, resolve });
  }));
  const toggle = t.mock.fn(), scan = t.mock.fn(), settled = t.mock.fn();
  const render = props => act(() => root.render(createElement(DiscoveryScope, {
    count: 0, identified: 0, connectable: 0, enabled: false, manual: false, failed: false,
    onToggle: toggle, onScan: scan, onSweepEnd: settled, ...props,
  })));
  const state = () => main.querySelector(".scope-head").dataset.state;
  await render({ last: { total: 0, identified: 0, named: 0, managedMatches: 0 } });
  assert.equal(main.querySelector("dd").textContent, "—");
  await render({ count: 12, last: { total: 3, identified: 2, named: 1, managedMatches: 2 } });
  assert.deepEqual([...main.querySelectorAll("dd")].map(d => d.textContent), ["67%", "1/3", "2"]);
  await render({});
  assert.equal(state(), "paused");
  const [enable, start] = main.querySelectorAll("button");
  assert.ok(start.disabled);
  await act(() => enable.click());
  assert.equal(toggle.mock.callCount(), 1);
  await render({ enabled: true, manual: true });
  assert.equal(state(), "scanning");
  assert.equal(main.querySelector(".empty"), null);
  assert.equal(calls.length, 0);
  await render({ enabled: true, count: 3 });
  assert.equal(main.querySelectorAll(".scope-echo").length, 3);
  await act(() => calls[0].resolve(Response.json({ enabled: true, scanning: false, failed: false })));
  assert.equal(state(), "idle");
  await act(() => start.click());
  assert.equal(scan.mock.callCount(), 1);
  const visibility = () => act(() => document.dispatchEvent(new window.Event("visibilitychange")));
  await visibility();
  await act(() => calls[1].resolve(Response.json({ enabled: true, scanning: true })));
  assert.equal(state(), "scanning");
  assert.ok(start.disabled);
  await visibility();
  await act(() => calls[2].resolve(Response.json({ enabled: true, scanning: false, failed: true })));
  assert.equal(state(), "failed");
  assert.equal(settled.mock.callCount(), 1);
  await visibility();
  await render({});
  assert.equal(state(), "paused");
  assert.ok(calls[3].signal.aborted);
  await act(() => calls[3].resolve(Response.json({ enabled: true, scanning: true })));
  assert.equal(state(), "paused");
  assert.ok(calls.every(c => c.url === "/api/local/discovery" && c.method === "GET"));
  assert.equal(scan.mock.callCount(), 1);
});

test("inspection mode edits are explicit, bounded and isolated from grants and manual refresh", async (t) => {
  const { default: Panel } = await vite.ssrLoadModule("/src/components/InspectionPanel.tsx");
  const dom = new JSDOM("<main></main>", { url: "http://console.example" });
  Object.assign(globalThis, { window: dom.window, document: dom.window.document, IS_REACT_ACT_ENVIRONMENT: true });
  const { createRoot } = await import("react-dom/client");
  const main = document.querySelector("main");
  const root = createRoot(main);
  t.after(async () => {
    await act(() => root.unmount());
    dom.window.close();
    for (const key of ["window", "document", "IS_REACT_ACT_ENVIRONMENT"]) delete globalThis[key];
  });
  const requests = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    requests.push([url, JSON.parse(init.body)]);
    return Response.json({ ok: true });
  });
  const view = { version: "one", settings: { mode: "manual", disk: false, services: [],
    systemSeconds: 0, diskSeconds: 0, serviceSeconds: 0 }, observations: [] };
  const render = async state => act(() => root.render(createElement(Panel, {
    key: state.version, view: state, device: { id: "sample", osFamily: "linux" },
    policy: { allowedMounts: ["/"], allowedServices: ["alpha.service", "beta.service"] },
    act: async work => work(),
  })));
  await render(view);
  const button = text => [...main.querySelectorAll("button")].find(b => b.textContent === text);
  assert.equal(button("On demand").getAttribute("aria-pressed"), "true");
  assert.equal(requests.length, 0);
  await act(() => button("Balanced").click());
  assert.equal(button("Check now").disabled, true);
  for (const box of [...main.querySelectorAll("input")].slice(0, 2)) await act(() => box.click());
  await act(() => button("Custom").click());
  assert.deepEqual([...main.querySelectorAll('input[type=number]')].map(el => el.value), ["300", "1800", "600"]);
  assert.equal(requests.length, 0);
  await act(() => button("Save settings").click());
  assert.deepEqual(requests[0], ["/api/local/devices/sample/inspection", { version: "one",
    settings: { mode: "custom", systemSeconds: 300, diskSeconds: 1800, serviceSeconds: 600, disk: true, services: ["alpha.service"] } }]);
  await render({ ...view, onBattery: true, lowBattery: true });
  assert.match(main.textContent, /On battery/);
  assert.doesNotMatch(main.textContent, /Automatic checks paused/);
  await render({ ...view, version: "two", settings: requests[0][1].settings, onBattery: true, lowBattery: true, observations: [
    { action: "system_health", resultCode: "ok", sampledAtUnixMs: 12345, cached: true, data: { health: { cpuBusyPercent: 15, batteryPercent: 9 } } },
  ] });
  assert.match(main.textContent, /Low battery\. Automatic checks paused/);
  assert.match(main.textContent, /Cached/);
  assert.match(main.textContent, /Battery 9%/);
  await act(() => button("Check now").click());
  assert.deepEqual(requests[1], ["/api/local/devices/sample/inspection/refresh", { version: "two" }]);
  await render({ ...view, version: "three", stopped: true });
  assert.ok(button("Check now").disabled && button("Real time").disabled);
});

test("orbital navigation carries the visible pose through interruptions and settles in reduced motion", async () => {
  const { interpolate } = await vite.ssrLoadModule("/src/beacon/Orbit.tsx");
  const home = { x: 600, y: 380, r: 165, weights: [1, 0, 0] };
  const radar = { x: 300, y: 300, r: 110, weights: [0, 0, 1] };
  const map = { x: 600, y: 480, r: 95, weights: [0, 1, 0] };
  const pose = interpolate(home, radar, 195, false).camera;
  assert.equal(pose.x, 489.84375);
  assert.deepEqual(pose.weights, [0.6328125, 0, 0.3671875]);
  const drift = { x: -0.4, y: -0.1, pulse: 0.65 };
  const redirect = ms => interpolate(pose, map, ms, false, drift);
  assert.deepEqual(redirect(0).camera, pose);
  assert.equal(redirect(0).pulse, drift.pulse);
  assert.ok(Math.abs(redirect(1).camera.x - pose.x - drift.x) < 0.01);
  assert.ok(Math.abs(redirect(779).camera.x - map.x) < 0.001);
  assert.deepEqual(redirect(780), { camera: map, pulse: 0, t: 1 });
  assert.deepEqual(interpolate(pose, home, 0, true, drift).camera, home);
});

test("the discovery sweep keeps turning between scans until paused", async () => {
  const { advanceSweep } = await vite.ssrLoadModule("/src/beacon/Orbit.tsx");
  let speed = advanceSweep(0, "scanning", 1, false);
  assert.equal(speed, 1);
  let radians = 0;
  for (let i = 0; i < 900; i++) {
    speed = advanceSweep(speed, "idle", 1 / 60, false);
    assert.ok(speed > 0 && speed < 1);
    radians += speed * 2.1 / 60;
  }
  assert.ok(radians > 4 * Math.PI);
  assert.ok(advanceSweep(speed, "scanning", 1 / 60, false) > speed);
  for (const state of ["paused", "failed", "unknown", undefined]) {
    assert.equal(advanceSweep(speed, state, 1, false), 0);
    assert.equal(advanceSweep(speed, state, 0, true), 0);
  }
});

test("discovery notices separate confirmed transitions from unverified observations", async () => {
  const { deviceChanges, visibleNotices } = await vite.ssrLoadModule("/src/components/DiscoveryWatch.tsx");
  const node = { id: "device", alias: "NAS", address: "192.0.2.1", adoption: "managed", reachability: "online" };
  const off = { ...node, reachability: "offline" };
  assert.deepEqual(deviceChanges([], [node], 0), []);
  assert.deepEqual(deviceChanges([node], [{ ...off, paused: true }], 1), []);
  assert.deepEqual(deviceChanges([node], [{ ...off, reachability: "unknown" }], 2), []);
  const events = [...deviceChanges([node], [off], 3), ...deviceChanges([off], [node], 4)];
  assert.deepEqual(visibleNotices(events, [node], []).map(e => e.kind), ["online", "offline"]);
  const move = { kind: "moved", lead: "new", previous: "old", id: 1, at: new Date(0).toISOString() };
  const lead = { id: "new", address: "192.0.2.2", state: "pending" };
  assert.equal(visibleNotices([move], [], [lead, { ...node, id: "old", state: "adopted" }])[0].from, node.address);
  assert.deepEqual(visibleNotices([move], [], [{ ...lead, state: "ignored" }]), []);
});

test("a protocol or vendor alone does not identify a device and a real name wins over fallback labels", async () => {
  const { leadLabel, needsName, isIdentifiedLead } = await vite.ssrLoadModule("/src/components/Discovery.tsx");
  const lead = { state: "pending", deviceName: "局域网设备", vendor: "Example", protocolHint: "ssh", address: "192.0.2.1" };
  assert.equal(isIdentifiedLead(lead), false);
  assert.equal(needsName(lead), true);
  assert.equal(needsName({ ...lead, state: "ignored" }), false);
  assert.equal(leadLabel({ ...lead, hostname: lead.address }), "");
  assert.equal(leadLabel({ ...lead, hostname: "studio.example" }), "studio.example");
  assert.equal(leadLabel({ ...lead, alias: "Studio", hostname: "studio.example" }), "Studio");
  assert.equal(isIdentifiedLead({ ...lead, alias: "Studio" }), true);
});

test("SSH guide requires an explicit matching observation before confirmation", async t => {
  const { default: Guide } = await vite.ssrLoadModule("/src/components/TakeoverWizard.tsx");
  const dom = new JSDOM("<main></main>", { url: "http://console.example", pretendToBeVisual: true });
  Object.assign(globalThis, { window: dom.window, document: dom.window.document, IS_REACT_ACT_ENVIRONMENT: true });
  const { createRoot } = await import("react-dom/client");
  const main = document.querySelector("main");
  const root = createRoot(main);
  t.after(async () => {
    await act(() => root.unmount());
    dom.window.close();
    for (const key of ["window", "document", "IS_REACT_ACT_ENVIRONMENT"]) delete globalThis[key];
  });
  const device = { id: "sample", address: "sample.example", port: 22, username: "operator", protocol: "ssh",
    osFamily: "linux", adoption: "pending_verify", reachability: "unknown" };
  const observed = { observedAt: new Date().toISOString(), observedAlgorithm: "example", observedFingerprint: "sample-pin", reachability: "online" };
  const confirm = t.mock.fn(), probe = t.mock.fn();
  const render = (next, step = "ssh_reachable") => act(() => root.render(createElement(Guide, {
    wizard: { ...device, deviceId: device.id, currentStep: step, resumeAvailable: true },
    identity: { device: { ...device, ...next }, confirm, probe }, onVault: assert.fail,
  })));
  const action = k => [...main.querySelectorAll(".ssh-identity button")].find(b => b.textContent === translate("en", k));
  await render({});
  assert.equal(probe.mock.callCount(), 0);
  assert.equal(action("ld.confirm"), undefined);
  await act(async () => action("ld.probe").click());
  assert.equal(probe.mock.callCount(), 1);
  await render(observed, "fingerprint_verified");
  assert.equal(confirm.mock.callCount(), 0);
  assert.equal(main.querySelectorAll(".step")[1].getAttribute("aria-pressed"), "true");
  await act(async () => action("ld.confirm").click());
  assert.deepEqual(confirm.mock.calls[0].arguments, ["sample", "example", "sample-pin"]);
  await render({ ...observed, paused: true });
  assert.ok(action("ld.confirm").disabled);
  for (const changes of [{ id: "other" }, { address: "other.example" }, { reachability: "offline" }, { hostKeyFingerprint: "prior" }]) {
    await render({ ...observed, ...changes });
    assert.equal(action("ld.confirm"), undefined);
  }
  await render({}, "authorization");
  assert.ok(main.querySelector(".fold button").disabled);
});

test("group review never retargets hidden devices and revocation needs confirmation", async t => {
  const { GroupEditor } = await vite.ssrLoadModule("/src/components/GroupEditor.tsx");
  const { RevokeDevice } = await vite.ssrLoadModule("/src/components/RevokeDevice.tsx");
  const dom = new JSDOM("<main></main>", { url: "http://console.example", pretendToBeVisual: true });
  Object.assign(globalThis, { window: dom.window, document: dom.window.document, IS_REACT_ACT_ENVIRONMENT: true });
  const { createRoot } = await import("react-dom/client");
  const main = document.querySelector("main");
  const root = createRoot(main);
  t.after(async () => {
    await act(() => root.unmount());
    dom.window.close();
    for (const key of ["window", "document", "IS_REACT_ACT_ENVIRONMENT"]) delete globalThis[key];
  });
  const move = t.mock.fn(async () => 1), revoke = t.mock.fn(async () => {});
  const first = { id: "a", alias: "Twin", code: "A", group: "Lab", adoption: "managed" };
  const second = { ...first, id: "b", code: "B" };
  const render = devices => act(() => root.render(createElement(GroupEditor, { devices, groups: ["Lab"], move })));
  const click = selector => act(async () => main.querySelector(selector).click());
  await render([first, second, { ...second, id: "c", adoption: "revoked" }]);
  await click("button");
  assert.equal(main.querySelectorAll(".cm-targets input").length, 2);
  await click(".cm-targets input");
  assert.ok(main.querySelector(".btn-primary").disabled);
  await click(".btn-row input[type=checkbox]");
  await render([second]);
  assert.ok(main.querySelector("[role=alert]"));
  assert.equal(main.querySelector(".btn-primary"), null);
  assert.equal(move.mock.callCount(), 0);
  await click("button");
  await click("button");
  await click(".cm-targets input");
  await click(".btn-row input[type=checkbox]");
  await click(".btn-primary");
  assert.deepEqual(move.mock.calls[0].arguments, [[{ id: "b", alias: "Twin", group: "Lab" }], ""]);
  const show = device => act(() => root.render(createElement(RevokeDevice, { device, revoke })));
  await show(first);
  await click("button");
  await click(".cm-revoke button");
  assert.equal(revoke.mock.callCount(), 0);
  await click("button");
  await show(second);
  assert.equal(main.querySelector(".cm-revoke"), null);
  await click("button");
  await click(".cm-revoke .btn-danger");
  assert.deepEqual(revoke.mock.calls[0].arguments, ["b"]);
});

test("Agent formats retain stdio arguments and quote paths without creating a second server", async () => {
  const {formatConfig} = await vite.ssrLoadModule("/src/components/AgentFormat.tsx");
  const entry = {command: "C:\\Program Files\\HomeTower\\hometower-mcp.exe",
    args:["--mode","local","--token-file",'/a "quoted" folder/测试']};
  const raw = JSON.stringify({mcpServers:{hometower:entry}});
  assert.equal(formatConfig(raw,"JSON"),raw);
  for (const host of ["Claude Code","Cursor"]) assert.deepEqual(JSON.parse(formatConfig(raw,host)),JSON.parse(raw));
  assert.deepEqual(JSON.parse(formatConfig(raw,"VS Code")),{servers:{hometower:{type:"stdio",...entry}}});
  const lines = formatConfig(raw,"Codex").split("\n");
  assert.equal(lines.length,3);
  assert.equal(lines[0],"[mcp_servers.hometower]");
  assert.equal(JSON.parse(lines[1].slice(10)),entry.command);
  assert.deepEqual(JSON.parse(lines[2].slice(7)),entry.args);
  assert.throws(()=>formatConfig('{"mcpServers":{"hometower":{"args":[]}}}',"Codex"));
});

test("service control requires fresh status, preview and a separate single confirmation", async t => {
  const { default: Services } = await vite.ssrLoadModule("/src/components/Services.tsx");
  const dom = new JSDOM("<main></main>", { url: "http://console.example" });
  Object.assign(globalThis, { window: dom.window, document: dom.window.document, IS_REACT_ACT_ENVIRONMENT: true });
  const { createRoot } = await import("react-dom/client");
  const main = document.querySelector("main");
  const root = createRoot(main);
  t.after(async () => {
    await act(() => root.unmount());
    dom.window.close();
    for (const key of ["window", "document", "IS_REACT_ACT_ENVIRONMENT"]) delete globalThis[key];
  });
  const requests = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    assert.equal(url, "/api/local/devices/fixture/services");
    const req = JSON.parse(init.body);
    requests.push(req);
    if (req.action === "list") return Response.json({ outcome: "listed", rows: [{ name: "other.service", state: "inactive" }] });
    if (req.action === "status") return Response.json({ outcome: "checked", state: "active" });
    return Response.json(req.confirm ? { outcome: "verified", state: "active" } : { outcome: "preview", state: "active", token: "once" });
  });
  await act(() => root.render(createElement(Services, { device: { id: "fixture", alias: "Lab" }, names: ["demo.service"], version: "v", act: work => work() })));
  assert.equal(requests.length, 0);
  const phase = () => main.querySelector(".svc").dataset.phase;
  assert.equal(phase(), "idle");
  const click = selector => act(async () => main.querySelector(selector).click());
  assert.equal(main.querySelector(".svc-row").dataset.state, "4");
  await click(".svc-module");
  assert.equal(main.querySelector(".svc-module").getAttribute("aria-expanded"), "true");
  await click(".svc-module");
  assert.equal(requests.length, 0);
  await click(".svc-head button");
  assert.equal(phase(), "listed");
  assert.equal(main.querySelector(".svc-list li").dataset.state, "1");
  await click(".svc-list .svc-actions button:nth-child(2)");
  assert.equal(main.querySelector(".svc-list li"), null);
  await click(".svc-list .svc-actions button");
  assert.equal(requests.length, 1);
  assert.match(main.textContent, /other.service/);
  assert.equal(main.querySelector(".svc-list .svc-query"), null);
  await click(".svc-query");
  assert.equal(phase(), "checked");
  await click(".svc-actions button:last-child");
  assert.equal(phase(), "preview");
  assert.match(main.querySelector(".svc-confirm").textContent, /Lab.*demo.service/);
  await click(".svc-confirm button");
  assert.equal(requests.length, 3);
  await click(".svc-query");
  await click(".svc-actions button:last-child");
  await click(".svc-confirm button:last-child");
  assert.equal(phase(), "verified");
  assert.equal(main.querySelector(".svc-row").dataset.state, "0");
  assert.deepEqual(requests[5], { version: "v", name: "demo.service", action: "restart", confirm: "once" });
  assert.equal(main.querySelector(".svc-confirm"), null);
  assert.match(main.textContent, /verified/);
});

test("service icons are cosmetic and unrecognized status remains unknown", async () => {
  const { serviceKind, serviceState } = await vite.ssrLoadModule("/src/components/ServiceModule.tsx");
  assert.deepEqual(["sshd.service", "dnsmasq", "NetworkManager.service", "docker.service", "nginx", "smbd", "chronyd", "cron", "unknown"].map(serviceKind), [0,1,2,3,4,5,6,7,8]);
  assert.equal(serviceKind("dropbear"), 0);
  assert.equal(serviceKind("sshd-proxy.service"), 8);
  assert.deepEqual(["active","inactive","failed","activating","deactivating","reloading","unknown",undefined].map(serviceState),[0,1,2,3,3,3,4,4]);
});

test("process preview and cancellation never send a signal", async t => {
  const { default: Monitor } = await vite.ssrLoadModule("/src/components/Monitor.tsx");
  const dom = new JSDOM("<main></main>", { url: "http://console.example" });
  Object.assign(globalThis, { window: dom.window, document: dom.window.document, IS_REACT_ACT_ENVIRONMENT: true });
  const { createRoot } = await import("react-dom/client");
  const main = document.querySelector("main");
  const root = createRoot(main);
  t.after(async () => {
    await act(() => root.unmount());
    dom.window.close();
    for (const key of ["window", "document", "IS_REACT_ACT_ENVIRONMENT"]) delete globalThis[key];
  });
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const q = JSON.parse(init.body);
    calls.push(q);
    if (q.action === "processes") return Response.json({ outcome:"listed", processes:[{pid:31,uid:1000,name:"job",state:"R",rss:50,ref:"ref"}] });
    return Response.json(q.confirm ? {outcome:"verified"} : {outcome:"preview",token:"once"});
  });
  await act(() => root.render(createElement(Monitor,{device:{id:"fixture",alias:"Lab"},version:"v",act:work=>work()})));
  const click = selector => act(async () => main.querySelector(selector).click());
  await click(".svc-head button:last-child");
  assert.equal(calls.length,0);
  await click(".monitor > .svc-actions button");
  await click(".mon-row button");
  assert.match(main.querySelector(".mon-confirm").textContent,/Lab.*job.*31/);
  await click(".mon-confirm button");
  assert.equal(calls.length,2);
  await click(".mon-row button");
  await click(".mon-confirm button:last-child");
  assert.deepEqual(calls[3],{version:"v",action:"terminate",name:"ref",confirm:"once"});
  assert.equal(main.querySelector(".mon-row"),null);
});

test("SFTP only opens on demand and limits blocked entries to display", async t => {
  const { default: SFTP } = await vite.ssrLoadModule("/src/components/SFTP.tsx");
  const dom = new JSDOM("<main></main>", { url: "http://console.example" });
  Object.assign(globalThis, { window: dom.window, document: dom.window.document, IS_REACT_ACT_ENVIRONMENT: true });
  const { createRoot } = await import("react-dom/client");
  const main = document.querySelector("main");
  const root = createRoot(main);
  t.after(async () => {
    await act(() => root.unmount());
    dom.window.close();
    for (const key of ["window", "document", "IS_REACT_ACT_ENVIRONMENT"]) delete globalThis[key];
  });
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    assert.equal(url, "/api/local/devices/fixture/sftp");
    const q = JSON.parse(init.body);
    calls.push(q);
    return Response.json({outcome:"ok",entries:[
      {kind:"folder",name:"docs",size:0,modified:0},
      {kind:"blocked",name:"link",size:1,modified:0},
      {kind:"file",name:"sample",size:1,modified:0},
    ]});
  });
  await act(() => root.render(createElement(SFTP,{device:{id:"fixture"},version:"v",act:work=>work()})));
  const click = selector => act(async () => main.querySelector(selector).click());
  assert.equal(calls.length,0);
  await click(".transfer > .svc-actions button");
  assert.deepEqual(calls[0],{version:"v",action:"list",dir:""});
  assert.equal(main.querySelectorAll(".ft-entry")[1].querySelector("button"),null);
  await click(".ft-entry button");
  assert.equal(calls[1].dir,"docs");
  await click(".ft-path button");
  assert.equal(calls[2].dir,"");
  await click(".transfer > .svc-actions button:last-child");
  assert.equal(main.querySelector(".ft-screen"),null);
  assert.equal(calls.length,3);
});

test("M1 validates SSH import before registration, rejecting duplicates and credentials", async () => {
  const {parseRegistrations} = await vite.ssrLoadModule("/src/components/Intake.tsx");
  const devices = [{address: "existing.local", port:22, protocol:"ssh"}];
  const result = parseRegistrations("A,lab.local,user\nB,pc.local,user,2222,windows,Fleet\nC,LAB.local.,other\nD,Existing.local,user\nE,user:pass@local,user\nF,pc.local,user,0", devices);
  assert.deepEqual(result.invalid, [3,4,5,6]);
  assert.equal(result.rows.length, 2);
  assert.equal(result.rows[0].port, 22);
  assert.equal(result.rows[1].group, "Fleet");
  assert.deepEqual(parseRegistrations(Array.from({ length: 51 }, (_, i) => "Lab,lab" + i + ".local,user").join("\n"), []).invalid, [51]);
});

test("monitoring center filters transitions and compares two histories without SSH", async t => {
  const { AlertStrip } = await vite.ssrLoadModule("/src/components/Watch.tsx");
  const { default: Chart } = await vite.ssrLoadModule("/src/components/ResourceChart.tsx");
  const dom = new JSDOM("<main></main>", {url:"http://console.example"});
  Object.assign(globalThis,{window:dom.window,document:dom.window.document,IS_REACT_ACT_ENVIRONMENT:true});
  const {createRoot}=await import("react-dom/client");
  const main=document.querySelector("main");
  const root=createRoot(main);
  t.after(async()=>{
    await act(()=>root.unmount());
    dom.window.close();
    for(const key of ["window","document","IS_REACT_ACT_ENVIRONMENT"]) delete globalThis[key];
  });
  const devices=[{id:"one",alias:"Desk",inspectionCard:{}},{id:"two",alias:"Laptop",inspectionCard:{}}];
  const calls=[];
  const now=Date.now();
  t.mock.method(globalThis,"fetch", async(url, init)=>{
    calls.push([url,init.method]);
    if(url==="/api/local/alerts") return Response.json([
      {device:"one",id:"a",key:"link",at:now,level:"critical",raised:true},
      {device:"two",id:"b",key:"link",at:now,level:"recovered",raised:false},
    ]);
    if(url==="/api/local/devices") return Response.json({devices,inspections:{one:{},two:{}}});
    const v=url.includes("/two/")?50:20;
    return Response.json({end:now,step:60000,series:{read:[{at:now,min:v,max:v,last:v,mean:v,count:1}]}});
  });
  await act(()=>root.render(createElement(AlertStrip,{devices})));
  assert.equal(calls.length,0);
  await act(async()=>main.querySelector(".ht-center button").click());
  assert.equal(main.querySelectorAll(".ht-feed > div").length,2);
  const select=async(selector,value)=>act(async()=>{
    const el=main.querySelector(selector);
    el.value=value;
    el.dispatchEvent(new dom.window.Event("change",{bubbles:true}));
  });
  await select(".ht-center select","one");
  assert.equal(main.querySelectorAll(".ht-feed > div").length,1);
  assert.match(main.querySelector(".ht-feed").textContent,/Critical.*Desk/);
  await act(()=>root.render(createElement(Chart,{id:"one",view:{settings:{systemSeconds:60}}})));
  await select(".rs-window select","two");
  assert.equal(main.querySelectorAll(".rs-screen").length,2);
  assert.match(main.textContent,/20 KiB\/s.*50 KiB\/s/);
  assert.ok(calls.every(([,method])=>!method||method==="GET"));
});

test("SFTP editor validates JSON and renders untrusted highlights as text", async () => {
  const {validConfig,highlight}=await vite.ssrLoadModule("/src/components/ConfigEditor.tsx");
  assert.equal(validConfig("a.JSON", "{"),false);
  assert.equal(validConfig("a.json",'\uFEFF{"yes":true}'),true);
  assert.equal(validConfig("a.ini","[app]\nkey=value"),true);
  assert.equal(validConfig("a.ini","[bad\nvalue=123"),false);
  assert.equal(validConfig("a.ini","[app]\nmissing"),false);
  assert.equal(validConfig("a.yaml","net:\n  port: 80\n---\non: true"),true);
  assert.equal(validConfig("a.yml","net: [123"),false);
  assert.equal(validConfig("a.toml",'[app]\nname="test"'),true);
  assert.equal(validConfig("a.toml","[app]\nname="),false);
  assert.equal(validConfig("a.conf","not ini"),true);
  const result=renderToStaticMarkup(createElement("pre",{},highlight("data=<script>alert(1)</script>")));
  assert.ok(!result.includes("<script>"));
  assert.match(result,/&lt;script&gt;/);
});

test("settings keep actions local and hide keyring details, global shortcut respects editors",async t=>{
 const {default:Settings,GlobalTools}=await vite.ssrLoadModule("/src/components/Settings.tsx");
 const {Preferences}=await vite.ssrLoadModule("/src/components/preferences.ts");
 const dom=new JSDOM("<main></main><textarea></textarea>",{url:"http://console.example"});
 Object.assign(globalThis,{window:dom.window,document:dom.window.document,IS_REACT_ACT_ENVIRONMENT:true});
 const {createRoot}=await import("react-dom/client");
 const main=document.querySelector("main");
 const root=createRoot(main);
 t.after(async()=>{
  await act(()=>root.unmount());
  dom.window.close();
  for(const key of ["window","document","IS_REACT_ACT_ENVIRONMENT"]) delete globalThis[key];
 });
 const actions=[];
 const props={devices:[{id:"one",alias:"Studio",code:"node-abc",inspectionCard:{tags:"specimen"}}],openDevice:d=>actions.push(d.id),navigate:x=>actions.push(x)};
 const calls=[];
 t.mock.method(globalThis,"fetch",async(url,init)=>{
  calls.push([url,init.method]);
  return Response.json({buildVersion:"0.3.0-dev",keyring:{available:true,reason:"private-reason"},policyVersion:"private-policy"});
 });
 await act(()=>root.render(createElement(GlobalTools,props)));
 const shortcut=async()=>act(async()=>document.dispatchEvent(new dom.window.KeyboardEvent("keydown",{key:"k",ctrlKey:true,bubbles:true})));
 document.querySelector("textarea").focus();
 await shortcut();
 assert.equal(main.querySelector(".ht-palette"),null);
 document.activeElement.blur();
 await shortcut();
 assert.equal(main.querySelector("input"),document.activeElement);
 await act(async()=>main.querySelector(".ht-find-results button").click());
 assert.deepEqual(actions,["one"]);
 assert.equal(calls.length,0);
 const prefs={theme:"dark",motion:"on",language:"en",setMotion:m=>actions.push(m)};
 await act(()=>root.render(createElement(Preferences.Provider,{value:prefs},createElement(Settings,props))));
 await act(async()=>main.querySelector("fieldset:last-child button:nth-of-type(2)").click());
 assert.deepEqual(actions,["one","calm"]);
 assert.equal(main.querySelectorAll("select option").length,10);
 assert.match(main.textContent,/0.3.0-dev/);
 assert.doesNotMatch(main.textContent,/private-/);
 assert.equal(calls.length,1);
 assert.equal(calls[0][0],"/api/status");
 assert.ok(!calls[0][1]||calls[0][1]==="GET");
});

test("M1 rotating an SSH key requires explicit confirmation bound to the current key", async t => {
  const { Intake } = await vite.ssrLoadModule("/src/components/Intake.tsx");
  const dom = new JSDOM("<main></main>", { url: "http://console.example" });
  const calls = [];
  const oldFetch = globalThis.fetch;
  Object.assign(globalThis, {
    window: dom.window,
    document: dom.window.document,
    IS_REACT_ACT_ENVIRONMENT: true,
    fetch: async (path, init) => {
      calls.push([path, init.method, JSON.parse(init.body)]);
      return { ok: true, json: async () => ({verified:true}) };
    },
  });
  const {createRoot} = await import("react-dom/client");
  const main = dom.window.document.querySelector("main");
  const root = createRoot(main);
  t.after(async () => {
    await act(() => root.unmount());
    dom.window.close();
    globalThis.fetch = oldFetch;
    for (const name of ["window", "document", "IS_REACT_ACT_ENVIRONMENT"]) delete globalThis[name];
  });
  const render = (publicKey) => act(() => root.render(createElement(Intake, {
    devices:[{id:"fixture",alias:"Lab",code:"node-123",protocol:"ssh",credentialStatus:"stored",adoption:"managed",
      address:"lab.local",port:22,username:"user",hostKeyFingerprint:"verified",publicKey}],
    busy:false,act:fn=>fn(),
  })));
  await render("first");
  const section = main.querySelectorAll("details")[1];
  const rotate = () => act(() => section.querySelector(".field button").click());
  await rotate();
  assert.ok(section.querySelector(".btn-primary"));
  await render("changed");
  assert.equal(section.querySelector(".btn-primary"), null);
  await rotate();
  assert.deepEqual(calls, []);
  await act(async () => section.querySelector(".btn-primary").click());
  assert.deepEqual(calls, [["/api/local/devices/fixture/rotate-key","POST",
    {confirm:true,fingerprint:"verified",publicKey:"changed"}]]);
});

test("M1 candidate review limits merges to untrusted matching observations", async () => {
  const { candidateConflicts } = await vite.ssrLoadModule("/src/components/CandidateReview.tsx");
  const sample = { id:"first", hostname:"Lab.local.", address:"192.0.2.4", protocolHint:"ssh", state:"pending" };
  const peers = [
    { ...sample,id:"different",hostname:"other",address:"192.0.2.3" },
    { ...sample,id:"ignored",state:"ignored" },
    { ...sample,id:"adopted",state:"adopted" },
    { ...sample,id:"android",protocolHint:"adb-tls" },
    { ...sample,id:"second",hostname:"lab.local",address:"192.0.2.6" },
  ];
  assert.deepEqual(candidateConflicts([sample,...peers]).map(([a,b])=>[a.id,b.id]),[["first","second"]]);
});

test("M1 credential maintenance clears secrets on cancellation and requires fresh confirmation", async t=>{
  const { CredentialMaintenance } = await vite.ssrLoadModule("/src/components/CredentialMaintenance.tsx");
  const dom = new JSDOM("<main></main>", { url:"http://console.example" });
  const calls=[];
  const oldFetch=globalThis.fetch;
  Object.assign(globalThis,{window:dom.window,document:dom.window.document,IS_REACT_ACT_ENVIRONMENT:true,
    fetch:async(path,init)=>{
      calls.push([path,JSON.parse(init.body)]);
      return {ok:true,json:async()=>({verified:true})};
    },
  });
  const {createRoot}=await import("react-dom/client");
  const main=document.querySelector("main");
  const root=createRoot(main);
  t.after(async()=>{
    await act(()=>root.unmount());
    dom.window.close();
    globalThis.fetch=oldFetch;
    for (const k of ["window","document","IS_REACT_ACT_ENVIRONMENT"]) delete globalThis[k];
  });
  const device={id:"fixture",username:"root",protocol:"ssh",adoption:"managed",address:"fixture.example",port:22,
    publicKey:"key",hostKeyFingerprint:"known",credentialStatus:"stored"};
  await act(()=>root.render(createElement(CredentialMaintenance,{device,busy:false,act:fn=>fn()})));
  const setValue=async (value)=>act(()=>{
    const input=main.querySelector("input[type=password]");
    Object.getOwnPropertyDescriptor(dom.window.HTMLInputElement.prototype,"value").set.call(input,value);
    input.dispatchEvent(new dom.window.Event("input",{bubbles:true}));
  });
  const click=async (i)=>act(async()=>main.querySelectorAll("button")[i].click());
  await click(1);
  await setValue("fixture");
  const original=main.querySelector("input[type=password]");
  await click(0);
  assert.equal(original.value,"");
  assert.deepEqual(calls,[]);
  await click(1);
  await setValue("fixture");
  const check=()=>act(()=>main.querySelector("input[type=checkbox]").click());
  await check();
  await setValue("other");
  assert.equal(main.querySelector(".btn-primary").disabled,true);
  await check();
  await click(1);
  assert.deepEqual(calls,[["/api/local/devices/fixture/maintain-ssh",{
    confirm:true,address:"fixture.example",port:22,username:"root",fingerprint:"known",publicKey:"key",password:"other",
  }]]);
});

test("M5 owner schedules scope once and reviews each service separately", async t => {
  const { default:Tasks } = await vite.ssrLoadModule("/src/components/Tasks.tsx");
  const dom = new JSDOM("<main></main>", { url: "http://console.example" });
  const calls = [];
  const oldFetch = globalThis.fetch;
  const devices = ["one","two"].map(id=>({id,alias:id,code:id,protocol:"ssh",adoption:"managed",osFamily:"linux",
    address:id+".example",port:22,username:"user",inspectionCard:{version:"v",taskOptions:["system_health"]}}));
  Object.assign(globalThis, {
    window: dom.window,
    document: dom.window.document,
    IS_REACT_ACT_ENVIRONMENT: true,
    fetch: async (path, init) => {
      const body=init?.body && JSON.parse(init.body);
      if(body)calls.push([path,body]);
      const json = path==="/api/local/tasks" ? {tasks:[],plans:[]} :
        path==="/api/local/device-policies" ? {policies:devices.map(d=>({deviceId:d.id,allowedServices:["fixture.service"]}))} :
        path.endsWith("/services") ? (body.confirm ? {outcome:"verified"} : {outcome:"preview",token:"sample",state:"active"}) : {};
      return {ok:true,json:async()=>json};
    },
  });
  const {createRoot} = await import("react-dom/client");
  const main = dom.window.document.querySelector("main");
  const root = createRoot(main);
  t.after(async () => {
    await act(() => root.unmount());
    dom.window.close();
    globalThis.fetch = oldFetch;
    for (const name of ["window", "document", "IS_REACT_ACT_ENVIRONMENT"]) delete globalThis[name];
  });
  const render=()=>act(async()=>root.render(createElement(Tasks,{devices,disabled:false})));
  const click=selector=>act(async()=>main.querySelector(selector).click());
  const select=async()=>{for(const input of main.querySelectorAll(".job-choices input"))await act(async()=>input.click())};
  await render();
  await click(".task-center article button");
  await select();
  assert.deepEqual(calls,[]);
  await click(".plan-options button");
  assert.deepEqual(calls,[["/api/local/tasks",{action:"schedule",minutes:1440,startAt:0,operation:"system_health",
    versions:{one:"v",two:"v"},order:["one","two"],parallel:1,stopOnFailure:true}]]);
  await select();
  await click(".plan-batch button");
  assert.equal(main.querySelectorAll(".plan-batch section select").length,2);
  for(const s of main.querySelectorAll(".plan-batch section select"))await act(async()=>{
    s.value="fixture.service";
    s.dispatchEvent(new dom.window.Event("change",{bubbles:true}));
  });
  await click(".plan-batch > button");
  assert.equal(calls.length,3);
  assert.deepEqual(calls.slice(1).map(([,b])=>b.confirm),["",""]);
  await click(".plan-batch .btn-primary");
  assert.equal(calls.length,4);
  assert.deepEqual(calls[3],["/api/local/devices/one/services",{action:"restart",version:"v",name:"fixture.service",confirm:"sample"}]);
  assert.equal(main.querySelectorAll(".plan-batch .btn-primary").length,1);
  devices[1].inspectionCard.version="changed";
  await render();
  assert.equal(main.querySelectorAll(".plan-batch .btn-primary").length,0);
  assert.equal(calls.length,4);
});

test("Agent file review renders untrusted text and only confirms the displayed ticket", async t => {
  const { default: FileProposals } = await vite.ssrLoadModule("/src/components/FileProposals.tsx");
  const dom = new JSDOM("<main></main>", { url: "http://console.example" });
  Object.assign(globalThis, { window: dom.window, document: dom.window.document, IS_REACT_ACT_ENVIRONMENT: true });
  const { createRoot } = await import("react-dom/client");
  const main = document.querySelector("main");
  const root = createRoot(main);
  t.after(async () => {
    await act(() => root.unmount());
    dom.window.close();
    for (const key of ["window", "document", "IS_REACT_ACT_ENVIRONMENT"]) delete globalThis[key];
  });
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    assert.equal(url, "/api/local/file-proposals");
    const q = JSON.parse(init.body);
    calls.push(q);
    return Response.json(q.action === "preview" ? {status:"preview",token:"once",after:"<img src='x'>"} : {status:"completed"});
  });
  const rows = ["r1", "r2"].map((id) => ({id, client:"a",device:"d",operation:"file_upload",target:"/config/example.txt",expires:"2026-12-29T00:00:00Z"}));
  await act(() => root.render(createElement(FileProposals,{rows, refresh:()=>{}})));
  assert.equal(calls.length,0);
  assert.equal(main.querySelector(".btn-primary"),null);
  await act(async () => main.querySelector("button").click());
  assert.equal(main.querySelector("pre").textContent,"<img src='x'>");
  assert.equal(main.querySelector("img"),null);
  assert.equal(main.querySelectorAll(".btn-primary").length,1);
  await act(async () => main.querySelector(".btn-primary").click());
  assert.deepEqual(calls,[{id:"r1",action:"preview"},{id:"r1",action:"confirm",token:"once"}]);
  assert.equal(main.querySelector(".btn-primary"),null);
});

test("M5 opt-in notifications report only new completions without revealing task data", async t => {
 const {default:Tasks}=await vite.ssrLoadModule("/src/components/Tasks.tsx");
 const dom=new JSDOM("<main></main>",{url:"http://console.example"});
 const oldFetch=globalThis.fetch,oldNotification=globalThis.Notification;
 const messages=[];
 let poll,state="running";
 dom.window.setTimeout=cb=>{poll=cb;return 1};
 Object.assign(globalThis,{
  window:dom.window,document:dom.window.document,IS_REACT_ACT_ENVIRONMENT:true,
  Notification:class {
   static permission="granted";
   static async requestPermission(){return this.permission}
   constructor(title,opts){messages.push([title,opts])}
  },
  fetch:async()=>({ok:true,json:async()=>({tasks:[{id:"task-example",state,started:new Date().toISOString(),caller:"secret-caller",
   targets:[{code:"secret-device",state}]}],plans:[]})})
 });
 const {createRoot}=await import("react-dom/client");
 const main=dom.window.document.querySelector("main");
 const root=createRoot(main);
 t.after(async()=>{
  await act(()=>root.unmount());
  dom.window.close();
  globalThis.fetch=oldFetch;
  if(oldNotification)globalThis.Notification=oldNotification;else delete globalThis.Notification;
  for(const name of ["window","document","IS_REACT_ACT_ENVIRONMENT"])delete globalThis[name];
 });
 await act(async()=>root.render(createElement(Tasks,{devices:[],disabled:false})));
 assert.deepEqual(messages,[]);
 await act(async()=>main.querySelector(".plan-batch + article input").click());
 assert.deepEqual(messages,[]);
 state="success";
 await act(async()=>poll());
 await act(async()=>poll());
 assert.equal(messages.length,1);
 assert.match(messages[0][1].body,/task-example/);
 assert.doesNotMatch(JSON.stringify(messages),/secret-/);
});

test("M7 platform reads bind the displayed endpoint and never auto-probe or offer writes", async t => {
  const { default: PlatformReads } = await vite.ssrLoadModule("/src/components/PlatformReads.tsx");
  const dom = new JSDOM("<main></main>", { url: "http://console.example" });
  Object.assign(globalThis, { window: dom.window, document: dom.window.document, IS_REACT_ACT_ENVIRONMENT: true });
  const { createRoot } = await import("react-dom/client");
  const main = document.querySelector("main");
  const root = createRoot(main);
  t.after(async () => {
    await act(() => root.unmount());
    dom.window.close();
    for (const k of ["window", "document", "IS_REACT_ACT_ENVIRONMENT"]) delete globalThis[k];
  });
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    if (url === "/api/session") return Response.json({mode:"local",csrfToken:"fixture"});
    assert.equal(url, "/api/local/devices/lab/platform-read");
    const q = JSON.parse(init.body);
    calls.push(q);
    if (q.action === "inspect") return Response.json({outcome:"ok",cores:4,memoryMiB:8092,uptime:15,tools:["PowerShell","SFTP"]});
    if (q.action === "services") return Response.json({outcome:"ok",services:[{name:"Spooler",state:"active"}]});
    return Response.json({outcome:"ok",files:{entries:[{name:"<img>",kind:"blocked"}]}});
  });
  const device = {id:"lab",address:"desktop.example",port:22,protocol:"ssh",osFamily:"windows",username:"demo",hostKeyFingerprint:"synthetic",updatedAt:"2026-01-01T00:00:00Z"};
  const show = (device) => root.render(createElement(PlatformReads,{key:device.protocol,device,busy:false,act:run=>run()}));
  await act(() => show(device));
  assert.equal(calls.length,0);
  const buttons=main.querySelectorAll("button");
  assert.equal(buttons.length,3);
  await act(async () => buttons[0].click());
  assert.match(main.textContent,/8092 MiB/);
  assert.match(main.textContent,/PowerShell/);
  assert.equal(calls[0].fingerprint,"synthetic");
  assert.equal(calls[0].updatedAt,device.updatedAt);
  await act(async () => buttons[1].click());
  assert.match(main.textContent,/Spooler/);
  assert.equal(main.querySelectorAll("button").length,3);
  await act(async () => buttons[2].click());
  assert.equal(main.querySelector("img"),null);
  assert.match(main.textContent,/<img>/);
  await act(() => show({...device,protocol:"adb-tls",osFamily:"android"}));
  assert.equal(main.querySelectorAll("button").length,2);
  assert.match(main.textContent,/Download\/HomeTower/);
  assert.deepEqual(calls.map(c=>c.action),["inspect","services","list"]);
});

test("Android pairing masks and clears the code, keeps verification separate and refuses unsafe states", async t => {
  const { default: Guide } = await vite.ssrLoadModule("/src/components/TakeoverWizard.tsx");
  const dom = new JSDOM("<main></main>", { url: "http://console.example" });
  const globals = { window: dom.window, document: dom.window.document, IS_REACT_ACT_ENVIRONMENT: true };
  Object.assign(globalThis, globals);
  const { createRoot } = await import("react-dom/client");
  const main = document.querySelector("main");
  const root = createRoot(main);
  t.after(async () => {
    await act(() => root.unmount());
    dom.window.close();
    for (const key of Object.keys(globals)) delete globalThis[key];
  });
  const secret = "028647";
  const send = t.mock.method(globalThis, "fetch", async () => Response.json({ error: secret }, { status: 409 }));
  const verify = t.mock.fn();
  const wizard = { deviceId: "android", address: "192.0.2.1", port: 32110, osFamily: "android",
    protocol: "adb-tls", resumeAvailable: true, hostKeyFingerprint: "confirmed" };
  const confirm = t.mock.fn();
  const render = changes => act(() => root.render(createElement(Guide, {
    wizard: { ...wizard, ...changes }, onVerify: verify, busy: false,
    identity: { device: { ...wizard, id: "android", adoption: "pending_verify", hostKeyFingerprint: "",
      observedAlgorithm: "x509-spki-sha256", observedFingerprint: "confirmed", reachability: "online",
      observedAt: new Date().toISOString() }, confirm, probe: assert.fail },
  })));
  await render({ hostKeyFingerprint: "" });
  assert.equal(confirm.mock.callCount(), 0);
  await act(async () => main.querySelector(".ssh-identity .fingerprint button").click());
  assert.deepEqual(confirm.mock.calls[0].arguments, ["android", "x509-spki-sha256", "confirmed"]);
  for (const overrides of [{ paused: true }, { protocol: "adb-tcp" }, { hostKeyFingerprint: "" },
    { resumeAvailable: false }, { connectionVerified: true },
    { steps: [{ key: "fingerprint_verified", status: "blocked" }] }]) {
    await render(overrides);
    assert.equal(main.querySelector(".android-pair"), null);
  }
  await render({});
  const [port, pin] = main.querySelectorAll(".android-pair input");
  assert.equal(pin.type, "password");
  assert.equal(pin.autocomplete, "off");
  const edit = (el, value) => act(() => {
    Object.getOwnPropertyDescriptor(dom.window.HTMLInputElement.prototype, "value").set.call(el, value);
    el.dispatchEvent(new dom.window.Event("input", { bubbles: true }));
  });
  const submit = main.querySelector(".android-pair .btn-primary");
  await edit(port, String(wizard.port));
  await edit(pin, secret);
  assert.ok(submit.disabled);
  await edit(port, "41120");
  for (const invalid of ["", "12345", "12345x"]) {
    await edit(pin, invalid);
    assert.ok(submit.disabled);
  }
  await edit(pin, secret);
  assert.ok(!submit.disabled);
  assert.equal(send.mock.callCount(), 0);
  await act(async () => submit.click());
  assert.equal(pin.value, "");
  assert.ok(!main.innerHTML.includes(secret));
  const [url, request] = send.mock.calls[0].arguments;
  assert.equal(url, "/api/local/devices/android/android-pair");
  assert.equal(request.redirect, "error");
  assert.deepEqual(JSON.parse(request.body), { code: secret, pairingPort: 41120, confirm: true, expectedFingerprint: "confirmed" });
  send.mock.mockImplementation(async () => Response.json({ paired: true }));
  await edit(pin, secret);
  await act(async () => submit.click());
  assert.equal(main.querySelector(".android-pair [role=status]").textContent, translate("en", "androidPair.done"));
  assert.equal(verify.mock.callCount(), 0);
  await act(async () => main.querySelector(".android-pair button").click());
  assert.equal(verify.mock.callCount(), 1);
});

test("M7 desktop owner controls bind previews and confirmations to the displayed endpoint", async t => {
  const { default: PlatformReads } = await vite.ssrLoadModule("/src/components/PlatformReads.tsx");
  const dom = new JSDOM("<main></main>", { url: "http://console.example" });
  Object.assign(globalThis, { window: dom.window, document: dom.window.document, IS_REACT_ACT_ENVIRONMENT: true });
  dom.window.HTMLElement.prototype.scrollIntoView = () => {};
  const { createRoot } = await import("react-dom/client");
  const main = document.querySelector("main");
  const root = createRoot(main);
  t.after(async () => {
    await act(() => root.unmount());
    dom.window.close();
    for (const k of ["window", "document", "IS_REACT_ACT_ENVIRONMENT"]) delete globalThis[k];
  });
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    if (url === "/api/session") return Response.json({mode:"local",csrfToken:"fixture"});
    const q = JSON.parse(init.body);
    calls.push({url, ...q});
    if (url.endsWith("/services")) {
      if (q.action === "list") return Response.json({outcome:"listed",rows:[{name:"demo",state:"inactive"}]});
      if (q.action === "status") return Response.json({outcome:"checked",state:"active"});
      return Response.json(q.confirm ? {outcome:"verified",state:"active"} : {outcome:"preview",state:"active",token:"service-ticket"});
    }
    if (q.action === "list") return Response.json({outcome:"ok", entries:[{kind:"file",name:"report.txt",size:8,modified:0}]});
    return Response.json(q.confirm ? {outcome:"ok"} : {outcome:"preview",before:8,token:"file-ticket"});
  });
  const click = selector => act(async () => main.querySelector(selector).click());
  for (const osFamily of ["macos", "windows"]) {
    const device = {id:"lab",alias:"Lab",address:"desktop.example",port:22,protocol:"ssh",osFamily,username:"demo",hostKeyFingerprint:"synthetic",updatedAt:"2026-01-01T00:00:00Z"};
    await act(() => root.render(createElement(PlatformReads, {key:osFamily,device,names:["demo"],version:"rev",busy:false,act:run=>run()})));
    assert.equal(calls.length,0);
    assert.equal(main.querySelector(".transfer select"),null);
    if (osFamily === "macos") {
      await click(".svc[data-phase] .svc-head button");
      assert.equal(main.querySelector(".svc-list .svc-row").dataset.state,"1");
      assert.equal(main.querySelector(".svc[data-phase] .svc-row").dataset.state,"4");
      assert.equal(calls.pop().action,"list");
    }
    await click(".svc-query");
    await click(".svc-result .svc-actions button:last-child");
    assert.match(main.querySelector(".svc-result").textContent,/Lab.*demo/);
    if (osFamily === "macos") assert.match(main.querySelector(".svc-result").textContent,/system\/demo/);
    assert.equal(calls[1].confirm,"");
    await click(".svc-result .svc-confirm button:last-child");
    assert.equal(calls[2].confirm,"service-ticket");
    await click(".transfer > .svc-actions button");
    await click(".transfer .ft-entry .ft-warn");
    assert.match(main.querySelector(".transfer .svc-confirm").textContent,/report.txt/);
    assert.equal(calls[4].confirm,undefined);
    await click(".transfer .svc-confirm button:last-child");
    assert.equal(calls[5].confirm,"file-ticket");
    assert.deepEqual(calls.map(q=>q.action),["status","restart","restart","list","delete","delete"]);
    for (const [i,q] of calls.entries()) {
      assert.equal(q.url,"/api/local/devices/lab/"+(i<3?"services":"sftp"));
      assert.equal(q.version,"rev");
      assert.deepEqual(q.desktop,{address:device.address,port:22,username:"demo",osFamily,updatedAt:device.updatedAt,fingerprint:"synthetic",protocol:"ssh"});
    }
    calls.length=0;
  }
});

test("M4 owner sees the request purpose twice and must confirm the original ID", async t => {
  const { default: Team } = await vite.ssrLoadModule("/src/components/Team.tsx");
  const dom = new JSDOM("<main></main>", { url: "http://console.example" });
  Object.assign(globalThis, { window: dom.window, document: dom.window.document, IS_REACT_ACT_ENVIRONMENT: true });
  const { createRoot } = await import("react-dom/client");
  const main = document.querySelector("main");
  const root = createRoot(main);
  t.after(async () => {
    await act(() => root.unmount());
    dom.window.close();
    for (const k of ["window", "document", "IS_REACT_ACT_ENVIRONMENT"]) delete globalThis[k];
  });
  const received = [];
  const pending = [{id:"r1",client:"c",device:"d",operation:"system_health",purpose:"diagnosis",expires:"2099-01-01T00:00:00Z"}];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    if (url === "/api/session") return Response.json({mode:"local",csrfToken:"fixture"});
    assert.equal(url, "/api/local/team");
    if (init?.body) {
      received.push(JSON.parse(init.body));
      return Response.json({changed:1});
    }
    return Response.json({pending:received.length ? [] : pending,version:"rev",stats:[]});
  });
  await act(async () => root.render(createElement(Team, {
    clients:[{id:"c",code:"client",displayName:"Demo"}],
    devices:[{id:"d",alias:"Test",code:"node",adoption:"managed",osFamily:"linux",protocol:"ssh"}],
    grants:[],busy:false,refresh:async () => true,
  })));
  const purpose = translate("en", "team.purpose.diagnosis");
  assert.ok(main.querySelector(".team-line").textContent.includes(purpose));
  await act(async () => main.querySelector(".team-line button:last-child").click());
  assert.ok(main.querySelector(".cmd-review").textContent.includes(purpose));
  assert.equal(received.length,0);
  await act(async () => main.querySelector(".cmd-review button:last-child").click());
  assert.equal(received.length,1);
  assert.equal(received[0].id,"r1");
  assert.equal(received[0].action,"approve");
  assert.equal(received[0].purpose,undefined);
});
