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
        grants: [],
        policies: [],
        devices: [device],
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
    assert.equal(nav.querySelectorAll("button").length, local ? 7 : 5);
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

test("pinning changes roster order without switching the inspected device", async () => {
  const { Fleet } = await vite.ssrLoadModule("/src/components/Fleet.tsx");
  const devices = ["a", "b"].map(id => ({
    id, alias: "phone " + id, adoption: "managed", reachability: "online", code: id, address: "example",
  }));
  const props = {
    devices, query: "", search: assert.fail, render: d => createElement("output", null, d.id),
    kind: () => undefined, busy: false, selected: "a", choose: assert.fail, pins: ["b"], pin: assert.fail,
  };
  const view = JSDOM.fragment(renderToStaticMarkup(createElement(Fleet, props)));
  assert.equal(view.querySelector(".unit b").textContent, "★ phone b");
  assert.equal(view.querySelector(".unit[aria-pressed=true] b").textContent, "phone a");
  assert.equal(view.querySelector("output").textContent, "a");
  assert.equal(view.querySelectorAll(".inspect").length, 1);
  const empty = JSDOM.fragment(renderToStaticMarkup(createElement(Fleet, { ...props, devices: [], empty: "No match" })));
  assert.equal(empty.querySelector(".empty").textContent, "No match");
  assert.equal(empty.querySelector("output"), null);
});

test("the network switch starts on the list and does not mount the network diagram", async () => {
  const { Overview } = await vite.ssrLoadModule("/src/components/Workspace.tsx");
  const props = { local: true, pending: 0, online: 0, total: 0, navigate: assert.fail };
  const view = JSDOM.fragment(renderToStaticMarkup(createElement(Overview, props, createElement("svg"))));
  assert.equal(view.querySelector(".map-switch").getAttribute("aria-pressed"), "false");
  assert.equal(view.querySelector(".chart"), null);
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
    devices, query: "", search: assert.fail, render: assert.fail,
    kind: d => d.platform, busy: false, selected: "8", choose: assert.fail, pins: [], pin: assert.fail,
    beacon: { day:false, motion:true, stopped:true, discover:assert.fail, scan:assert.fail, list:assert.fail },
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

test("the isolated lighthouse retains a separated 3D lattice without halo, pedestal or sea", async () => {
  const { lattice, project, colourCount } = await vite.ssrLoadModule("/src/beacon/prism.ts");
  const frame = { time: 0, yaw: -0.31, boot: 1, pulse: 1, pure: true, live: true };
  for (const pitch of [6.25, 9, 12]) {
    const points = lattice(pitch);
    const draw = (overrides) => {
      const dots = [];
      project(points, { ...frame, ...overrides }, (x, y, hue, power) => {
        assert.ok(Math.abs(x) < 290 && y > 0 && y < 1000);
        assert.ok(Number.isInteger(hue) && hue >= 0 && hue < colourCount);
        assert.ok(power > 0 && power < 3);
        dots.push([x, y]);
      });
      return dots;
    };
    const isolated = draw({});
    assert.ok(isolated.length > 1500);
    assert.ok(isolated.every(([x]) => Math.abs(x) < 175));
    for (const [lo, hi] of [[12, 90], [110, 180], [210, 250], [300, 350], [470, 600], [830, 912]]) {
      assert.ok(isolated.some(([, y]) => y >= lo && y <= hi));
    }
    assert.ok(draw({ pure: false }).some(([x]) => Math.abs(x) > 220));
    assert.deepEqual(draw({ pure: false, live: false }), isolated);
    assert.deepEqual(draw({}), isolated);
    assert.notDeepEqual(draw({ yaw: 0.43 }), isolated);
    for (const boot of [0, 0.3, 0.76, 1]) draw({ pure: false, time: 2.7, pulse: 0.4, boot });
  }
});

test("the dense tower moves independently and clears the water rings at every phase", async () => {
  const { stage } = await vite.ssrLoadModule("/src/beacon/optics.ts");
  const { lattice, samplePitch, project } = await vite.ssrLoadModule("/src/beacon/prism.ts");
  for (const [w, h] of [[320, 302], [390, 551], [620, 793], [1440, 673], [1920, 827]]) {
    const { height, span, base } = stage(w, h, 0, false);
    const pitch = samplePitch(height, 1);
    const dots = lattice(pitch, span);
    assert.ok(samplePitch(height, 1.7) <= pitch);
    if (w === 1440) {
      assert.ok(pitch * height / 1000 < 3);
      assert.ok(height * span * 0.34 > 250);
    }
    const offsets = [];
    for (const time of [0, 1.2, 2.6, 3.9, 5.2]) {
      const scene = stage(w, h, time, false);
      offsets.push(scene.top);
      assert.equal(scene.base, base);
      let highest = h, lowest = 0;
      project(dots, { time, yaw: time, boot: 1, pure: true, live: true, pulse: 1 }, (_, y) => {
        const pixel = scene.top + y * height / 1000;
        highest = Math.min(highest, pixel);
        lowest = Math.max(lowest, pixel);
      });
      assert.ok(highest > 0);
      assert.ok(lowest < base - 0.052 * height, "a visible gap must remain above the emitter");
    }
    assert.ok(Math.max(...offsets) - Math.min(...offsets) > 0.012 * height);
    assert.deepEqual(stage(w, h, 0, true), stage(w, h, 1.2, true));
  }
});

test("the fallback ocean animates discrete samples without a GPU context", async () => {
  const { fallbackSea } = await vite.ssrLoadModule("/src/beacon/field.ts");
  function water(time) {
    const samples = [];
    const context = {
      save() {}, restore() {},
      fillRect(x, y, w, h) {
        assert.ok(Number.isFinite(x + y) && w < 3 && h < 3);
        samples.push(y);
      },
    };
    fallbackSea(context, 390, 551, time, false);
    return samples;
  }
  const still = water(0);
  assert.ok(still.length > 1000);
  assert.deepEqual(water(0), still);
  assert.notDeepEqual(water(1), still);
});

test("the projected strokes leave a gap over the water, even as the field turns", async () => {
  const { lattice, project, samplePitch } = await vite.ssrLoadModule("/src/beacon/prism.ts");
  const { stage } = await vite.ssrLoadModule("/src/beacon/optics.ts");
  for (const [w, h] of [[320, 302], [390, 551], [768, 900], [1440, 673]]) {
    const { height, span } = stage(w, h, 0, false);
    const dots = lattice(samplePitch(height, 1), span);
    for (const [yaw, time] of [[-0.49, 0], [-0.12, 1.9], [0.25, 3.8]]) {
      let left = 0, gap = 0, right = 0;
      project(dots, { pure: true, time, boot: 1, pulse: 1, live: true, yaw }, (x, y, _, power) => {
        if (power < 0.21 || y < 721 || y > 830) return;
        if (x < -40) left++;
        else if (x > 40) right++;
        else gap++;
      });
      assert.ok(left > 50 && right > 50, "both tails stay visible");
      assert.ok(gap < (left + right) * 0.25, "the gap must not fill into a solid pedestal");
    }
  }
});

test("the source charges before a pulse leaves for the selected device", async () => {
  const { signal } = await vite.ssrLoadModule("/src/beacon/optics.ts");
  assert.deepEqual(signal(0), { rise: 0, charge: 0, flight: 0 });
  assert.ok(signal(0.3).rise > 0 && signal(0.3).flight === 0);
  assert.equal(signal(0.62).charge, 1);
  assert.equal(signal(0.62).flight, 0);
  assert.ok(signal(0.8).flight > 0 && signal(0.8).flight < 1);
  assert.deepEqual(signal(1), { rise: 1, charge: 0, flight: 1 });
});
