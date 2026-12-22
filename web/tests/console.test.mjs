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
