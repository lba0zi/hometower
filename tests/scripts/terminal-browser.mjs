import assert from "node:assert/strict";
import {createRequire} from "node:module";
import {join} from "node:path";

const {chromium} = createRequire(import.meta.url)("playwright");
const [, , url, mode] = process.argv;
assert.match(url, /^http:\/\/127\.0\.0\.1:\d+$/);
assert(["pty", "line"].includes(mode));
const browser = await chromium.launch({executablePath:process.env.HT_CHROMIUM || undefined});
try {
  const page = await browser.newPage({locale:"zh-CN",viewport:{width:1440,height:960}});
  page.setDefaultTimeout(10000);
  await page.addInitScript(()=>localStorage.setItem("hometower.lang","zh-CN"));
  const errors = [];
  page.on("pageerror",e=>errors.push(e.message));
  await page.route("**/*",route=>{
    const req=route.request(), u=new URL(req.url());
    if(u.origin===url && (req.method()==="GET" || (req.method()==="POST" &&
       (u.pathname.endsWith("/terminal") || u.pathname==="/api/local/emergency-stop"))))
      return route.continue();
    errors.push("unexpected request");
    return route.abort();
  });
  const capture=async label=>{
    if(process.env.HT_SCREEN_DIR)
      await page.screenshot({path:join(process.env.HT_SCREEN_DIR, mode+"-"+label+".png")});
  };
  await page.goto(url);
  await page.getByRole("button",{name:"设备连接图",exact:true}).click();
  await page.locator('[data-side="devices"] .cm-node').first().click();
  await page.locator(".cm-detail").getByRole("button",{name:"设备设置",exact:true}).click();
  const panel=page.locator(".ht-pty");
  const click=name=>panel.getByRole("button",{name,exact:true}).click();
  const activity=async active=>{
    await page.waitForFunction(async expected=>{
      const r=await fetch("/api/local/activity");
      return (await r.json()).operations.some(o=>o.action==="ssh_terminal")===expected;
    },active,{polling:150});
  };
  await click("打开终端");
  await click("取消");
  await activity(false);
  for(const action of ["disconnect","emergency"]){
    await click("打开终端");
    await click("确认执行一次");
    await panel.locator(".xterm-rows").getByText(/HT-TEST/).first().waitFor();
    await activity(true);
    const input=panel.locator("input.input");
    const sample="HT_ECHO_SAMPLE_"+action;
    if(mode==="line"){
      await input.fill(sample);
      await input.press("Enter");
    }else{
      assert.equal(await input.count(),0);
      await page.keyboard.type(sample);
    }
    await page.waitForFunction(text=>document.querySelector(".ht-pty .xterm-rows")?.textContent.includes(text),sample);
    await capture(action+"-active");
    if(action==="disconnect"){
      await click("断开连接");
      await panel.getByText("已断开",{exact:true}).waitFor();
    }else{
      await page.locator("button.panic").click();
      await page.locator("button.panic.stopped").waitFor();
    }
    await activity(false);
    await capture(action+"-closed");
    console.log(mode,action,"active, echo and termination verified");
  }
  assert.deepEqual(errors,[]);
} finally {await browser.close()}
