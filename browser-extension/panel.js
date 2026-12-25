const SERVICE = "http://127.0.0.1:8793";
const SITES = {
  "chatgpt.com": "ChatGPT", "claude.ai": "Claude",
  "gemini.google.com": "Gemini", "chat.deepseek.com": "DeepSeek"
};
const KINDS = {
  term: "保密词", party: "客户/供应商名", email: "邮箱", phone: "电话", price: "价格/金额",
  host: "网址/主机", credential: "密钥/口令", bank_card: "银行卡号", cn_id: "身份证号",
  jp_identity: "个人编号", user_id: "账号", user_path: "文件路径", drawing: "图号"
};
const INSERT_FAILED = {
  NO_INPUT: "没有在网页上找到输入框。请点一下网页的输入框再试，或用“复制”后自己粘贴。",
  NOT_EMPTY: "网页的输入框里已经有字（那些字没有经过检查）。请先清空输入框再试。",
  NOT_SAME: "放进去的内容和检查过的不完全一样。请在网页上核对；不放心就清空后用“复制”再粘贴。"
};
const $ = id => document.getElementById(id);
const show = (id, on) => { $(id).hidden = !on; };

let key = "";
let tab = null;        // the active tab when it is one of the supported sites
let current = null;    // {operation, taken: text or null, files: [{name, text}] once taken}
let generation = 0;    // any change of the source makes earlier answers stale

async function call(path, body) {
  let response;
  try {
    response = await fetch(SERVICE + path, {
      // Always POST: the service wants to see which extension is calling, and the browser
      // only says so (Origin) on requests that are not plain reads.
      method: "POST", credentials: "omit", cache: "no-store",
      headers: {"Content-Type": "application/json", Authorization: "Bearer " + key},
      body: JSON.stringify(body || {})
    });
  } catch (_) {
    throw {code: "OFFLINE", message: "连不上本机服务"};
  }
  let value = null;
  try { value = await response.json(); } catch (_) { /* answered without JSON */ }
  if (!response.ok) {
    const error = (value && value.error) || {};
    throw {code: error.code || "FAILED", message: error.message || "本机服务拒绝了这次操作"};
  }
  return value;
}

function screen(name) {
  for (const id of ["pairing", "offline", "work"]) show(id, id === name);
}

function failed(error, where) {
  if (error.code === "OFFLINE") { reset(""); screen("offline"); return; }
  if (error.code === "LOCAL_KEY") { key = ""; screen("pairing"); return; }
  $(where).textContent = error.message || "操作没有完成";
}

function reset(message) {
  generation += 1; current = null;
  show("result", false); show("confirmBox", false); show("takeBox", false);
  $("masked").textContent = ""; $("findings").textContent = ""; $("notes").replaceChildren();
  show("download", false);
  $("message").textContent = message || "";
}

async function refreshStatus() {
  const status = await call("/panel/status", {});
  $("status").textContent = "今天已取走 " + status.today + " 次（上限 " + status.dailyLimit +
    "）· 保密词 " + (status.terms + status.names) + " 条 · 代号对照 " + status.standIns + " 条";
}

async function connect() {
  if (!key) { screen("pairing"); return; }
  $("offlineMessage").textContent = "";
  try { await refreshStatus(); screen("work"); } catch (error) {
    failed(error, "offlineMessage");
    if (error.code !== "LOCAL_KEY") screen("offline");
  }
}

async function watchTab() {
  let active = null;
  try { [active] = await chrome.tabs.query({active: true, lastFocusedWindow: true}); } catch (_) { /* none */ }
  let host = "";
  try { host = new URL(active.url).hostname; } catch (_) { /* a page the extension cannot see */ }
  tab = SITES[host] ? active : null;
  $("site").textContent = tab ? SITES[host] + " · 可以直接放进输入框" : "这个网页：只能复制后自己粘贴";
  $("site").classList.toggle("ok", !!tab);
  $("insert").disabled = !tab; $("readSelection").disabled = !tab;
}

$("saveKey").addEventListener("click", async () => {
  key = $("key").value.trim(); $("key").value = "";
  await chrome.storage.local.set({localKey: key});
  await connect();
});
$("retry").addEventListener("click", connect);
$("forgetKey").addEventListener("click", async () => {
  key = ""; await chrome.storage.local.remove("localKey"); screen("pairing");
});

$("source").addEventListener("input", () => { if (current) reset("内容改过了，请重新检查。"); });

function showChecked(result) {
  current = {operation: result.operation, taken: null, files: null, isFile: !!result.files};
  $("masked").textContent = result.text + (result.cut ? "\n……（后面还有，下载的文件里是完整的）" : "");
  const parts = (result.findings || []).map(f => (KINDS[f.type] || f.type) + " " + f.count + " 处");
  $("findings").textContent = parts.length ? "已换成代号：" + parts.join("、") : "没有发现需要遮盖的内容，原样发出。";
  $("notes").replaceChildren(...(result.notes || []).map(note => {
    const item = document.createElement("li"); item.textContent = note; return item;
  }));
  $("message").textContent = result.files ? "会生成：" + result.files.join("、") : "";
  show("result", true);
  show("download", !!result.files);
  show("confirmBox", result.decision === "confirm");
  show("takeBox", result.decision !== "confirm");
}

$("check").addEventListener("click", async () => {
  reset("正在检查…");
  const mine = generation;
  try {
    const result = await call("/panel/prepare", {text: $("source").value});
    if (mine === generation) showChecked(result);
  } catch (error) {
    if (mine === generation) failed(error, "message");
  }
});

function base64(bytes) {
  let binary = "";
  for (let start = 0; start < bytes.length; start += 0x8000)
    binary += String.fromCharCode.apply(null, bytes.subarray(start, start + 0x8000));
  return btoa(binary);
}

$("pickFile").addEventListener("click", () => $("file").click());
$("file").addEventListener("change", async () => {
  const file = $("file").files[0];
  $("file").value = "";
  if (!file) return;
  if (file.size > 8 * 1024 * 1024) { reset("文件超过 8 MB，隐私盾读不了这么大的。"); return; }
  $("source").value = "";
  reset("正在读取并检查 " + file.name + " …（图片和扫描件要多等一会儿）");
  const mine = generation;
  try {
    const data = base64(new Uint8Array(await file.arrayBuffer()));
    const result = await call("/panel/file",
      {name: file.name, data, keepNumbers: $("keepNumbers").checked});
    if (mine === generation) showChecked(result);
  } catch (error) {
    if (mine === generation) failed(error, "message");
  }
});

$("approve").addEventListener("click", async () => {
  if (!current) return;
  const mine = generation;
  try {
    await call("/panel/confirm", {operation: current.operation, approve: true});
    if (mine !== generation) return;
    show("confirmBox", false); show("takeBox", true);
  } catch (error) {
    if (mine === generation) { reset(""); failed(error, "message"); }
  }
});
$("refuse").addEventListener("click", async () => {
  if (!current) return;
  const operation = current.operation;
  reset("没有发出。");
  try { await call("/panel/confirm", {operation, approve: false}); } catch (_) { /* already gone */ }
});

// The checked text leaves the panel here, once; the ledger counts it from this moment.
async function take() {
  if (!current) throw {message: "请先检查。"};
  if (current.taken === null) {
    const mine = generation, held = current;
    const result = await call("/panel/release", {operation: held.operation});
    held.taken = result.text; held.files = result.files || null;
    if (mine !== generation) throw {message: "内容改过了，请重新检查。"};
    refreshStatus().catch(() => {});
  }
  return current.taken;
}

$("copy").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(await take());
    $("message").textContent = "已复制。请粘贴到网页 AI 的输入框里。";
  } catch (error) {
    if (error.code === "SHIELD_DICTIONARY_STALE" || error.code === "SHIELD_OPERATION_NOT_FOUND") reset("");
    failed(error, "message");
  }
});

$("download").addEventListener("click", async () => {
  try {
    await take();
    for (const file of current.files || []) {
      const link = document.createElement("a");
      link.href = URL.createObjectURL(new Blob([file.text], {type: "text/plain;charset=utf-8"}));
      link.download = file.name;
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 60000);
    }
    $("message").textContent = "已保存到“下载”文件夹。把这个遮盖后的文件传给网页 AI，不要传原文件。";
  } catch (error) {
    if (error.code === "SHIELD_DICTIONARY_STALE" || error.code === "SHIELD_OPERATION_NOT_FOUND") reset("");
    failed(error, "message");
  }
});

$("insert").addEventListener("click", async () => {
  if (!tab) return;
  try {
    const text = await take();
    let outcome;
    try {
      [{result: outcome}] = await chrome.scripting.executeScript(
        {target: {tabId: tab.id}, func: putIntoPage, args: [text]});
    } catch (_) {
      outcome = {ok: false, reason: "NO_INPUT"};
    }
    $("message").textContent = outcome && outcome.ok
      ? "已放进输入框。请在网页上看一眼，然后自己按发送。"
      : INSERT_FAILED[(outcome && outcome.reason) || "NO_INPUT"];
  } catch (error) {
    if (error.code === "SHIELD_DICTIONARY_STALE" || error.code === "SHIELD_OPERATION_NOT_FOUND") reset("");
    failed(error, "message");
  }
});

$("readSelection").addEventListener("click", async () => {
  if (!tab) return;
  try {
    const [{result: text}] = await chrome.scripting.executeScript(
      {target: {tabId: tab.id}, func: selectedText});
    if (!text) { $("answerMessage").textContent = "网页上没有选中的文字。请先用鼠标选中回答。"; return; }
    $("answer").value = text; $("answerMessage").textContent = "";
    $("restore").click();
  } catch (_) {
    $("answerMessage").textContent = "没能读取。请把回答复制后粘贴到下面。";
  }
});

$("answer").addEventListener("input", () => {
  show("restored", false); show("copyRestored", false); $("answerMessage").textContent = "";
});

$("restore").addEventListener("click", async () => {
  show("restored", false); show("copyRestored", false);
  if (!$("answer").value.trim()) { $("answerMessage").textContent = "请先粘贴或读取回答。"; return; }
  try {
    const result = await call("/panel/restore", {text: $("answer").value});
    $("restored").textContent = result.text;
    show("restored", true); show("copyRestored", true);
    $("answerMessage").textContent = result.unknown
      ? "换回了 " + result.restored + " 处；还有 " + result.unknown + " 个代号不认识（可能是 AI 自己编的，或对照表已清空）。"
      : (result.restored ? "换回了 " + result.restored + " 处。" : "这段回答里没有代号。");
  } catch (error) { failed(error, "answerMessage"); }
});

$("copyRestored").addEventListener("click", async () => {
  await navigator.clipboard.writeText($("restored").textContent);
  $("answerMessage").textContent = "已复制（这是含原文的内容，不要再贴回网页 AI）。";
});

$("forget").addEventListener("click", async () => {
  if (!confirm("清空以后，以前的回答里的代号就换不回原文了。确定清空吗？")) return;
  try { await call("/panel/forget", {}); await refreshStatus(); } catch (error) { failed(error, "message"); }
});

chrome.tabs.onActivated.addListener(watchTab);
chrome.tabs.onUpdated.addListener((_, change) => { if (change.url || change.status === "complete") watchTab(); });
if (chrome.windows) chrome.windows.onFocusChanged.addListener(watchTab);

(async () => {
  key = ((await chrome.storage.local.get("localKey")).localKey) || "";
  await watchTab();
  await connect();
})();
