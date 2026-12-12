"use strict";

const categories = ["遊戲", "餐飲", "交通", "訂閱", "購物", "其他"];
const byId = (id) => document.getElementById(id);
const monthFilter = byId("month");
const categoryFilter = byId("category");
const stacked = byId("stacked");
const number = new Intl.NumberFormat("zh-TW", { maximumFractionDigits: 2 });
const axisNumber = new Intl.NumberFormat("zh-TW", { maximumFractionDigits: 20 });
const compactNumber = new Intl.NumberFormat("zh-TW", { maximumFractionDigits: 1 });
const signedNumber = new Intl.NumberFormat("zh-TW", { maximumFractionDigits: 2, signDisplay: "exceptZero" });
const percent = new Intl.NumberFormat("zh-TW", { style: "percent", maximumFractionDigits: 1 });
const signedPercent = new Intl.NumberFormat("zh-TW", {
  style: "percent", maximumFractionDigits: 1, signDisplay: "exceptZero",
});
const taipeiDate = new Intl.DateTimeFormat("sv-SE", { timeZone: "Asia/Taipei", dateStyle: "short" });
const money = (amount) => `${number.format(amount)} 元`;
const chartAmount = (amount, format = number) => Math.abs(amount) >= 10000
  ? `${compactNumber.format(amount / 10000)} 萬` : format.format(amount);
const dateKey = (date) => taipeiDate.format(date);
const monthLabel = (month) => `${month.slice(0, 4)} 年 ${Number(month.slice(5))} 月`;
const sum = (values) => values.reduce((total, amount) => total + amount, 0);
let ledger;

function offsetMonth(month, offset) {
  const [year, monthNumber] = month.split("-").map(Number);
  return new Date(Date.UTC(year, monthNumber - 1 + offset, 1)).toISOString().slice(0, 7);
}

function element(tag, className, value) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (value !== undefined) node.textContent = value;
  return node;
}

function categoryColor(index) {
  return `var(--category-${index + 1})`;
}

function categoryLabel(category, index) {
  const label = element("span", "category-label");
  const swatch = element("span", "swatch");
  swatch.style.backgroundColor = categoryColor(index);
  label.append(swatch, document.createTextNode(category));
  return label;
}

const decode = (value) => Uint8Array.from(atob(value), (char) => char.charCodeAt(0));

function validatePayload(payload) {
  if (payload?.version !== 2 || payload.kdf !== "PBKDF2-SHA256" || payload.cipher !== "AES-256-GCM"
      || !Number.isSafeInteger(payload.iterations) || payload.iterations < 310000
      || payload.iterations > 2000000) {
    throw new Error("不支援這個帳本的加密格式。");
  }
  const salt = decode(payload.salt);
  const iv = decode(payload.iv);
  if (salt.length !== 16 || iv.length !== 12) throw new Error("加密資料格式有誤。");
  return { salt, iv, iterations: payload.iterations, ciphertext: decode(payload.ciphertext) };
}

async function deriveKey({ salt, iterations }, password, fragment) {
  if (!validFragment(fragment)) throw new Error("請用完整書籤網址開啟");
  const material = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(`${fragment}:${password}`), "PBKDF2", false, ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", iterations, salt },
    material, { name: "AES-GCM", length: 256 }, true, ["decrypt"]
  );
}

async function decrypt({ iv, ciphertext }, key) {
  let plaintext;
  try {
    plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
  } catch {
    throw new Error("解鎖失敗。請確認密碼和完整書籤網址後再試一次。");
  }
  return JSON.parse(new TextDecoder().decode(plaintext));
}

function normalize(source) {
  if (source.version !== 1 || !Array.isArray(source.entries) || !Array.isArray(source.unparsed)) {
    throw new Error("帳本格式有誤。");
  }
  const normalizeDates = (rows) => rows.map((row) => {
    const time = Date.parse(row.at);
    if (!Number.isFinite(time)) throw new Error("帳本內有無法辨識的日期。");
    const date = dateKey(new Date(time));
    return { ...row, time, date, month: date.slice(0, 7) };
  }).sort((a, b) => b.time - a.time);
  const entries = normalizeDates(source.entries);
  const totals = new Map();
  for (const entry of entries) {
    if (typeof entry.item !== "string" || !Number.isFinite(entry.amount)) {
      throw new Error("帳本內有無法辨識的支出明細。");
    }
    if (!categories.includes(entry.category)) entry.category = "其他";
    if (!totals.has(entry.month)) totals.set(entry.month, categories.map(() => 0));
    totals.get(entry.month)[categories.indexOf(entry.category)] += entry.amount;
  }
  return { entries, totals, unparsed: normalizeDates(source.unparsed) };
}

function amountsFor(month) {
  return ledger.totals.get(month) ?? categories.map(() => 0);
}

function compareAmounts(current, previous) {
  const difference = current - previous;
  return {
    difference,
    rate: previous === 0 ? (difference === 0 ? 0 : null) : difference / Math.abs(previous),
  };
}

function analyzeMonth(month, today) {
  const current = amountsFor(month);
  const previous = amountsFor(offsetMonth(month, -1));
  const total = sum(current);
  const previousTotal = sum(previous);
  const [year, monthNumber] = month.split("-").map(Number);
  const days = month === today.slice(0, 7) ? Number(today.slice(8)) :
    new Date(Date.UTC(year, monthNumber, 0)).getUTCDate();
  const entries = ledger.entries.filter((entry) => entry.month === month);
  const itemTotals = new Map();
  for (const { item, amount } of entries) {
    itemTotals.set(item, (itemTotals.get(item) ?? 0) + amount);
  }
  const highestFive = (rows) => rows.filter(({ amount }) => amount > 0)
    .sort((a, b) => b.amount - a.amount).slice(0, 5);
  return {
    total, previousTotal, comparison: compareAmounts(total, previousTotal),
    byCategory: current.map((amount, i) => ({
      current: amount, previous: previous[i], ...compareAmounts(amount, previous[i]),
    })),
    average: total / days, count: entries.length,
    transactions: highestFive(entries),
    items: highestFive(Array.from(itemTotals, ([item, amount]) => ({ item, amount }))),
  };
}

function changeLabel(node, { difference, rate }) {
  node.dataset.trend = difference > 0 ? "up" : difference < 0 ? "down" : "flat";
  const relative = rate === null ? "上月為 0" : signedPercent.format(rate);
  node.textContent = `${signedNumber.format(difference)} 元（${relative}）`;
  return node;
}

function renderRanking(id, rows) {
  byId(id).replaceChildren(...(rows.length ? rows.map(({ item, amount, date }) => {
    const row = element("li", "rank-row");
    const label = element("span", "rank-label", item);
    if (date) label.append(element("small", "muted", date));
    row.append(label, element("strong", "", money(amount)));
    return row;
  }) : [element("li", "empty", "這個月份沒有支出。")]));
}

function renderAnalysis(month) {
  const analysis = analyzeMonth(month, dateKey(new Date()));
  byId("current-total").textContent = money(analysis.total);
  byId("previous-total").textContent = `上月 ${money(analysis.previousTotal)}`;
  changeLabel(byId("change"), analysis.comparison);
  byId("daily-average").textContent = money(analysis.average);
  byId("transaction-count").textContent = `${number.format(analysis.count)} 筆`;
  byId("category-changes").replaceChildren(...analysis.byCategory.map((comparison, index) => {
    const row = element("li", "category-change-row");
    row.append(categoryLabel(categories[index], index), changeLabel(element("strong"), comparison),
      element("small", "muted category-comparison-amounts",
        `${money(comparison.current)} ／ 上月 ${money(comparison.previous)}`));
    return row;
  }));
  renderRanking("top-transactions", analysis.transactions);
  renderRanking("top-items", analysis.items);
}

function renderBreakdown(month) {
  const amounts = amountsFor(month);
  const positiveTotal = sum(amounts.map((amount) => Math.max(0, amount)));
  let start = 0;
  const stops = [];
  const rows = amounts.flatMap((amount, index) => {
    if (amount === 0) return [];
    const share = positiveTotal > 0 ? Math.max(0, amount) / positiveTotal : 0;
    if (share > 0) {
      const end = Math.min(1, start + share);
      stops.push(`${categoryColor(index)} ${start}turn ${end}turn`);
      start = end;
    }
    const row = element("li");
    row.append(categoryLabel(categories[index], index), element("strong", "", money(amount)),
      element("span", "share", percent.format(share)));
    return [row];
  });
  byId("ring").style.backgroundImage = stops.length ? `conic-gradient(${stops.join(", ")})` : "";
  byId("ring-total").textContent = money(sum(amounts));
  byId("ring-note").hidden = amounts.every((amount) => amount >= 0);
  byId("category-list").replaceChildren(...rows);
}

function chartScale(maxUp, maxDown) {
  const target = (maxUp + maxDown) / 3 || 1;
  const magnitude = 10 ** Math.floor(Math.log10(target));
  const step = [1, 2, 2.5, 5, 10].find((factor) => factor * magnitude >= target) * magnitude;
  let top = Math.ceil(maxUp / step);
  let bottom = Math.floor(-maxDown / step);
  const missing = Math.max(0, 3 - (top - bottom));
  if (maxUp > 0 || maxDown === 0) top += missing;
  else bottom -= missing;
  return {
    upper: top * step,
    lower: bottom * step,
    ticks: Array.from({ length: top - bottom + 1 }, (_, i) => Number(((top - i) * step).toPrecision(12))),
  };
}

function renderBars(months, current) {
  const chart = byId("bars");
  const isStacked = stacked.checked;
  const series = months.map((month) => {
    const amounts = amountsFor(month);
    return isStacked ? amounts : [sum(amounts)];
  });
  const positive = (amounts) => sum(amounts.filter((amount) => amount > 0));
  const negative = (amounts) => -sum(amounts.filter((amount) => amount < 0));
  const totals = series.map(sum);
  const peakTotal = Math.max(...totals);
  const peakIndex = totals.at(-1) === peakTotal ? totals.length - 1 : totals.indexOf(peakTotal);
  const { upper, lower, ticks } = chartScale(
    Math.max(0, ...series.map(positive)), Math.max(0, ...series.map(negative)));
  const range = upper - lower;
  byId("history-axis").replaceChildren(...ticks.map((tick, index) => {
    const mark = element("span", tick === 0 ? "history-tick history-zero" : "history-tick");
    mark.style.top = `${index / (ticks.length - 1) * 100}%`;
    mark.append(element("span", "", chartAmount(tick, axisNumber)));
    return mark;
  }));
  const buttons = series.map((amounts, index) => {
    const month = months[index];
    const button = element("button", "bar-button");
    button.type = "button";
    button.dataset.month = month;
    button.setAttribute("aria-pressed", String(monthFilter.value === month));
    if (month === current) button.setAttribute("aria-current", "date");
    const breakdown = isStacked ? categories.map((category, i) => `${category} ${money(amounts[i])}`) : [];
    const description = [monthLabel(month), `合計 ${money(totals[index])}`, ...breakdown].join("，");
    button.setAttribute("aria-label", description);
    button.title = description;
    const plot = element("span", "plot");
    const up = element("span", "bar-up");
    const down = element("span", "bar-down");
    plot.style.gridTemplateRows = `${upper}fr ${-lower}fr`;
    amounts.forEach((amount, categoryIndex) => {
      if (amount === 0) return;
      const part = element("span", "bar-part");
      const band = amount > 0 ? up : down;
      part.style.height = `${Math.abs(amount) / (amount > 0 ? upper : -lower) * 100}%`;
      part.style.backgroundColor = isStacked ? categoryColor(categoryIndex) : "var(--accent)";
      band.append(part);
    });
    const value = element("span", "bar-value", chartAmount(totals[index]));
    if (index === peakIndex || month === current) value.dataset.featured = month === current ? "current" : "peak";
    value.style.bottom = `calc(${(positive(amounts) - lower) / range * 100}% + .2rem)`;
    plot.append(up, down, value);
    const label = element("span", "bar-label");
    const monthNumber = Number(month.slice(5));
    label.append(element("span", "bar-label-full", month.slice(2).replace("-", "/")),
      element("span", "bar-label-short", String(monthNumber)));
    if (index === 0 || monthNumber === 1) {
      label.append(element("span", "bar-year", month.slice(0, 4)));
    }
    button.append(plot, label);
    button.addEventListener("click", () => {
      monthFilter.value = month;
      renderMonth();
    });
    return button;
  });
  chart.replaceChildren(...buttons);
  const legend = byId("stack-legend");
  legend.hidden = !isStacked;
  legend.replaceChildren(...categories.map((category, index) => {
    const row = element("li");
    row.append(categoryLabel(category, index));
    return row;
  }));
}

function renderEntries() {
  const month = monthFilter.value;
  const category = categoryFilter.value;
  const entries = ledger.entries.filter((entry) => entry.month === month
    && (!category || entry.category === category));
  byId("entries-summary").textContent = `${monthLabel(month)}｜${entries.length} 筆｜${money(sum(entries.map((entry) => entry.amount)))}`;
  byId("entries").replaceChildren(...(entries.length ? entries.map((entry) => {
    const row = element("li", "entry");
    const date = element("time", "entry-date", entry.date);
    date.dateTime = entry.at;
    const item = element("div", "entry-item");
    item.append(element("span", "", entry.item), categoryLabel(entry.category, categories.indexOf(entry.category)));
    row.append(date, item, element("strong", "entry-amount", money(entry.amount)));
    return row;
  }) : [element("li", "empty", "這個月份與分類沒有支出明細。")]));
}

function renderMonth() {
  renderAnalysis(monthFilter.value);
  renderBreakdown(monthFilter.value);
  renderEntries();
  for (const bar of byId("bars").children) {
    bar.setAttribute("aria-pressed", String(bar.dataset.month === monthFilter.value));
  }
}

function render(source, preserveSelection = false) {
  ledger = normalize(source);
  const existingMonth = preserveSelection ? monthFilter.value : "";
  const existingCategory = preserveSelection ? categoryFilter.value : "";
  const current = dateKey(new Date()).slice(0, 7);
  const months = Array.from({ length: 12 }, (_, index) => offsetMonth(current, index - 11));
  const choices = [...new Set([...months, ...ledger.totals.keys()])].sort().reverse();
  monthFilter.replaceChildren(...choices.map((month) => new Option(monthLabel(month), month)));
  monthFilter.value = choices.includes(existingMonth) ? existingMonth : current;
  categoryFilter.replaceChildren(new Option("全部分類", ""), ...categories.map((category) => new Option(category)));
  categoryFilter.value = existingCategory;
  if (!preserveSelection) stacked.checked = false;
  stacked.onchange = () => renderBars(months, current);
  renderBars(months, current);
  renderMonth();

  byId("unparsed-count").textContent = `${ledger.unparsed.length} 筆`;
  byId("unparsed-empty").hidden = ledger.unparsed.length > 0;
  byId("unparsed").replaceChildren(...ledger.unparsed.map((entry) => {
    const row = element("li", "entry unparsed-entry");
    const date = element("time", "entry-date", entry.date);
    date.dateTime = entry.at;
    row.append(date, element("span", "raw-message", entry.raw));
    return row;
  }));
}

monthFilter.addEventListener("change", renderMonth);
categoryFilter.addEventListener("change", renderEntries);

const gate = byId("gate");
const dashboard = byId("dashboard");
const passwordInput = byId("password");
const bookmarkField = byId("bookmark-field");
const bookmarkInput = byId("bookmark-input");
const unlockButton = byId("unlock-button");
const unlockStatus = byId("unlock-status");
const lockButton = byId("lock");
const rememberDevice = byId("remember-device");
const keySlot = "ledger.dashboard.aes-key.v2";
const fragmentSlot = "ledger.dashboard.bookmark";
const storageTypes = ["sessionStorage", "localStorage"];
const composer = byId("composer");
const recordInput = byId("record-input");
const recordSend = byId("record-send");
const sendStatus = byId("send-status");
const pendingRecords = new Map();
const taipeiTime = new Intl.DateTimeFormat("zh-TW", {
  timeZone: "Asia/Taipei", hour: "2-digit", minute: "2-digit", hourCycle: "h23",
});
let activeKey;
let webhookURL;
let categoryRules = [];
let refreshRequest;
let prefetchRequest;
let pollTimer;
let sendInProgress = false;

function useStorage(type, operation) {
  try {
    return operation(window[type]);
  } catch {
    // Browsers can deny storage access, while still allowing a password unlock.
    return null;
  }
}

function forgetKeys() {
  for (const type of storageTypes) useStorage(type, (storage) => {
    storage.removeItem("ledger.dashboard.aes-key");
    storage.removeItem(keySlot);
  });
}

const validFragment = (value) => typeof value === "string" && value.length === 32 && /^[0-9a-f]+$/.test(value);

function bookmarkFragment() {
  const hash = window.location.hash.slice(1);
  if (hash) return validFragment(hash) ? hash : null;
  const saved = useStorage("localStorage", (storage) => storage.getItem(fragmentSlot));
  return validFragment(saved) ? saved : null;
}

function pastedFragment(value) {
  let candidate = value.trim();
  if (candidate.startsWith("#")) {
    candidate = candidate.slice(1);
  } else if (!validFragment(candidate.toLowerCase())) {
    try {
      const url = new URL(candidate);
      if (url.protocol !== "https:" && url.protocol !== "http:") return null;
      candidate = url.hash.slice(1);
    } catch {
      return null;
    }
  }
  candidate = candidate.toLowerCase();
  return validFragment(candidate) ? candidate : null;
}

async function saveKey(key, remember, fragment) {
  forgetKeys();
  for (const type of storageTypes) useStorage(type, (storage) => storage.removeItem(fragmentSlot));
  if (!remember) return;
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", key));
  const encoded = btoa(String.fromCharCode(...raw));
  useStorage("localStorage", (storage) => {
    storage.setItem(fragmentSlot, fragment);
    storage.setItem(keySlot, JSON.stringify({ encoded, fragment }));
  });
}

async function loadPayload() {
  const response = await fetch(`./data.enc.json?t=${Date.now()}`, { cache: "no-store", credentials: "omit" });
  if (!response.ok) throw new Error("找不到加密帳本。請確認加密資料已發布。");
  return validatePayload(await response.json());
}

function prefetchPayload() {
  if (!prefetchRequest) {
    prefetchRequest = loadPayload().catch(() => null).finally(() => { prefetchRequest = null; });
  }
}

function showDashboard() {
  passwordInput.value = "";
  bookmarkInput.value = "";
  dashboard.hidden = false;
  lockButton.hidden = false;
  gate.hidden = true;
  composer.hidden = false;
  byId("analysis-focus").focus({ preventScroll: true });
}

async function unlockWith(action) {
  unlockButton.disabled = true;
  passwordInput.disabled = true;
  unlockStatus.textContent = "正在解密帳本…";
  try {
    if (!window.isSecureContext || !globalThis.crypto?.subtle) {
      throw new Error("請使用 HTTPS 網址開啟帳本。");
    }
    const prefetched = prefetchRequest && await prefetchRequest;
    await action(prefetched ?? await loadPayload());
    unlockStatus.textContent = "";
    showDashboard();
  } catch (error) {
    unlockStatus.textContent = error instanceof TypeError || error instanceof SyntaxError
      || error.name === "InvalidCharacterError" ? "無法載入帳本資料。請稍後再試。" : error.message;
  } finally {
    unlockButton.disabled = false;
    passwordInput.disabled = false;
    if (!gate.hidden) passwordInput.focus();
  }
}

byId("unlock").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (unlockButton.disabled) return;
  const supplied = bookmarkField.hidden ? fragment : pastedFragment(bookmarkInput.value);
  if (!supplied) {
    unlockStatus.textContent = "請貼上完整書籤網址，或 # 後面的 32 位十六進位字元。";
    bookmarkInput.focus();
    return;
  }
  const password = passwordInput.value;
  const remember = rememberDevice.checked;
  passwordInput.value = "";
  await unlockWith(async (payload) => {
    const key = await deriveKey(payload, password, supplied);
    applySource(await decrypt(payload, key));
    await saveKey(key, remember, supplied);
    fragment = supplied;
    activeKey = key;
  });
});

lockButton.addEventListener("click", () => {
  forgetKeys();
  dashboard.hidden = true;
  window.location.reload();
});

function restoreSession() {
  const saved = storageTypes.map((type) => useStorage(type, (storage) => {
    const record = JSON.parse(storage.getItem(keySlot));
    return record?.fragment === fragment ? record.encoded : null;
  })).find(Boolean);
  if (!saved) return;
  return unlockWith(async (payload) => {
    let source;
    let key;
    try {
      key = await crypto.subtle.importKey("raw", decode(saved), "AES-GCM", false, ["decrypt"]);
      source = await decrypt(payload, key);
    } catch {
      forgetKeys();
      throw new Error("已儲存的解鎖金鑰已失效，請重新輸入密碼。");
    }
    applySource(source);
    activeKey = key;
  });
}

function categoryPreview(raw) {
  const known = new Set(categoryRules.map(([name]) => name));
  const tags = [...raw.matchAll(/#([\p{L}\p{N}_]+)/gu)].map((match) => match[1]);
  const explicit = tags.reverse().find((tag) => known.has(tag));
  const folded = raw.toLowerCase();
  return explicit ?? categoryRules.find(([, words]) => words.some((word) => folded.includes(word)))?.[0] ?? "其他";
}

function renderRecent() {
  const list = [...pendingRecords.values(), ...ledger.entries].sort((a, b) => b.time - a.time);
  byId("recent-entries").replaceChildren(...(list.length ? list.slice(0, 5).map((entry) => {
    const row = element("li", "entry");
    const date = element("time", "entry-date", dateKey(new Date(entry.time)));
    const item = element("div", "entry-item", entry.item);
    item.append(categoryLabel(entry.category, categories.indexOf(entry.category)));
    row.append(date, item, entry.pending
      ? element("span", "pending-label", "待同步")
      : element("strong", "entry-amount", money(entry.amount)));
    return row;
  }) : [element("li", "empty", "還沒有記帳。")]));
}

function alreadySynced(id) {
  return ledger.entries.some((row) => row.message_id === id)
    || ledger.unparsed.some((row) => row.message_id === id);
}

function applySource(source, preserveSelection = false) {
  render(source, preserveSelection);
  webhookURL = typeof source.webhook_url === "string"
    && /^https:\/\/discord\.com\/api\/webhooks\/[0-9]{1,20}\/[A-Za-z0-9_-]+$/.test(source.webhook_url)
    ? source.webhook_url : null;
  categoryRules = source.category_rules ?? [];
  const hadPending = pendingRecords.size > 0;
  for (const id of pendingRecords.keys()) {
    if (alreadySynced(id)) pendingRecords.delete(id);
  }
  if (hadPending && !pendingRecords.size && sendStatus.dataset.state === "pending") {
    sendStatus.textContent = "已同步，請查看最近記帳或無法解析的訊息。";
  }
  recordSend.disabled = sendInProgress || !webhookURL;
  if (!webhookURL && !sendStatus.textContent) sendStatus.textContent = "記帳送出功能尚未設定。";
  if (webhookURL && sendStatus.textContent === "記帳送出功能尚未設定。") sendStatus.textContent = "";
  renderRecent();
  byId("updated-at").textContent = `更新於 ${taipeiTime.format(new Date())}`;
}

function schedulePoll() {
  clearTimeout(pollTimer);
  if (pendingRecords.size && document.visibilityState === "visible") {
    pollTimer = setTimeout(refresh, 15000);
  }
}

function refresh() {
  if (!activeKey || refreshRequest) return refreshRequest;
  refreshRequest = (async () => {
    try {
      applySource(await decrypt(await loadPayload(), activeKey), true);
    } catch {
      const status = byId("updated-at");
      status.textContent = `${status.textContent.split("｜")[0]}｜更新失敗，重新開啟可再試。`;
    } finally {
      refreshRequest = null;
      schedulePoll();
    }
  })();
  return refreshRequest;
}

document.addEventListener("visibilitychange", () => {
  if (document.visibilityState !== "visible") clearTimeout(pollTimer);
  else if (activeKey) refresh();
  else if (fragment && !unlockButton.disabled) prefetchPayload();
});
window.addEventListener("pageshow", (event) => {
  if (event.persisted) refresh();
});

byId("record-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const raw = recordInput.value;
  if (sendInProgress || !webhookURL || !raw.trim()) return;
  sendInProgress = true;
  recordSend.disabled = true;
  recordInput.readOnly = true;
  sendStatus.dataset.state = "sending";
  sendStatus.textContent = "送出中…";
  try {
    // multipart 表單保留原文，並以 wait 取得 Discord 核發的訊息 ID。
    const body = new FormData();
    body.append("payload_json", JSON.stringify({ content: raw, allowed_mentions: { parse: [] } }));
    const response = await fetch(`${webhookURL}?wait=true`, { method: "POST", body, credentials: "omit", redirect: "error" });
    if (!response.ok) throw new Error();
    const { id } = await response.json();
    if (typeof id !== "string" || !/^[0-9]{1,20}$/.test(id)) throw new Error();
    if (!alreadySynced(id)) {
      const category = categoryPreview(raw);
      pendingRecords.set(id, { item: raw, category, time: Date.now(), pending: true });
      sendStatus.dataset.state = "pending";
      sendStatus.textContent = `待同步｜預估分類：${category}`;
      renderRecent();
      refresh();
    } else {
      sendStatus.dataset.state = "synced";
      sendStatus.textContent = "已同步，請查看最近記帳或無法解析的訊息。";
    }
    recordInput.value = "";
  } catch {
    sendStatus.dataset.state = "error";
    sendStatus.textContent = "無法確認送出，已保留輸入。請確認最近記帳後再試。";
  } finally {
    sendInProgress = false;
    recordInput.readOnly = false;
    recordSend.disabled = !webhookURL;
  }
});

function positionComposer() {
  const viewport = window.visualViewport;
  const inset = Math.max(0, window.innerHeight - viewport.height - viewport.offsetTop);
  composer.style.setProperty("--keyboard-inset", `${inset}px`);
}

if (window.visualViewport) {
  window.visualViewport.addEventListener("resize", positionComposer);
  window.visualViewport.addEventListener("scroll", positionComposer);
  positionComposer();
}

let fragment = bookmarkFragment();
for (const type of storageTypes) useStorage(type, (storage) => storage.removeItem("ledger.dashboard.aes-key"));
useStorage("sessionStorage", (storage) => {
  storage.removeItem(keySlot);
  storage.removeItem(fragmentSlot);
});
bookmarkField.hidden = Boolean(fragment);
if (fragment) {
  if (!restoreSession()) prefetchPayload();
} else {
  unlockStatus.textContent = "請用完整書籤網址開啟";
}
