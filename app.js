"use strict";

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
const foodCategories = new Set(["早餐", "午餐", "晚餐", "飲料", "餐飲"]);
let ledger;
let categories = [];
let categoryColors = new Map();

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
  return categoryColors.get(categories[index]) ?? `var(--category-${index + 1}, var(--accent))`;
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

function isCalendarDate(value) {
  if (typeof value !== "string" || value.length !== 10 || !/^\d{4}-\d{2}-\d{2}$/.test(value)
      || value.startsWith("0000-")) return false;
  const time = Date.parse(value);
  return Number.isFinite(time) && new Date(time).toISOString().slice(0, 10) === value;
}

function normalize(source) {
  if (source.version !== 1 || !Array.isArray(source.entries) || !Array.isArray(source.unparsed)) {
    throw new Error("帳本格式有誤。");
  }
  const normalizeDates = (rows) => rows.map((row) => {
    const time = Date.parse(row.at);
    if (!Number.isFinite(time)) throw new Error("帳本內有無法辨識的日期。");
    const date = isCalendarDate(row.expense_date) ? row.expense_date : dateKey(new Date(time));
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
  const foodTotal = sum(amounts.filter((_, index) => foodCategories.has(categories[index])));
  byId("food-total").textContent = `吃喝合計　${money(foodTotal)}`;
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

// Each list remembers its own expanded rows while the page is open.
const expandedEntries = new Set();
const expandedCalendarEntries = new Set();
const expandedRecentEntries = new Set();

function renderEntries() {
  const month = monthFilter.value;
  const category = categoryFilter.value;
  const entries = ledger.entries.filter((entry) => entry.month === month
    && (!category || entry.category === category));
  byId("entries-summary").textContent = `${monthLabel(month)}｜${entries.length} 筆｜${money(sum(entries.map((entry) => entry.amount)))}`;
  byId("entries").replaceChildren(...(entries.length
    ? entries.map((entry) => renderEntry(entry, expandedEntries))
    : [element("li", "empty", "這個月份與分類沒有支出明細。")]));
}

// 與 invoice_daily.py 的 STORE_ALIASES 同步。
const STORE_ALIASES = [
  ["全家", ["全家便利商店"]],
  ["7-11", ["統一超商", "7-11", "7-ELEVEN"]],
  ["萊爾富", ["萊爾富"]],
  ["OK", ["來來超商", "OK超商", "OK便利商店"]],
];

function shortStoreName(store) {
  const name = store.trim().replace(/\s+/gu, " ");
  const business = name.split("股份有限公司", 1)[0].trim() || name;
  const key = business.toUpperCase();
  for (const [alias, prefixes] of STORE_ALIASES) {
    if (key === alias || prefixes.some((prefix) => key.startsWith(prefix))) return alias;
  }

  // 公司型態、空白或括號能界定分店名稱。無分隔的「店」可能是品牌的一部分。
  const withoutBranch = store
    .replace(/\s*[（(][^（）()]*?(?:分公司|營業所|門市(?:部)?|店)[）)]$/u, "")
    .replace(/(?:股份有限公司|有限公司)\s*.*(?:分公司|營業所|門市(?:部)?|店)$/u, "")
    .replace(/\s+\S*(?:分公司|營業所|門市(?:部)?|店)$/u, "")
    .replace(/(?:股份有限公司|有限公司|分公司|營業所|門市(?:部)?)$/u, "");
  return withoutBranch.trim().replace(/餐飲$/u, "").trim() || store;
}

function renderEntry(entry, expandedIds) {
  const row = element("li", "entry");
  const date = element("time", "entry-date", entry.date);
  date.dateTime = entry.date === entry.expense_date ? entry.date : entry.at;
  const item = element("div", "entry-item");
  const store = typeof entry.store === "string" ? entry.store.trim() : "";
  const shortStore = store ? shortStoreName(store) : "";
  const label = store ? `${shortStore}・${entry.item}` : entry.item;
  const fullLabel = store ? `${store}\n${entry.item}` : entry.item;
  const actions = element("div", "entry-actions");
  const toggle = element("button", "entry-toggle");
  const id = entry.id;
  const hasId = typeof id === "string" && id.length > 0;
  let expanded = hasId && expandedIds.has(id);
  const text = element("span", "entry-text", expanded ? fullLabel : label);
  const indicator = element("span", "entry-indicator", "▾");
  indicator.setAttribute("aria-hidden", "true");
  toggle.type = "button";
  toggle.setAttribute("aria-expanded", String(expanded));
  toggle.append(text, indicator);
  toggle.addEventListener("click", () => {
    expanded = !expanded;
    if (hasId) {
      if (expanded) expandedIds.add(id);
      else expandedIds.delete(id);
    }
    toggle.setAttribute("aria-expanded", String(expanded));
    text.textContent = expanded ? fullLabel : label;
  });
  actions.append(toggle);

  const editable = webhookURL && entry.item && !entry.provisional
    && /^[0-9]{1,20}-[0-9]+$/.test(entry.id);
  if (editable) {
    const edit = element("button", "entry-edit", "改分類");
    edit.type = "button";
    const accessibleLabel = store ? `${entry.item}・${shortStore}` : entry.item;
    edit.setAttribute("aria-label", `更改「${accessibleLabel}」的分類`);
    edit.addEventListener("click", () => openCategoryEditor(entry));
    actions.append(edit);
  }
  item.append(actions, categoryLabel(entry.category, categories.indexOf(entry.category)));
  if (entry.pending) item.append(element("span", "pending-label", "待同步"));
  row.append(date, item, element("strong", "entry-amount", money(entry.amount)));
  return row;
}

let calendarDate = null;
let calendarVisibleBottom;
const calendarNumber = new Intl.NumberFormat("zh-TW", { useGrouping: false, maximumFractionDigits: 2 });
const calendarCompact = new Intl.NumberFormat("zh-TW", {
  notation: "compact", useGrouping: false, maximumFractionDigits: 1,
});
const calendarCompactWhole = new Intl.NumberFormat("zh-TW", {
  notation: "compact", useGrouping: false, maximumFractionDigits: 0,
});

function dailyExpenses(entries, month) {
  const days = new Map();
  for (const entry of entries) {
    if (entry.month !== month) continue;
    if (!days.has(entry.date)) days.set(entry.date, { total: 0, pending: 0, items: [] });
    const day = days.get(entry.date);
    day.total += entry.amount;
    if (entry.pending) day.pending++;
    day.items.push(entry);
  }
  return days;
}

function calendarWeeks(month) {
  const first = new Date(`${month}-01T00:00:00Z`);
  const last = new Date(first);
  last.setUTCMonth(first.getUTCMonth() + 1, 0);
  const firstColumn = first.getUTCDay();
  return Array.from({ length: Math.ceil((firstColumn + last.getUTCDate()) / 7) }, (_, week) =>
    Array.from({ length: 7 }, (_, column) => {
      const day = week * 7 + column - firstColumn + 1;
      return day < 1 || day > last.getUTCDate() ? null : `${month}-${String(day).padStart(2, "0")}`;
    }));
}

function calendarLevel(total, peak) {
  if (total <= 0 || peak <= 0) return 0;
  return Math.max(1, Math.min(4, Math.ceil((total / peak) * 4)));
}

function calendarAmount(amount) {
  const magnitude = Math.abs(amount);
  if (magnitude >= 1e16) return amount.toExponential(0).replace("e+", "e");
  if (magnitude < 1000) return calendarNumber.format(amount);
  if (magnitude < 9999.5) return amount.toFixed(0);
  if (magnitude < 10000) return calendarCompactWhole.format(amount);
  const unit = magnitude >= 1e12 ? 1e12 : magnitude >= 1e8 ? 1e8 : 1e4;
  return (magnitude >= 100 * unit ? calendarCompactWhole : calendarCompact).format(amount);
}

function renderCalendarDetails(date, days) {
  byId("calendar-details").hidden = !date;
  const day = days.get(date);
  byId("calendar-date").textContent = date ? `${date} 支出明細｜合計 ${money(day?.total ?? 0)}` : "";
  const rows = (day?.items ?? []).map((entry) => renderEntry(entry, expandedCalendarEntries));
  if (date && !rows.length) rows.push(element("li", "empty", "這一天沒有支出。"));
  const list = byId("calendar-entries");
  const scrollTop = list.scrollTop;
  list.replaceChildren(...rows);
  if (list.scrollTop !== scrollTop) list.scrollTop = scrollTop;
}

function selectCalendarDate(button, date, days) {
  const previous = byId("calendar-days").querySelector('[aria-expanded="true"]');
  calendarDate = calendarDate === date ? null : date;
  previous?.setAttribute("aria-expanded", "false");
  button.setAttribute("aria-expanded", String(calendarDate === date));
  renderCalendarDetails(calendarDate, days);
  fitCalendar(true);
}

function fitCalendar(reveal = false) {
  if (!calendarDate || !window.matchMedia("(max-width: 47.999rem)").matches) return;
  const body = byId("calendar-body");
  if (body.hidden || dashboard.hidden) return;
  const calendar = body.parentElement;
  const viewport = window.visualViewport;
  const viewportTop = viewport?.offsetTop ?? 0;
  const viewportBottom = viewportTop + (viewport?.height ?? window.innerHeight);
  const composerBounds = composer.getBoundingClientRect();
  const bottom = composerBounds.height ? Math.min(viewportBottom, composerBounds.top) : viewportBottom;
  const previousBottom = calendarVisibleBottom ?? bottom;
  calendarVisibleBottom = bottom;
  const before = calendar.getBoundingClientRect();
  const list = byId("calendar-entries");
  const heading = byId("calendar-date");
  const listBefore = list.getBoundingClientRect();
  const headingTop = heading.getBoundingClientRect().top;
  // Keep the height above readers who have already scrolled past the details.
  if (!reveal && headingTop < viewportTop && before.bottom < bottom) return;

  const first = list.firstElementChild;
  const last = list.children[Math.min(list.children.length, 3) - 1];
  const firstRowsHeight = last.getBoundingClientRect().bottom - first.getBoundingClientRect().top;
  const calendarHeightWithoutList = before.height - listBefore.height;
  const visibleTop = viewportTop + 12;
  const visibleBottom = bottom - 4;
  // Keep three complete rows even when the whole month needs more than one screen.
  const listHeight = Math.max(Math.ceil(firstRowsHeight), Math.floor(visibleBottom - visibleTop - calendarHeightWithoutList));
  calendar.style.setProperty("--calendar-list-height", `${listHeight}px`);

  if (!reveal) {
    const wasReading = headingTop < previousBottom && listBefore.bottom > viewportTop;
    const listBottom = list.getBoundingClientRect().bottom;
    const overlap = Math.ceil(listBottom - bottom + 1);
    const readingTop = headingTop >= viewportTop ? headingTop : listBefore.top;
    const scroll = Math.min(overlap, Math.floor(readingTop - viewportTop));
    if (wasReading && overlap > 1 && scroll > 0) window.scrollBy({ top: scroll, behavior: "instant" });
    return;
  }

  list.scrollTop = 0;
  const bounds = calendar.getBoundingClientRect();
  if (bounds.top >= viewportTop && bounds.bottom <= visibleBottom) return;

  const preferredScroll = bounds.height <= visibleBottom - visibleTop
    ? bounds.top - visibleTop
    : bounds.bottom - visibleBottom;
  const maxScroll = Math.floor(heading.getBoundingClientRect().top - viewportTop);
  const minScroll = Math.ceil(last.getBoundingClientRect().bottom - bottom + 1);
  let scroll = Math.min(Math.max(Math.ceil(preferredScroll), minScroll), maxScroll);
  // A page scroll may move these labels above the viewport, leaving each label intact.
  for (const row of [byId("calendar-month"), calendar.querySelector("thead tr")]) {
    const rect = row.getBoundingClientRect();
    if (rect.top < viewportTop + scroll && rect.bottom > viewportTop + scroll) {
      scroll = Math.min(Math.ceil(rect.bottom - viewportTop), maxScroll);
    }
  }
  window.scrollBy({ top: scroll, behavior: "instant" });
}

function renderCalendar(month) {
  if (calendarDate?.slice(0, 7) !== month) calendarDate = null;
  const today = dateKey(new Date());
  const days = dailyExpenses(ledger.entries, month);
  const peak = Math.max(0, ...Array.from(days.values(), (day) => day.total));
  byId("calendar-month").textContent = monthLabel(month);
  byId("calendar-days").replaceChildren(...calendarWeeks(month).map((week) => {
    const row = element("tr");
    for (const date of week) {
      const cell = element("td");
      row.append(cell);
      if (!date) continue;
      const day = days.get(date);
      const button = element("button", "calendar-day");
      button.type = "button";
      button.dataset.date = date;
      if (day) button.dataset.level = calendarLevel(day.total, peak);
      button.setAttribute("aria-controls", "calendar-details");
      button.setAttribute("aria-expanded", String(calendarDate === date));
      if (date === today) button.setAttribute("aria-current", "date");
      const description = [date, day ? money(day.total) : "無支出"];
      const heading = element("span", "calendar-day-heading");
      heading.append(element("span", "calendar-day-number", Number(date.slice(8))));
      if (day?.pending) {
        description.push(`${day.pending} 筆待同步`);
        heading.append(element("span", "calendar-pending"));
      }
      button.append(heading);
      if (day) {
        const text = calendarAmount(day.total);
        const amount = element("span", "calendar-amount", text);
        amount.classList.toggle("calendar-amount-long", text.length > 4);
        button.append(amount);
      }
      button.title = description.join("，");
      button.setAttribute("aria-label", button.title);
      button.addEventListener("click", () => selectCalendarDate(button, date, days));
      cell.append(button);
    }
    return row;
  }));
  renderCalendarDetails(calendarDate, days);
  fitCalendar();
}

function renderMonth() {
  renderAnalysis(monthFilter.value);
  renderCalendar(monthFilter.value);
  renderBreakdown(monthFilter.value);
  renderEntries();
  for (const bar of byId("bars").children) {
    bar.setAttribute("aria-pressed", String(bar.dataset.month === monthFilter.value));
  }
}

function render(source, preserveSelection = false) {
  const rules = source.category_rules ?? [];
  // 舊的加密資料仍可顯示已儲存的分類。
  categories = rules.length ? rules.map(([name]) => name) : ["其他"];
  if (!rules.length && Array.isArray(source.entries)) {
    const savedCategories = source.entries.map((entry) => entry.category).filter((name) => typeof name === "string");
    categories = [...new Set([...savedCategories, ...categories])];
  }
  categoryColors = new Map(rules.map(([name, , , , color]) => [name, color]));
  ledger = normalize(source);
  const existingMonth = preserveSelection ? monthFilter.value : "";
  const existingCategory = preserveSelection ? categoryFilter.value : "";
  const current = dateKey(new Date()).slice(0, 7);
  const months = Array.from({ length: 12 }, (_, index) => offsetMonth(current, index - 11));
  const choices = [...new Set([...months, ...ledger.totals.keys()])].sort().reverse();
  monthFilter.replaceChildren(...choices.map((month) => new Option(monthLabel(month), month)));
  monthFilter.value = choices.includes(existingMonth) ? existingMonth : current;
  categoryFilter.replaceChildren(new Option("全部分類", ""), ...categories.map((category) => new Option(category)));
  categoryFilter.value = categories.includes(existingCategory) ? existingCategory : "";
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
    const raw = element("span", "raw-message", entry.raw);
    if (entry.pending) raw.append(element("small", "pending-label", "待同步"));
    row.append(date, raw);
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
const refreshButton = byId("refresh");
const siteVersion = document.querySelector?.('meta[name="ledger-site-version"]')?.content;
const categoryDialog = byId("category-editor");
const categorySelect = byId("edit-category");
const categorySave = byId("save-category");
const categoryCancel = byId("cancel-category");
const categoryStatus = byId("category-status");
const pendingMessages = new Map();
const taipeiTime = new Intl.DateTimeFormat("zh-TW", {
  timeZone: "Asia/Taipei", hour: "2-digit", minute: "2-digit", hourCycle: "h23",
});
let activeKey;
let webhookURL;
let syncedSource;
let editingEntry;
let refreshRequest;
let versionRequest;
let availableVersion;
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

function initializePanelToggles() {
  const storageKey = "ledger-collapsed";
  const saved = useStorage("localStorage", (storage) => JSON.parse(storage.getItem(storageKey)));
  const toggles = [...dashboard.querySelectorAll(".panel-toggle")];
  const collapsed = new Set(toggles.map((button) => button.dataset.panel)
    .filter((key) => Array.isArray(saved) && saved.includes(key)));
  for (const button of toggles) {
    const key = button.dataset.panel;
    const body = byId(button.getAttribute("aria-controls"));
    const indicator = button.querySelector(".panel-indicator");
    const update = () => {
      body.hidden = collapsed.has(key);
      button.setAttribute("aria-expanded", String(!body.hidden));
      indicator.textContent = body.hidden ? "▸" : "▾";
    };
    update();
    button.addEventListener("click", () => {
      if (collapsed.has(key)) collapsed.delete(key);
      else collapsed.add(key);
      update();
      if (key === "calendar" && !body.hidden) fitCalendar(true);
      useStorage("localStorage", (storage) => storage.setItem(storageKey, JSON.stringify([...collapsed])));
    });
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
  schedulePoll();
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

function savedKey(type) {
  return useStorage(type, (storage) => {
    const record = JSON.parse(storage.getItem(keySlot));
    return record?.fragment === fragment && typeof record.encoded === "string" ? record.encoded : null;
  });
}

function restoreSession() {
  const saved = storageTypes.map(savedKey).find(Boolean);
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

const datePrefix = /^\s*([0-9]{1,2})\/([0-9]{1,2})(?![0-9/])/;
const categoryCommand = "!ledger-category ";
const categoryNotice = "🏷️ ";
const amountNumber = "(?:[0-9]{1,3}(?:,[0-9]{3})+|[0-9]+)(?:\\.[0-9]+)?";
const amountPattern = new RegExp(
  "((?:(?:NT\\$|\\$)[ \\t]*)?([+-]?" + amountNumber + "))(?:[ \\t]*元)?", "gi",
);
const arithmetic = new RegExp(amountNumber + "[ \\t]*(?:元[ \\t]*)?\\+[ \\t]*(?:NT\\$|\\$)?" + amountNumber, "i");
const amountFollower = /^(?![xX]\s*[0-9])[A-Za-z0-9人杯份個張次件盒包瓶位罐打台顆支條雙組]/;

function previewDate(raw, today) {
  const prefix = raw.match(datePrefix);
  if (!prefix) return { clean: raw };
  const month = Number(prefix[1]);
  const day = Number(prefix[2]);
  if (new Date(Date.UTC(2000, month - 1, day)).getUTCMonth() !== month - 1 || day < 1) return null;
  for (let year = Number(today.slice(0, 4)); year > 0; year--) {
    const date = new Date(0);
    date.setUTCFullYear(year, month - 1, day);
    if (date.getUTCMonth() !== month - 1) continue;
    const key = date.toISOString().slice(0, 10);
    if (key <= today) return { clean: raw.slice(prefix[0].length), expense_date: key };
  }
  return null;
}

function parsePreviewEntry(line, categoryNames) {
  const raw = line.raw.replace(/^[\u0009-\u000D\u001C-\u0020\u0085\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000\uFEFF]*\uFEFF/, "");
  const dated = previewDate(raw, dateKey(new Date(line.at)));
  if (!dated) return null;
  let tag;
  const clean = dated.clean.replace(/#([\p{L}\p{N}_]+)/gu, (match, name) => {
    if (!categoryNames.includes(name)) return match;
    tag = name;
    return "";
  });
  if (arithmetic.test(clean)) return null;
  let amountMatch;
  for (const candidate of clean.matchAll(amountPattern)) {
    const prefix = clean.slice(0, candidate.index);
    if (/[xX0-9]$/.test(prefix) || /[×*+]$/.test(prefix.trimEnd())
        || /[0-9]\s*(?:元\s*)?[xX]$/.test(prefix.trimEnd())
        || amountFollower.test(clean.slice(candidate.index + candidate[1].length))) continue;
    amountMatch = candidate;
  }
  if (!amountMatch) return null;
  const amount = Number(amountMatch[2].replaceAll(",", ""));
  if (!Number.isFinite(amount)) return null;
  const rest = clean.slice(amountMatch.index + amountMatch[0].length);
  let item = (clean.slice(0, amountMatch.index) + " " + rest).trim().replace(/\s+/g, " ");
  const firstWord = item.split(" ", 1)[0];
  const prefix = item.includes(" ") && dated.clean.trimStart().split(/\s/, 1)[0] === firstWord
    && categoryNames.includes(firstWord) ? firstWord : undefined;
  if (prefix) item = item.slice(prefix.length + 1);
  return { item, amount, tag, firstWord, prefix, expense_date: dated.expense_date };
}

function previewEntry(line, rules, memory) {
  const parsed = parsePreviewEntry(line, rules.map(([name]) => name));
  if (!parsed) return null;
  const { item, amount, tag, firstWord, prefix, expense_date } = parsed;
  const folded = item.toLowerCase();
  const remembered = memory.get(item);
  const leading = rules.find(([name, , , leading]) => leading && name === firstWord)?.[0];
  const matched = rules.find(([, words]) => words.some((word) => folded.includes(word)))?.[0];
  const keyword = matched && matched !== "餐飲" ? matched
    : rules.find(([, , additional = []]) => additional.some((word) => folded.includes(word)))?.[0] ?? matched;
  const category = tag ?? prefix ?? (rules.some(([name]) => name === remembered) ? remembered : undefined)
    ?? leading ?? keyword ?? "其他";
  return { ...line, item, amount, category, category_source: tag ? "manual" : "auto",
    expense_date, provisional: true };
}

function alreadySynced(id, source) {
  return (typeof source.last_message_id === "string" && /^[0-9]{1,20}$/.test(source.last_message_id)
      && BigInt(id) <= BigInt(source.last_message_id))
    || source.entries.some((row) => row.message_id === id)
    || source.unparsed.some((row) => row.message_id === id);
}

function optimisticSource(source) {
  const entries = [...source.entries];
  const unparsed = [...source.unparsed];
  const memory = new Map(Object.entries(source.category_memory ?? {}));
  const corrections = new Map();
  const ordered = [...pendingMessages].sort(([a], [b]) => BigInt(a) < BigInt(b) ? -1 : 1);
  for (const [id, operation] of ordered) {
    if (operation.category) {
      memory.set(operation.item, operation.category);
      corrections.set(operation.item, { id, category: operation.category });
      continue;
    }
    const lines = operation.raw.split(/\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]/);
    if (lines.length > 1 && lines.at(-1) === "") lines.pop();
    lines.forEach((raw, index) => {
      const line = { id: id + "-" + (index + 1), at: operation.at, raw, pending: true };
      line.message_id = id;
      const entry = previewEntry(line, source.category_rules ?? [], memory);
      if (entry) entries.push(entry);
      else unparsed.push(line);
    });
  }
  return { ...source, unparsed, entries: entries.map((entry) => {
    const correction = corrections.get(entry.item);
    if (!correction || entry.category_source === "manual"
        || (entry.provisional && BigInt(correction.id) < BigInt(entry.message_id))) return entry;
    return { ...entry, category: correction.category, pending: true };
  }) };
}

function renderDashboard(preserveSelection = true) {
  render(optimisticSource(syncedSource), preserveSelection);
  const list = ledger.entries.slice(0, 5).map((entry) => renderEntry(entry, expandedRecentEntries));
  byId("recent-entries").replaceChildren(...(list.length ? list
    : [element("li", "empty", "還沒有記帳。")]));
}

function applySource(source, preserveSelection = false) {
  if (syncedSource?.last_message_id && source.last_message_id
      && BigInt(source.last_message_id) < BigInt(syncedSource.last_message_id)) return;
  syncedSource = source;
  webhookURL = typeof source.webhook_url === "string"
    && /^https:\/\/discord\.com\/api\/webhooks\/[0-9]{1,20}\/[A-Za-z0-9_-]+$/.test(source.webhook_url)
    ? source.webhook_url : null;
  const hadPending = pendingMessages.size > 0;
  for (const id of pendingMessages.keys()) {
    if (alreadySynced(id, source)) pendingMessages.delete(id);
  }
  if (hadPending && !pendingMessages.size && sendStatus.dataset.state === "pending") {
    sendStatus.dataset.state = "synced";
    sendStatus.textContent = "已同步，請查看最近記帳或無法解析的訊息。";
  }
  recordSend.disabled = sendInProgress || !webhookURL;
  if (!webhookURL && !sendStatus.textContent) sendStatus.textContent = "記帳送出功能尚未設定。";
  if (webhookURL && sendStatus.textContent === "記帳送出功能尚未設定。") sendStatus.textContent = "";
  renderDashboard(preserveSelection);
  byId("updated-at").textContent = "更新於 " + taipeiTime.format(new Date())
    + (availableVersion ? "｜有新版，按重新整理" : "");
}

function canReload() {
  return document.visibilityState === "visible" && !sendInProgress && !pendingMessages.size
    && !recordInput.value.trim() && !categoryDialog.open
    && !unlockButton.disabled && !passwordInput.value && !bookmarkInput.value;
}

function reloadSite(version) {
  if (!canReload()) return false;
  const url = new URL(window.location.href);
  // If the CDN still serves the old HTML, retry later without a reload loop.
  const now = Date.now();
  const elapsed = now - Number(url.searchParams.get("updated"));
  if (url.searchParams.has("v") && url.searchParams.has("updated") && elapsed >= 0 && elapsed < 60000) {
    return false;
  }
  url.searchParams.set("v", version);
  url.searchParams.set("updated", now);
  window.location.replace(url.href);
  return true;
}

function checkSiteVersion() {
  if (!/^[0-9a-f]{64}$/.test(siteVersion) || !canReload()) return;
  if (versionRequest) return versionRequest;
  versionRequest = (async () => {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 5000);
    try {
      const response = await fetch(`./version.json?t=${Date.now()}`, {
        cache: "no-store", credentials: "omit", signal: controller.signal,
      });
      if (!response.ok) return;
      const { version } = await response.json();
      if (typeof version !== "string" || !/^[0-9a-f]{64}$/.test(version)
          || version === siteVersion || !canReload()) return;

      if (activeKey && !savedKey("localStorage")) {
        availableVersion = version;
        const status = byId("updated-at");
        status.textContent = `${status.textContent.split("｜")[0]}｜有新版，按重新整理`;
      } else {
        reloadSite(version);
      }
    } catch {
      // A missing version marker must not interfere with refreshing the ledger.
    } finally {
      clearTimeout(timeout);
    }
  })().finally(() => { versionRequest = null; });
  return versionRequest;
}

function schedulePoll() {
  clearTimeout(pollTimer);
  if (document.visibilityState === "visible") {
    pollTimer = pendingMessages.size ? setTimeout(refresh, 15000) : setTimeout(async () => {
      await checkSiteVersion();
      if (!refreshRequest) schedulePoll();
    }, 60000);
  }
}

function refresh() {
  if (!activeKey || refreshRequest) return refreshRequest;
  refreshButton.disabled = true;
  refreshRequest = (async () => {
    try {
      applySource(await decrypt(await loadPayload(), activeKey), true);
    } catch {
      const status = byId("updated-at");
      status.textContent = `${status.textContent.split("｜")[0]}｜更新失敗，請再試一次。`;
    } finally {
      refreshButton.disabled = false;
      refreshRequest = null;
      schedulePoll();
      checkSiteVersion();
    }
  })();
  return refreshRequest;
}

refreshButton.addEventListener("click", () => {
  if (availableVersion && reloadSite(availableVersion)) return;
  return refresh();
});
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState !== "visible") clearTimeout(pollTimer);
  else if (activeKey) refresh();
  else {
    if (fragment && !unlockButton.disabled) prefetchPayload();
    checkSiteVersion();
    schedulePoll();
  }
});
window.addEventListener("pageshow", (event) => {
  if (!event.persisted) return;
  if (activeKey) refresh();
  else {
    checkSiteVersion();
    schedulePoll();
  }
});

async function sendWebhook(content) {
  // multipart 保留原文，wait 會回傳 Discord 核發的訊息 ID 和時間。
  const sent = Date.now();
  const body = new FormData();
  body.append("payload_json", JSON.stringify({ content, allowed_mentions: { parse: [] } }));
  const response = await fetch(webhookURL + "?wait=true", {
    method: "POST", body, credentials: "omit", redirect: "error",
  });
  if (!response.ok) throw new Error();
  const { id, timestamp } = await response.json();
  if (typeof id !== "string" || !/^[0-9]{1,20}$/.test(id)) throw new Error();
  const time = Date.parse(timestamp);
  return { id, at: new Date(Number.isFinite(time) ? time : sent).toISOString() };
}

function showPending(id, operation, label) {
  if (alreadySynced(id, syncedSource)) {
    sendStatus.dataset.state = "synced";
    sendStatus.textContent = "已同步，請查看最近記帳或無法解析的訊息。";
    return;
  }
  pendingMessages.set(id, operation);
  sendStatus.dataset.state = "pending";
  renderDashboard();
  const guessed = [...new Set(ledger.entries.filter((entry) => entry.message_id === id)
    .map((entry) => entry.category))];
  sendStatus.textContent = "待同步｜" + (guessed.length ? "預估分類：" + guessed.join("、") : label);
  refresh();
}

byId("record-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const raw = recordInput.value;
  if (sendInProgress || !webhookURL || !raw.trim()) return;
  if (raw.startsWith(categoryCommand) || raw.startsWith(categoryNotice)) {
    sendStatus.dataset.state = "error";
    sendStatus.textContent = "請點選支出品項旁的「改分類」按鈕。";
    return;
  }
  sendInProgress = true;
  recordSend.disabled = true;
  recordInput.readOnly = true;
  sendStatus.dataset.state = "sending";
  sendStatus.textContent = "送出中…";
  try {
    const { id, at } = await sendWebhook(raw);
    showPending(id, { raw, at }, "新記帳");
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

function openCategoryEditor(entry) {
  if (sendInProgress || !webhookURL) return;
  editingEntry = entry;
  byId("edit-item").textContent = entry.item;
  const store = typeof entry.store === "string" ? entry.store.trim() : "";
  const storeDetail = byId("edit-store");
  storeDetail.textContent = store;
  storeDetail.hidden = !store;
  byId("manual-category-note").hidden = entry.category_source !== "manual";
  categorySelect.replaceChildren(...categories.map((category) => new Option(category)));
  const parsed = typeof entry.raw === "string" ? parsePreviewEntry(entry, categories) : null;
  if (parsed?.prefix && parsed.item === entry.item) {
    categorySelect.value = entry.category;
  } else {
    const latest = [...pendingMessages.values()].reverse().find((operation) => operation.item === entry.item);
    categorySelect.value = latest?.category ?? (Object.hasOwn(syncedSource.category_memory ?? {}, entry.item)
      ? syncedSource.category_memory[entry.item] : entry.category);
  }
  categoryStatus.textContent = "";
  categoryDialog.showModal();
}

categoryCancel.addEventListener("click", () => categoryDialog.close());
categoryDialog.addEventListener("cancel", (event) => {
  if (sendInProgress) event.preventDefault();
});

byId("category-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const category = categorySelect.value;
  if (sendInProgress || !webhookURL || !editingEntry || !categories.includes(category)) return;
  const { id: entryId, item } = editingEntry;
  const previous = ledger.entries.find((entry) => entry.id === entryId)?.category ?? editingEntry.category;
  sendInProgress = true;
  recordSend.disabled = true;
  categorySave.disabled = categoryCancel.disabled = categorySelect.disabled = true;
  categoryStatus.textContent = "送出中…";
  try {
    const { id } = await sendWebhook(`${categoryNotice}${item}｜分類：${previous} → ${category}`);
    categoryDialog.close();
    showPending(id, { item, category }, "已送出分類修正");
  } catch {
    categoryStatus.textContent = "無法確認送出，已保留所選分類。";
  } finally {
    sendInProgress = false;
    recordSend.disabled = !webhookURL;
    categorySave.disabled = categoryCancel.disabled = categorySelect.disabled = false;
  }
});

function positionComposer() {
  const viewport = window.visualViewport;
  if (viewport) {
    const inset = Math.max(0, window.innerHeight - viewport.height - viewport.offsetTop);
    composer.style.setProperty("--keyboard-inset", `${inset}px`);
  }
  fitCalendar();
}

window.addEventListener("resize", positionComposer);
if (window.visualViewport) {
  window.visualViewport.addEventListener("resize", positionComposer);
  window.visualViewport.addEventListener("scroll", positionComposer);
  positionComposer();
}
if (typeof ResizeObserver !== "undefined") {
  new ResizeObserver(() => fitCalendar()).observe(composer, { box: "border-box" });
}

initializePanelToggles();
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
schedulePoll();
