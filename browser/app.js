"use strict";

var SESSION_KEY = "kyoudai-browser-session-v1";
var HISTORY_KEY = "kyoudai-browser-history-v1";
var BOOKMARKS_KEY = "kyoudai-browser-bookmarks-v1";
var ENGINE_VALUE = "duckduckgo";

function $(id) { return document.getElementById(id); }

var tabsEl = $("tabs");
var newTabBtn = $("new-tab-btn");
var driverPill = $("driver-pill");
var backBtn = $("back-btn");
var forwardBtn = $("forward-btn");
var reloadBtn = $("reload-btn");
var homeBtn = $("home-btn");
var omniboxForm = $("omnibox-form");
var omniboxInput = $("omnibox-input");
var suggestionsEl = $("suggestions");
var bookmarkBtn = $("bookmark-btn");
var engineSelect = $("engine-select");
var readerBtn = $("reader-btn");
var findBtn = $("find-btn");
var saveBtn = $("save-btn");
var openExternalBtn = $("open-external-btn");
var findbar = $("findbar");
var findInput = $("find-input");
var findCount = $("find-count");
var findPrevBtn = $("find-prev-btn");
var findNextBtn = $("find-next-btn");
var findCloseBtn = $("find-close-btn");
var homeView = $("home-view");
var readerView = $("reader-view");
var frame = $("page-frame");
var loadingOverlay = $("loading-overlay");
var loadingText = $("loading-text");
var brandBtn = $("brand-btn");
var homeSearchForm = $("home-search-form");
var homeSearchInput = $("home-search-input");
var recentsList = $("recents-list");
var bookmarksList = $("bookmarks-list");
var readerError = $("reader-error");
var readerErrorTitle = $("reader-error-title");
var readerErrorText = $("reader-error-text");
var readerErrorUrl = $("reader-error-url");
var readerContent = $("reader-content");
var readerTitle = $("reader-title");
var readerUrl = $("reader-url");
var readerText = $("reader-text");
var readerLinks = $("reader-links");
var statusMsg = $("status-msg");
var shellCursor = $("shell-agent-cursor");
var shellCursorLabel = $("shell-agent-label");

var EMBEDDED = false;
try {
  EMBEDDED = new URLSearchParams(window.location.search).has("embed")
    || window.self !== window.top;
} catch (e) { EMBEDDED = false; }
if (EMBEDDED) { document.documentElement.classList.add("embedded"); }

var tabs = [];
var activeTabId = null;
var tabSeq = 0;
var entrySeq = 0;
var navSeqGlobal = 0;
var frameMode = "";
var frameOwnerTabId = null;
var frameOwnerEntryUid = 0;
var sessionTimer = null;

var historyItems = [];
var bookmarkItems = [];

var findQuery = "";
var findIndex = 0;
var findCountValue = 0;
var findSeq = 0;
var findTimer = null;
var findFallbackKey = "";
var findFallbackCount = 0;

var lastAgentSeq = 0;
var agentTimer = null;
var driverHideTimer = null;
var agentQueue = Promise.resolve();
var shellGlideToken = 0;
var shellCursorX = 0;
var shellCursorY = 0;
var shellCursorShown = false;

var suggestionItems = [];
var suggestionActive = -1;
var suggestTimer = null;
var suggestSeq = 0;
var suggestAbort = null;

/* ---------- small helpers ---------- */

function nowTs() { return Date.now(); }

function storageGet(key) {
  try { return window.localStorage.getItem(key); } catch (e) { return null; }
}
function storageSet(key, value) {
  try { window.localStorage.setItem(key, value); } catch (e) {}
}
function loadJsonArray(key) {
  try {
    var raw = storageGet(key);
    if (!raw) { return []; }
    var parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch (e) { return []; }
}
function saveJsonArray(key, value) {
  storageSet(key, JSON.stringify(value));
}

function announce(message) {
  statusMsg.textContent = message || "";
}

function makeEntry(fields) {
  var entry = {
    uid: ++entrySeq,
    view: fields.view || "home",
    url: fields.url || "",
    title: fields.title || "New Tab",
    query: fields.query || "",
    source: fields.source || ""
  };
  return entry;
}

function createTab(fields) {
  fields = fields || {};
  var tab = {
    id: fields.id || ("tab-" + (++tabSeq) + "-" + nowTs()),
    title: fields.title || "New Tab",
    url: fields.url || "",
    view: fields.view || "home",
    history: [],
    historyIndex: -1,
    _loadedUid: 0,
    _reader: null,
    _readerUrl: ""
  };
  if (Array.isArray(fields.history) && fields.history.length) {
    fields.history.forEach(function (raw) {
      if (!raw || typeof raw !== "object") { return; }
      var view = ["home", "reader", "iframe", "srcdoc"].indexOf(raw.view) >= 0
        ? raw.view : "home";
      var source = raw.source === "searchpage" || raw.source === "copied"
        ? raw.source : "";
      tab.history.push(makeEntry({
        view: view,
        url: typeof raw.url === "string" ? raw.url : "",
        title: typeof raw.title === "string" && raw.title ? raw.title : "New Tab",
        query: typeof raw.query === "string" ? raw.query : "",
        source: source
      }));
    });
    tab.historyIndex = typeof fields.historyIndex === "number"
      && fields.historyIndex >= 0 && fields.historyIndex < tab.history.length
      ? fields.historyIndex
      : tab.history.length - 1;
  }
  if (!tab.history.length) {
    tab.history.push(makeEntry({ view: "home", url: "", title: "New Tab" }));
    tab.historyIndex = 0;
  }
  var current = tab.history[tab.historyIndex];
  tab.view = current.view;
  tab.url = current.url || "";
  tab.title = current.title || "New Tab";
  return tab;
}

function getTab(id) {
  for (var i = 0; i < tabs.length; i++) {
    if (tabs[i].id === id) { return tabs[i]; }
  }
  return null;
}

function activeTab() { return getTab(activeTabId); }

function currentEntry(tab) {
  tab = tab || activeTab();
  if (!tab) { return null; }
  return tab.history[tab.historyIndex] || null;
}

function isStale(token, tab) {
  return token !== navSeqGlobal || !tab || tab.id !== activeTabId;
}

function encodePart(value) { return encodeURIComponent(value || ""); }

function fetchJson(url) {
  return fetch(url, { cache: "no-store" })
    .then(function (response) {
      return response.text().then(function (text) {
        var data = null;
        try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
        if (!response.ok) {
          var message = (data && data.error) ? data.error : ("HTTP " + response.status);
          throw new Error(message);
        }
        if (data === null) { throw new Error("empty response from server"); }
        if (data.error) { throw new Error(data.error); }
        return data;
      });
    });
}

function showLoading(text) {
  loadingText.textContent = text || "Loading";
  loadingOverlay.hidden = false;
}
function hideLoading() { loadingOverlay.hidden = true; }

function decodeEntities(text) {
  var area = document.createElement("textarea");
  area.innerHTML = text || "";
  return area.value;
}

function titleFromHtml(htmlText) {
  var match = /<title[^>]*>([^<]*)<\/title>/i.exec(htmlText || "");
  if (!match) { return ""; }
  return decodeEntities(match[1]).replace(/\s+/g, " ").trim();
}

function hostnameLabel(url) {
  try {
    var parsed = new URL(url);
    return parsed.hostname + (parsed.pathname && parsed.pathname !== "/" ? parsed.pathname : "");
  } catch (e) { return url || ""; }
}

function slugify(text) {
  var slug = String(text || "page").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  return slug || "page";
}

/* ---------- session / history / bookmarks storage ---------- */

function scheduleSaveSession() {
  if (sessionTimer) { window.clearTimeout(sessionTimer); }
  sessionTimer = window.setTimeout(saveSession, 150);
}

function saveSession() {
  try {
    var data = {
      version: 1,
      activeTabId: activeTabId,
      tabs: tabs.map(function (tab) {
        return {
          id: tab.id,
          title: tab.title,
          history: tab.history.map(function (entry) {
            return {
              view: entry.view,
              url: entry.url || "",
              title: entry.title || "",
              query: entry.query || "",
              source: entry.source || ""
            };
          }),
          historyIndex: tab.historyIndex
        };
      })
    };
    storageSet(SESSION_KEY, JSON.stringify(data));
  } catch (e) {}
}

function restoreSession() {
  var raw = storageGet(SESSION_KEY);
  if (!raw) { return false; }
  try {
    var data = JSON.parse(raw);
    if (!data || !Array.isArray(data.tabs) || !data.tabs.length) { return false; }
    var seen = {};
    data.tabs.forEach(function (rawTab) {
      if (!rawTab || typeof rawTab !== "object") { return; }
      var tab = createTab(rawTab);
      if (seen[tab.id]) { tab.id = "tab-" + (++tabSeq) + "-" + nowTs(); }
      seen[tab.id] = true;
      tabs.push(tab);
    });
    if (!tabs.length) { return false; }
    activeTabId = getTab(data.activeTabId) ? data.activeTabId : tabs[0].id;
    return true;
  } catch (e) {
    tabs = [];
    activeTabId = null;
    return false;
  }
}

function recordRecent(item) {
  if (!item || (!item.url && !item.query)) { return; }
  var title = item.title || item.query || hostnameLabel(item.url || "");
  var filtered = historyItems.filter(function (existing) {
    return !(existing.url === (item.url || "") && existing.query === (item.query || ""));
  });
  filtered.unshift({
    title: title,
    url: item.url || "",
    query: item.query || "",
    ts: nowTs()
  });
  historyItems = filtered.slice(0, 60);
  saveJsonArray(HISTORY_KEY, historyItems);
  renderHomeLists();
}

function updateRecentTitle(url, title) {
  if (!url || !title) { return; }
  var changed = false;
  historyItems.forEach(function (item) {
    if (item.url === url && item.title !== title) { item.title = title; changed = true; }
  });
  if (changed) {
    saveJsonArray(HISTORY_KEY, historyItems);
    renderHomeLists();
  }
}

function isBookmarkedFor(entry, tab) {
  if (!entry) { return false; }
  var url = entry.source === "searchpage" ? "" : (entry.url || "");
  var query = entry.source === "searchpage" ? (entry.query || "") : "";
  if (!url && !query) { return false; }
  return bookmarkItems.some(function (item) {
    return (item.url || "") === url && (item.query || "") === query;
  });
}

function toggleBookmark() {
  var tab = activeTab();
  var entry = currentEntry(tab);
  if (!tab || !entry) { return; }
  var isSearch = entry.source === "searchpage" || (!entry.url && !!entry.query);
  var url = isSearch ? "" : (entry.url || "");
  var query = isSearch ? (entry.query || "") : "";
  if (!url && !query) { return; }
  var existingIndex = -1;
  bookmarkItems.forEach(function (item, index) {
    if ((item.url || "") === url && (item.query || "") === query) { existingIndex = index; }
  });
  if (existingIndex >= 0) {
    bookmarkItems.splice(existingIndex, 1);
  } else {
    bookmarkItems.unshift({
      title: (entry.title || tab.title || query || hostnameLabel(url)).trim(),
      url: url,
      query: query,
      ts: nowTs()
    });
  }
  saveJsonArray(BOOKMARKS_KEY, bookmarkItems);
  renderHomeLists();
  syncToolbar();
}

/* ---------- view visibility ---------- */

function showHomeView() {
  homeView.hidden = false;
  readerView.hidden = true;
  frame.hidden = true;
  frameMode = "";
}

function showReaderView() {
  homeView.hidden = true;
  readerView.hidden = false;
  frame.hidden = true;
  frameMode = "";
}

function showFrameView(mode) {
  homeView.hidden = true;
  readerView.hidden = true;
  frame.hidden = false;
  frameMode = mode;
  if (mode === "framable") {
    frame.setAttribute("sandbox", "allow-scripts allow-same-origin allow-forms");
  } else {
    frame.setAttribute("sandbox", "allow-scripts allow-forms");
  }
}

function clearFrameSources() {
  frame.removeAttribute("src");
  frame.removeAttribute("srcdoc");
  frameOwnerTabId = null;
  frameOwnerEntryUid = 0;
}

function hideShellCursor() {
  shellCursorShown = false;
  shellGlideToken += 1;
  shellCursor.hidden = true;
}

/* ---------- tabs rendering ---------- */

function renderTabs() {
  tabsEl.innerHTML = "";
  tabs.forEach(function (tab) {
    var tabEl = document.createElement("div");
    tabEl.className = "tab";
    tabEl.setAttribute("role", "tab");
    tabEl.setAttribute("aria-selected", tab.id === activeTabId ? "true" : "false");
    tabEl.tabIndex = tab.id === activeTabId ? 0 : -1;
    tabEl.dataset.tabId = tab.id;

    var titleSpan = document.createElement("span");
    titleSpan.className = "tab-title";
    titleSpan.textContent = tab.title || "New Tab";
    tabEl.appendChild(titleSpan);

    var closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "tab-close";
    closeBtn.setAttribute("aria-label", "Close tab");
    closeBtn.title = "Close tab";
    closeBtn.textContent = "×";
    closeBtn.addEventListener("click", function (event) {
      event.stopPropagation();
      closeTab(tab.id);
    });
    tabEl.appendChild(closeBtn);

    tabEl.addEventListener("click", function () {
      if (tab.id !== activeTabId) { activateTab(tab.id); }
    });
    tabEl.addEventListener("keydown", function (event) {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        if (tab.id !== activeTabId) { activateTab(tab.id); }
      }
    });
    tabsEl.appendChild(tabEl);
  });
}

function syncTabChrome(tab) {
  if (!tab) { return; }
  var entry = currentEntry(tab);
  tab.title = (entry && entry.title) || tab.title || "New Tab";
  tab.url = (entry && entry.url) || "";
  tab.view = (entry && entry.view) || "home";
  renderTabs();
}

function syncToolbar() {
  var tab = activeTab();
  var entry = currentEntry(tab);
  if (!tab || !entry) {
    backBtn.disabled = true;
    forwardBtn.disabled = true;
    reloadBtn.disabled = true;
    bookmarkBtn.disabled = true;
    readerBtn.disabled = true;
    openExternalBtn.disabled = true;
    return;
  }
  backBtn.disabled = tab.historyIndex <= 0;
  forwardBtn.disabled = tab.historyIndex >= tab.history.length - 1;
  reloadBtn.disabled = entry.view === "home";
  var bookmarked = isBookmarkedFor(entry, tab);
  bookmarkBtn.disabled = !(entry.url || entry.query);
  bookmarkBtn.setAttribute("aria-pressed", bookmarked ? "true" : "false");
  readerBtn.disabled = !entry.url;
  readerBtn.setAttribute("aria-pressed", entry.view === "reader" ? "true" : "false");
  openExternalBtn.disabled = !(entry.url && /^https?:\/\//i.test(entry.url));
}

function syncOmnibox(tab) {
  tab = tab || activeTab();
  var entry = currentEntry(tab);
  if (!entry) { omniboxInput.value = ""; return; }
  if (entry.source === "searchpage" || (!entry.url && entry.query)) {
    omniboxInput.value = entry.query || "";
  } else {
    omniboxInput.value = entry.url || "";
  }
}

function refreshChrome(tab) {
  syncTabChrome(tab || activeTab());
  syncToolbar();
}

/* ---------- home lists ---------- */

function appendHomeItem(listEl, item, emptyText) {
  listEl.innerHTML = "";
  if (!item) {
    var empty = document.createElement("li");
    empty.className = "home-list-empty";
    empty.textContent = emptyText;
    listEl.appendChild(empty);
    return;
  }
}

function renderHomeLists() {
  recentsList.innerHTML = "";
  if (!historyItems.length) {
    var emptyRecent = document.createElement("li");
    emptyRecent.className = "home-list-empty";
    emptyRecent.textContent = "Nothing here yet";
    recentsList.appendChild(emptyRecent);
  } else {
    historyItems.slice(0, 10).forEach(function (item) {
      var li = document.createElement("li");
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "home-item";
      var titleSpan = document.createElement("span");
      titleSpan.className = "home-item-title";
      titleSpan.textContent = item.title || item.query || item.url || "";
      var detailSpan = document.createElement("span");
      detailSpan.className = "home-item-detail";
      detailSpan.textContent = item.query ? "Search" : hostnameLabel(item.url || "");
      btn.appendChild(titleSpan);
      btn.appendChild(detailSpan);
      btn.addEventListener("click", function () {
        if (item.query) { navigateSearch(item.query); }
        else if (item.url) { navigateToUrl(item.url); }
      });
      li.appendChild(btn);
      recentsList.appendChild(li);
    });
  }

  bookmarksList.innerHTML = "";
  if (!bookmarkItems.length) {
    var emptyBookmark = document.createElement("li");
    emptyBookmark.className = "home-list-empty";
    emptyBookmark.textContent = "Nothing here yet";
    bookmarksList.appendChild(emptyBookmark);
  } else {
    bookmarkItems.slice(0, 10).forEach(function (item) {
      var li = document.createElement("li");
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "home-item";
      var titleSpan = document.createElement("span");
      titleSpan.className = "home-item-title";
      titleSpan.textContent = item.title || item.query || item.url || "";
      var detailSpan = document.createElement("span");
      detailSpan.className = "home-item-detail";
      detailSpan.textContent = item.query ? "Search" : hostnameLabel(item.url || "");
      btn.appendChild(titleSpan);
      btn.appendChild(detailSpan);
      btn.addEventListener("click", function () {
        if (item.query) { navigateSearch(item.query); }
        else if (item.url) { navigateToUrl(item.url); }
      });
      li.appendChild(btn);
      bookmarksList.appendChild(li);
    });
  }
}

/* ---------- reader rendering ---------- */

function renderReaderLinks(links) {
  readerLinks.innerHTML = "";
  (links || []).forEach(function (link) {
    if (!link || !link.url) { return; }
    var li = document.createElement("li");
    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "reader-link";
    btn.dataset.url = link.url;
    btn.textContent = link.text || link.url;
    btn.title = link.url;
    btn.addEventListener("click", function () { navigateToUrl(link.url); });
    li.appendChild(btn);
    readerLinks.appendChild(li);
  });
}

function renderReaderData(data, requestedUrl) {
  var tab = activeTab();
  readerError.hidden = true;
  readerContent.hidden = false;
  readerTitle.textContent = data.title || hostnameLabel(data.url || requestedUrl || "");
  readerUrl.textContent = data.url || requestedUrl || "";
  readerText.textContent = data.text || "";
  renderReaderLinks(data.links || []);
  if (tab) {
    tab._reader = {
      title: data.title || "",
      url: data.url || requestedUrl || "",
      text: data.text || "",
      links: data.links || []
    };
    tab._readerUrl = data.url || requestedUrl || "";
  }
}

function renderReaderMessage(title, message, url) {
  readerContent.hidden = true;
  readerError.hidden = false;
  readerErrorTitle.textContent = title || "Could not load this page";
  readerErrorText.textContent = message || "";
  readerErrorUrl.textContent = url || "";
  var tab = activeTab();
  if (tab) {
    tab._reader = {
      title: title || "",
      url: url || "",
      text: (title ? title + "\n\n" : "") + (message || ""),
      links: []
    };
    tab._readerUrl = url || "";
  }
}

/* ---------- navigation ---------- */

function pushEntry(tab, entry) {
  entry.uid = ++entrySeq;
  if (tab.historyIndex < tab.history.length - 1) {
    tab.history = tab.history.slice(0, tab.historyIndex + 1);
  }
  tab.history.push(entry);
  tab.historyIndex = tab.history.length - 1;
  tab.view = entry.view;
  tab.url = entry.url || "";
  tab.title = entry.title || tab.title || "New Tab";
  return entry;
}

function isUrlLike(value) {
  var text = String(value || "").trim();
  if (!text || /\s/.test(text)) { return false; }
  if (/^https?:\/\//i.test(text) || text.indexOf("//") === 0) { return true; }
  if (/^(localhost|127\.0\.0\.1)(:\d+)?([/?#]|$)/i.test(text)) { return true; }
  if (/^\d{1,3}(\.\d{1,3}){3}(:\d+)?([/?#]|$)/.test(text)) { return true; }
  var match = /^[a-z0-9-]+(\.[a-z0-9-]+)+(:\d+)?([/?#]\S*)?$/i.exec(text);
  if (!match) { return false; }
  var hostPart = text.split(/[:/?#]/)[0];
  var labels = hostPart.split(".");
  var last = labels[labels.length - 1] || "";
  return last.length >= 2;
}

function normalizeUrl(value) {
  var text = String(value || "").trim();
  if (/^https?:\/\//i.test(text)) { return text; }
  if (text.indexOf("//") === 0) { return "https:" + text; }
  return "https://" + text;
}

function navigateToInput(value) {
  var text = String(value || "").trim();
  if (!text) { navigateHome(); return; }
  if (isUrlLike(text)) { navigateToUrl(normalizeUrl(text)); }
  else { navigateSearch(text); }
}

function navigateSearch(query) {
  var tab = activeTab();
  if (!tab) { return; }
  var q = String(query || "").trim();
  if (!q) { navigateHome(); return; }
  hideSuggestions();
  resetFind(true);
  hideShellCursor();
  var entry = pushEntry(tab, makeEntry({
    view: "srcdoc",
    source: "searchpage",
    query: q,
    url: "",
    title: q + " - DuckDuckGo"
  }));
  refreshChrome(tab);
  loadEntry(tab, entry, { record: true });
}

function navigateToUrl(url) {
  var tab = activeTab();
  if (!tab || !url) { return; }
  hideSuggestions();
  resetFind(true);
  hideShellCursor();
  var target = normalizeUrl(url);
  var entry = pushEntry(tab, makeEntry({
    view: "iframe",
    source: "",
    url: target,
    title: hostnameLabel(target) || target
  }));
  refreshChrome(tab);
  loadEntry(tab, entry, { record: true });
}

function navigateHome() {
  var tab = activeTab();
  if (!tab) { return; }
  var entry = currentEntry(tab);
  if (entry && entry.view === "home" && homeView.hidden === false) {
    syncOmnibox(tab);
    return;
  }
  hideSuggestions();
  resetFind(true);
  hideShellCursor();
  var homeEntry = pushEntry(tab, makeEntry({ view: "home", url: "", title: "New Tab" }));
  refreshChrome(tab);
  loadEntry(tab, homeEntry, { record: false });
}

function historyBack() {
  var tab = activeTab();
  if (!tab || tab.historyIndex <= 0) { return; }
  tab.historyIndex -= 1;
  var entry = currentEntry(tab);
  resetFind(true);
  hideShellCursor();
  refreshChrome(tab);
  loadEntry(tab, entry, { record: false });
}

function historyForward() {
  var tab = activeTab();
  if (!tab || tab.historyIndex >= tab.history.length - 1) { return; }
  tab.historyIndex += 1;
  var entry = currentEntry(tab);
  resetFind(true);
  hideShellCursor();
  refreshChrome(tab);
  loadEntry(tab, entry, { record: false });
}

function reloadCurrent() {
  var tab = activeTab();
  var entry = currentEntry(tab);
  if (!tab || !entry || entry.view === "home") { return; }
  tab._loadedUid = 0;
  if (frameOwnerTabId === tab.id) { clearFrameSources(); }
  loadEntry(tab, entry, { record: false });
}

async function loadCopiedEntry(tab, entry, token) {
  var data = await fetchJson("/api/read?url=" + encodePart(entry.url) + "&format=html");
  if (isStale(token, tab)) { return false; }
  if (data.binary) {
    entry.view = "reader";
    entry.title = hostnameLabel(data.url || entry.url) || entry.title;
    tab.view = "reader";
    tab.url = entry.url;
    tab.title = entry.title;
    showReaderView();
    renderReaderMessage(
      "Binary content",
      "This resource is not an HTML page, so its text cannot be shown here. Use Open externally to open it in another application.",
      data.url || entry.url
    );
    tab._loadedUid = entry.uid;
    refreshChrome(tab);
    syncOmnibox(tab);
    return true;
  }
  if (!data.html) { throw new Error("The server returned no page content for this address."); }
  entry.url = data.url || entry.url;
  if (data.title) { entry.title = data.title; }
  tab.url = entry.url;
  tab.title = entry.title;
  tab.view = "srcdoc";
  showFrameView("copied");
  frame.removeAttribute("src");
  frame.srcdoc = data.html;
  frameOwnerTabId = tab.id;
  frameOwnerEntryUid = entry.uid;
  tab._reader = {
    title: data.title || entry.title || "",
    url: entry.url,
    text: data.text || "",
    links: data.links || []
  };
  tab._readerUrl = entry.url;
  return true;
}

async function loadSearchEntry(tab, entry, token) {
  var data = await fetchJson(
    "/api/searchpage?q=" + encodePart(entry.query) + "&engine=" + encodePart(ENGINE_VALUE)
  );
  if (isStale(token, tab)) { return false; }
  if (!data.html) { throw new Error("The search page returned no content."); }
  entry.url = data.url || entry.url;
  var extractedTitle = titleFromHtml(data.html);
  entry.title = extractedTitle || (entry.query + " - DuckDuckGo");
  tab.url = entry.url;
  tab.title = entry.title;
  tab.view = "srcdoc";
  showFrameView("copied");
  frame.removeAttribute("src");
  frame.srcdoc = data.html;
  frameOwnerTabId = tab.id;
  frameOwnerEntryUid = entry.uid;
  return true;
}

async function loadReaderEntry(tab, entry, token) {
  if (tab._reader && tab._readerUrl === entry.url && entry.view === "reader") {
    showReaderView();
    readerError.hidden = true;
    readerContent.hidden = false;
    readerTitle.textContent = tab._reader.title || hostnameLabel(entry.url);
    readerUrl.textContent = entry.url;
    readerText.textContent = tab._reader.text || "";
    renderReaderLinks(tab._reader.links || []);
    // renderReaderLinks rebuilds tab._reader through closure state below.
    tab._reader = {
      title: readerTitle.textContent,
      url: entry.url,
      text: readerText.textContent,
      links: tab._reader.links || []
    };
    return true;
  }
  var data = await fetchJson("/api/read?url=" + encodePart(entry.url));
  if (isStale(token, tab)) { return false; }
  showReaderView();
  if (data.binary) {
    renderReaderMessage(
      "Binary content",
      "This resource is not an HTML page, so its text cannot be shown here. Use Open externally to open it in another application.",
      data.url || entry.url
    );
    return true;
  }
  entry.url = data.url || entry.url;
  if (data.title) { entry.title = data.title; }
  tab.url = entry.url;
  tab.title = entry.title;
  renderReaderData(data, entry.url);
  return true;
}

async function loadEntry(tab, entry, options) {
  options = options || {};
  if (!tab || !entry) { return; }
  var token = ++navSeqGlobal;
  tab.view = entry.view;
  tab.url = entry.url || "";
  tab.title = entry.title || tab.title || "New Tab";
  refreshChrome(tab);
  syncToolbar();

  if (entry.view === "home") {
    clearFrameSources();
    showHomeView();
    tab._loadedUid = entry.uid;
    frameMode = "";
    syncOmnibox(tab);
    hideLoading();
    refreshChrome(tab);
    scheduleSaveSession();
    return;
  }

  showLoading(entry.source === "searchpage" ? "Searching DuckDuckGo" : "Loading page");
  announce(tab.title || "Loading");

  try {
    var loaded = false;
    if (entry.view === "reader") {
      loaded = await loadReaderEntry(tab, entry, token);
    } else if (entry.view === "srcdoc" && entry.source === "searchpage") {
      loaded = await loadSearchEntry(tab, entry, token);
    } else if (entry.view === "srcdoc") {
      loaded = await loadCopiedEntry(tab, entry, token);
    } else {
      // Direct URL: ask the server whether the page may be framed.
      var check = await fetchJson("/api/framecheck?url=" + encodePart(entry.url));
      if (isStale(token, tab)) { return; }
      if (check && check.framable) {
        entry.view = "iframe";
        entry.source = "";
        entry.url = check.url || entry.url;
        tab.view = "iframe";
        tab.url = entry.url;
        showFrameView("framable");
        frame.removeAttribute("srcdoc");
        frame.removeAttribute("src");
        void frame.offsetWidth;
        frame.src = entry.url;
        frameOwnerTabId = tab.id;
        frameOwnerEntryUid = entry.uid;
        loaded = true;
      } else {
        entry.view = "srcdoc";
        entry.source = "copied";
        loaded = await loadCopiedEntry(tab, entry, token);
      }
    }
    if (isStale(token, tab) || !loaded) { return; }
    tab._loadedUid = entry.uid;
    tab.view = entry.view;
    tab.url = entry.url || "";
    tab.title = entry.title || tab.title;
    if (options.record) {
      if (entry.source === "searchpage") {
        recordRecent({ title: entry.title, url: "", query: entry.query || "" });
      } else if (entry.url) {
        recordRecent({ title: entry.title, url: entry.url, query: "" });
      }
    } else if (entry.url && entry.title) {
      updateRecentTitle(entry.url, entry.title);
    }
    refreshChrome(tab);
    syncOmnibox(tab);
    scheduleSaveSession();
  } catch (err) {
    if (isStale(token, tab)) { return; }
    var message = err && err.message ? err.message : "The page could not be loaded.";
    showReaderView();
    renderReaderMessage(
      "Could not load this page",
      message,
      entry.url || entry.query || ""
    );
    tab.view = entry.view;
    refreshChrome(tab);
    syncToolbar();
    syncOmnibox(tab);
    announce(message);
  } finally {
    if (token === navSeqGlobal) { hideLoading(); }
  }
}

/* ---------- tabs management ---------- */

function activateTab(id, options) {
  options = options || {};
  var tab = getTab(id);
  if (!tab) { return; }
  var switching = activeTabId !== id;
  activeTabId = id;
  if (switching) {
    resetFind(true);
    hideShellCursor();
    hideSuggestions();
  }
  renderTabs();
  var entry = currentEntry(tab);
  if (!entry) { return; }
  syncTabChrome(tab);
  syncToolbar();
  syncOmnibox(tab);

  var frameShowsThis = frameOwnerTabId === tab.id && frameOwnerEntryUid === entry.uid;
  if ((entry.view === "iframe" || entry.view === "srcdoc") && frameShowsThis && frame.hidden === false) {
    showFrameView(entry.view === "iframe" ? "framable" : "copied");
    hideLoading();
    scheduleSaveSession();
    return;
  }
  if (entry.view === "home") {
    clearFrameSources();
    showHomeView();
    tab._loadedUid = entry.uid;
    hideLoading();
    scheduleSaveSession();
    return;
  }
  if (options.load === false) {
    if (entry.view === "reader") { showReaderView(); }
    scheduleSaveSession();
    return;
  }
  loadEntry(tab, entry, { record: false });
}

function newTab() {
  var tab = createTab({});
  tabs.push(tab);
  activateTab(tab.id, { load: true });
  homeSearchInput.focus();
  return tab;
}

function closeTab(id) {
  var index = -1;
  tabs.forEach(function (tab, i) { if (tab.id === id) { index = i; } });
  if (index < 0) { return; }
  var wasActive = activeTabId === id;
  tabs.splice(index, 1);
  if (!tabs.length) {
    var fresh = createTab({});
    tabs.push(fresh);
    activeTabId = fresh.id;
    clearFrameSources();
    showHomeView();
    renderTabs();
    syncToolbar();
    syncOmnibox(fresh);
    scheduleSaveSession();
    return;
  }
  if (wasActive) {
    var next = tabs[Math.min(index, tabs.length - 1)];
    clearFrameSources();
    activateTab(next.id);
  } else {
    renderTabs();
    scheduleSaveSession();
  }
}

/* ---------- reader button ---------- */

function toggleReader() {
  var tab = activeTab();
  var entry = currentEntry(tab);
  if (!tab || !entry || !entry.url) { return; }
  if (entry.view === "reader") {
    historyBack();
    return;
  }
  resetFind(true);
  hideShellCursor();
  var readerEntry = pushEntry(tab, makeEntry({
    view: "reader",
    url: entry.url,
    title: entry.title || tab.title || hostnameLabel(entry.url)
  }));
  refreshChrome(tab);
  loadEntry(tab, readerEntry, { record: false });
}

/* ---------- find in page ---------- */

function unwrapMarks(root) {
  if (!root || !root.querySelectorAll) { return; }
  var marks = root.querySelectorAll("mark.find-hit");
  Array.prototype.forEach.call(marks, function (mark) {
    if (mark.parentNode) {
      mark.parentNode.replaceChild(document.createTextNode(mark.textContent), mark);
    }
  });
  try { root.normalize(); } catch (e) {}
}

function markMatches(container, query, index) {
  unwrapMarks(container);
  if (!query) { return { count: 0, index: 0 }; }
  var ownerDocument = container.nodeType === 9 ? container : container.ownerDocument;
  if (!ownerDocument || !ownerDocument.createTreeWalker) { return { count: 0, index: 0 }; }
  var walker = ownerDocument.createTreeWalker(container, NodeFilter.SHOW_TEXT, {
    acceptNode: function (node) {
      if (!node.nodeValue || !node.nodeValue.trim()) { return NodeFilter.FILTER_REJECT; }
      var parent = node.parentNode;
      if (parent && /^(SCRIPT|STYLE|NOSCRIPT|TEMPLATE|TEXTAREA)$/.test(parent.nodeName || "")) {
        return NodeFilter.FILTER_REJECT;
      }
      return NodeFilter.FILTER_ACCEPT;
    }
  });
  var textNodes = [];
  var node = null;
  while ((node = walker.nextNode())) { textNodes.push(node); }
  var needle = String(query).toLowerCase();
  var marks = [];
  textNodes.forEach(function (textNode) {
    var value = textNode.nodeValue || "";
    var lowerValue = value.toLowerCase();
    var pos = lowerValue.indexOf(needle);
    if (pos === -1) { return; }
    var fragment = ownerDocument.createDocumentFragment();
    var cursorPos = 0;
    while (pos !== -1) {
      if (pos > cursorPos) {
        fragment.appendChild(ownerDocument.createTextNode(value.slice(cursorPos, pos)));
      }
      var mark = ownerDocument.createElement("mark");
      mark.className = "find-hit";
      mark.style.background = "#fde68a";
      mark.style.color = "#111827";
      mark.textContent = value.slice(pos, pos + query.length);
      fragment.appendChild(mark);
      marks.push(mark);
      cursorPos = pos + query.length;
      pos = lowerValue.indexOf(needle, cursorPos);
    }
    if (cursorPos < value.length) {
      fragment.appendChild(ownerDocument.createTextNode(value.slice(cursorPos)));
    }
    if (textNode.parentNode) { textNode.parentNode.replaceChild(fragment, textNode); }
  });
  var count = marks.length;
  if (!count) { return { count: 0, index: 0 }; }
  var activeIndex = ((index || 0) % count + count) % count;
  marks.forEach(function (mark, i) {
    var isActive = i === activeIndex;
    mark.className = isActive ? "find-hit find-active" : "find-hit";
    mark.style.background = isActive ? "#f59e0b" : "#fde68a";
    mark.style.color = "#111827";
    if (isActive) {
      try { mark.scrollIntoView({ block: "center", inline: "nearest" }); } catch (e) {}
    }
  });
  return { count: count, index: activeIndex };
}

function clearFindVisuals() {
  if (!frame.hidden && frameMode === "copied" && frame.contentWindow) {
    try {
      frame.contentWindow.postMessage({ type: "kyoudai-find", q: "", index: 0 }, "*");
    } catch (e) {}
  } else if (!frame.hidden && frameMode === "framable") {
    try { unwrapMarks(frame.contentWindow.document); } catch (e) {}
  }
  unwrapMarks(homeView);
  unwrapMarks(readerView);
}

function updateFindCountText() {
  if (!findQuery) { findCount.textContent = ""; return; }
  if (findCountValue > 0) {
    findCount.textContent = (findIndex + 1) + " of " + findCountValue;
  } else {
    findCount.textContent = "0 of 0";
  }
}

function resetFind(clearVisuals) {
  findSeq += 1;
  findQuery = "";
  findIndex = 0;
  findCountValue = 0;
  findFallbackKey = "";
  findFallbackCount = 0;
  if (findInput) { findInput.value = ""; }
  findCount.textContent = "";
  if (clearVisuals) { clearFindVisuals(); }
}

function closeFind() {
  resetFind(true);
  findbar.hidden = true;
  findBtn.setAttribute("aria-expanded", "false");
}

function countOccurrences(haystack, needle) {
  if (!haystack || !needle) { return 0; }
  var hay = String(haystack).toLowerCase();
  var need = String(needle).toLowerCase();
  var count = 0;
  var pos = hay.indexOf(need);
  while (pos !== -1) {
    count += 1;
    pos = hay.indexOf(need, pos + Math.max(1, need.length));
  }
  return count;
}

async function runFind() {
  var token = ++findSeq;
  var query = findInput.value;
  findQuery = query;
  if (!query) {
    findIndex = 0;
    findCountValue = 0;
    clearFindVisuals();
    updateFindCountText();
    return;
  }
  var tab = activeTab();
  var entry = currentEntry(tab);

  if (!frame.hidden && frameMode === "copied") {
    findCount.textContent = "Searching";
    if (frame.contentWindow) {
      frame.contentWindow.postMessage(
        { type: "kyoudai-find", q: query, index: findIndex }, "*"
      );
    }
    return;
  }

  if (!frame.hidden && frameMode === "framable") {
    var framed = null;
    try {
      framed = frame.contentWindow ? frame.contentWindow.document : null;
    } catch (e) { framed = null; }
    if (framed && framed.body) {
      var framedResult = markMatches(framed, query, findIndex);
      findCountValue = framedResult.count;
      findIndex = framedResult.index;
      updateFindCountText();
      return;
    }
    var fallbackUrl = entry && entry.url ? entry.url : "";
    if (!fallbackUrl) { findCountValue = 0; updateFindCountText(); return; }
    var fallbackKey = fallbackUrl + "\n" + query;
    if (fallbackKey === findFallbackKey) {
      findCountValue = findFallbackCount;
      if (findCountValue > 0) {
        findIndex = ((findIndex % findCountValue) + findCountValue) % findCountValue;
      } else { findIndex = 0; }
      updateFindCountText();
      return;
    }
    try {
      var data = await fetchJson("/api/read?url=" + encodePart(fallbackUrl));
      if (token !== findSeq) { return; }
      findFallbackCount = data.binary ? 0 : countOccurrences(data.text || "", query);
      findFallbackKey = fallbackKey;
      findCountValue = findFallbackCount;
      if (findCountValue > 0) {
        findIndex = ((findIndex % findCountValue) + findCountValue) % findCountValue;
      } else { findIndex = 0; }
      updateFindCountText();
    } catch (e) {
      if (token === findSeq) {
        findCountValue = 0;
        findIndex = 0;
        updateFindCountText();
      }
    }
    return;
  }

  var container = !readerView.hidden ? readerView : homeView;
  var result = markMatches(container, query, findIndex);
  findCountValue = result.count;
  findIndex = result.index;
  updateFindCountText();
}

function stepFind(delta) {
  if (!findQuery) { return; }
  if (findCountValue > 0) {
    findIndex = (((findIndex + delta) % findCountValue) + findCountValue) % findCountValue;
  } else {
    findIndex = 0;
  }
  runFind();
}

/* ---------- save page text ---------- */

async function savePageText() {
  var tab = activeTab();
  var entry = currentEntry(tab);
  var text = "";
  var title = (tab && tab.title) || "page";
  try {
    if (tab && tab._reader && tab._reader.text && entry && entry.view === "reader") {
      text = tab._reader.text;
      title = tab._reader.title || title;
    } else if (entry && entry.url && /^https?:\/\//i.test(entry.url)) {
      var data = await fetchJson("/api/read?url=" + encodePart(entry.url));
      if (data.binary) {
        text = "";
        throw new Error("This resource has no readable page text to save.");
      }
      text = data.text || "";
      title = data.title || title;
    } else if (!homeView.hidden) {
      text = homeView.innerText || "";
      title = "Kyoudai Browser home";
    } else if (!readerView.hidden && tab && tab._reader) {
      text = tab._reader.text || "";
      title = tab._reader.title || title;
    } else {
      throw new Error("There is no page text to save for this view.");
    }
  } catch (err) {
    announce(err && err.message ? err.message : "Could not save page text.");
    return;
  }
  var blob = new Blob([String(text || "")], { type: "text/plain;charset=utf-8" });
  var objectUrl = URL.createObjectURL(blob);
  var anchor = document.createElement("a");
  anchor.href = objectUrl;
  anchor.download = slugify(title) + ".txt";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(function () { URL.revokeObjectURL(objectUrl); }, 1000);
}

/* ---------- omnibox suggestions ---------- */

function hideSuggestions() {
  suggestionsEl.hidden = true;
  suggestionActive = -1;
  suggestionItems = [];
  omniboxInput.setAttribute("aria-expanded", "false");
}

function localSuggestionItems(query) {
  var needle = String(query || "").trim().toLowerCase();
  var items = [];
  function matches(text) {
    if (!needle) { return true; }
    return String(text || "").toLowerCase().indexOf(needle) !== -1;
  }
  historyItems.forEach(function (item) {
    var haystack = item.title + " " + (item.url || "") + " " + (item.query || "");
    if (!matches(haystack)) { return; }
    items.push({
      kindLabel: "Recent",
      label: item.title || item.query || item.url || "",
      detail: item.query ? "Search" : hostnameLabel(item.url || ""),
      type: item.query ? "search" : "url",
      value: item.query || item.url || ""
    });
  });
  bookmarkItems.forEach(function (item) {
    var haystack = item.title + " " + (item.url || "") + " " + (item.query || "");
    if (!matches(haystack)) { return; }
    items.push({
      kindLabel: "Bookmark",
      label: item.title || item.query || item.url || "",
      detail: item.query ? "Search" : hostnameLabel(item.url || ""),
      type: item.query ? "search" : "url",
      value: item.query || item.url || ""
    });
  });
  return items;
}

function dedupeSuggestions(items) {
  var seen = {};
  var out = [];
  items.forEach(function (item) {
    if (!item || !item.value && !item.label) { return; }
    var key = item.type + "\n" + String(item.value || item.label).toLowerCase();
    if (seen[key]) { return; }
    seen[key] = true;
    out.push(item);
  });
  return out;
}

function renderSuggestions(items) {
  suggestionItems = items.slice(0, 10);
  suggestionActive = suggestionItems.length ? 0 : -1;
  suggestionsEl.innerHTML = "";
  if (!suggestionItems.length) {
    hideSuggestions();
    return;
  }
  suggestionItems.forEach(function (item, index) {
    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "suggestion" + (index === suggestionActive ? " active" : "");
    btn.setAttribute("role", "option");
    btn.setAttribute("aria-selected", index === suggestionActive ? "true" : "false");
    var kindSpan = document.createElement("span");
    kindSpan.className = "suggestion-kind";
    kindSpan.textContent = item.kindLabel || "";
    var labelSpan = document.createElement("span");
    labelSpan.className = "suggestion-label";
    labelSpan.textContent = item.label || "";
    var detailSpan = document.createElement("span");
    detailSpan.className = "suggestion-detail";
    detailSpan.textContent = item.detail || "";
    btn.appendChild(kindSpan);
    btn.appendChild(labelSpan);
    btn.appendChild(detailSpan);
    btn.addEventListener("pointerdown", function (event) {
      event.preventDefault();
      selectSuggestion(index);
    });
    btn.addEventListener("mouseenter", function () {
      suggestionActive = index;
      paintSuggestionActive();
    });
    suggestionsEl.appendChild(btn);
  });
  suggestionsEl.hidden = false;
  omniboxInput.setAttribute("aria-expanded", "true");
}

function paintSuggestionActive() {
  var buttons = suggestionsEl.querySelectorAll(".suggestion");
  Array.prototype.forEach.call(buttons, function (btn, index) {
    var isActive = index === suggestionActive;
    btn.classList.toggle("active", isActive);
    btn.setAttribute("aria-selected", isActive ? "true" : "false");
  });
}

function selectSuggestion(index) {
  var item = suggestionItems[index];
  if (!item) { return; }
  hideSuggestions();
  if (item.type === "search") { navigateSearch(item.value || item.label); }
  else if (item.type === "url") { navigateToUrl(item.value); }
  else { navigateToInput(item.value || item.label); }
}

function refreshSuggestions(remoteItems) {
  var query = omniboxInput.value.trim();
  var local = localSuggestionItems(query);
  var combined = dedupeSuggestions(local.concat(remoteItems || []));
  if (!query) {
    renderSuggestions(combined);
    return;
  }
  var searchItem = {
    kindLabel: "Search",
    label: query,
    detail: "DuckDuckGo",
    type: "search",
    value: query
  };
  // Keep the typed query first only when no local entry matches it exactly;
  // otherwise local matches lead and the typed search follows remote items.
  var hasExactLocal = local.some(function (item) {
    return String(item.value || "").toLowerCase() === query.toLowerCase()
      || String(item.label || "").toLowerCase() === query.toLowerCase();
  });
  var ordered = hasExactLocal
    ? dedupeSuggestions(local.concat(remoteItems || []).concat([searchItem]))
    : dedupeSuggestions([searchItem].concat(local).concat(remoteItems || []));
  renderSuggestions(ordered);
}

async function fetchRemoteSuggestions(query) {
  var seq = ++suggestSeq;
  if (suggestAbort) { try { suggestAbort.abort(); } catch (e) {} }
  var controller = null;
  try {
    controller = new AbortController();
    suggestAbort = controller;
  } catch (e) { controller = null; }
  try {
    var options = { cache: "no-store" };
    if (controller) { options.signal = controller.signal; }
    var response = await fetch(
      "/api/suggest?q=" + encodePart(query) + "&engine=" + encodePart(ENGINE_VALUE),
      options
    );
    var data = null;
    try { data = await response.json(); } catch (e) { data = null; }
    if (seq !== suggestSeq) { return; }
    var remote = [];
    if (data && Array.isArray(data.suggestions)) {
      data.suggestions.forEach(function (text) {
        remote.push({
          kindLabel: "Search",
          label: String(text),
          detail: "DuckDuckGo",
          type: "search",
          value: String(text)
        });
      });
    }
    if (omniboxInput.value.trim() === query) { refreshSuggestions(remote); }
  } catch (err) {
    if (seq === suggestSeq && !(err && err.name === "AbortError")) {
      refreshSuggestions([]);
    }
  }
}

function queueSuggestions() {
  if (suggestTimer) { window.clearTimeout(suggestTimer); }
  var query = omniboxInput.value.trim();
  if (!query) {
    renderSuggestions(localSuggestionItems(""));
    return;
  }
  refreshSuggestions([]);
  suggestTimer = window.setTimeout(function () { fetchRemoteSuggestions(query); }, 140);
}

/* ---------- agent cursor ---------- */

function showDriverPill() {
  driverPill.hidden = false;
  if (driverHideTimer) { window.clearTimeout(driverHideTimer); }
  driverHideTimer = window.setTimeout(function () {
    driverPill.hidden = true;
    hideShellCursor();
  }, 6000);
}

function elementLabelText(el) {
  if (!el) { return ""; }
  var text = "";
  try { text = el.innerText || el.textContent || ""; } catch (e) { text = ""; }
  if (!text && el.value) { text = el.value; }
  if (!text && el.getAttribute) {
    text = el.getAttribute("aria-label") || el.getAttribute("title") || el.getAttribute("value") || el.getAttribute("data-url") || "";
  }
  return String(text).replace(/\s+/g, " ").trim();
}

function shellCandidates() {
  var selectors = [
    "#home-view a[href]", "#home-view button", "#home-view input",
    "#reader-view a[href]", "#reader-view button",
    ".toolbar button", ".toolbar input", ".toolbar select", ".findbar button", ".findbar input"
  ];
  var found = [];
  selectors.forEach(function (selector) {
    Array.prototype.forEach.call(document.querySelectorAll(selector), function (el) {
      if (found.indexOf(el) === -1) { found.push(el); }
    });
  });
  return found.filter(function (el) {
    var rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  });
}

function findShellTarget(target) {
  if (!target || typeof target !== "object") { return null; }
  var roots = [homeView, readerView, document.getElementById("toolbar")];
  if (target.selector) {
    for (var r = 0; r < roots.length; r++) {
      if (!roots[r]) { continue; }
      try {
        var bySelector = roots[r].querySelector(target.selector);
        if (bySelector) { return bySelector; }
      } catch (e) {}
    }
  }
  var candidates = shellCandidates();
  var i;
  if (target.href) {
    for (i = 0; i < candidates.length; i++) {
      var candidateHref = candidates[i].getAttribute("data-url")
        || candidates[i].getAttribute("href") || "";
      var absolute = candidateHref;
      try { absolute = new URL(candidateHref, window.location.href).href; } catch (e) {}
      if (candidateHref === target.href || absolute === target.href) { return candidates[i]; }
    }
    for (i = 0; i < candidates.length; i++) {
      var secondHref = candidates[i].getAttribute("data-url")
        || candidates[i].getAttribute("href") || "";
      if (secondHref && (secondHref.indexOf(target.href) !== -1 || target.href.indexOf(secondHref) !== -1)) {
        return candidates[i];
      }
    }
  }
  if (target.text) {
    var needle = String(target.text).replace(/\s+/g, " ").trim().toLowerCase();
    for (i = 0; i < candidates.length; i++) {
      if (elementLabelText(candidates[i]).toLowerCase() === needle) { return candidates[i]; }
    }
    for (i = 0; i < candidates.length; i++) {
      if (elementLabelText(candidates[i]).toLowerCase().indexOf(needle) !== -1) {
        return candidates[i];
      }
    }
  }
  return null;
}

function nextFrame() {
  return new Promise(function (resolve) { requestAnimationFrame(function () { resolve(); }); });
}

async function shellGlide(command) {
  var token = ++shellGlideToken;
  var action = command.action || "move";
  var target = command.target || {};
  var label = command.label
    || target.text || target.href || target.selector || action;
  var el = findShellTarget(target);
  shellCursorLabel.textContent = String(label);
  shellCursor.hidden = false;
  shellCursorShown = true;
  if (!shellCursorX && !shellCursorY) {
    var viewportRect0 = $("viewport").getBoundingClientRect();
    shellCursorX = viewportRect0.width / 2;
    shellCursorY = viewportRect0.height / 2;
  }

  var destX = shellCursorX;
  var destY = shellCursorY;
  if (el) {
    try { el.scrollIntoView({ block: "center", inline: "center" }); } catch (e) {}
    await nextFrame();
    if (token !== shellGlideToken) { return; }
    var rect = el.getBoundingClientRect();
    var viewportRect = $("viewport").getBoundingClientRect();
    destX = rect.left - viewportRect.left + rect.width / 2;
    destY = rect.top - viewportRect.top + rect.height / 2;
  } else {
    var viewportRect2 = $("viewport").getBoundingClientRect();
    destX = viewportRect2.width / 2;
    destY = viewportRect2.height / 2;
  }

  var startX = shellCursorX;
  var startY = shellCursorY;
  var startTime = null;
  var duration = 480;
  await new Promise(function (resolve) {
    function step(ts) {
      if (token !== shellGlideToken) { resolve(); return; }
      if (!startTime) { startTime = ts; }
      var progress = Math.min(1, (ts - startTime) / duration);
      var eased = progress < 0.5
        ? 4 * progress * progress * progress
        : 1 - Math.pow(-2 * progress + 2, 3) / 2;
      shellCursorX = startX + (destX - startX) * eased;
      shellCursorY = startY + (destY - startY) * eased;
      shellCursor.style.transform = "translate(" + shellCursorX + "px," + shellCursorY + "px)";
      if (progress < 1) { requestAnimationFrame(step); }
      else { resolve(); }
    }
    requestAnimationFrame(step);
  });
  if (token !== shellGlideToken) { return; }

  shellCursor.classList.remove("pressing");
  void shellCursor.offsetWidth;
  shellCursor.classList.add("pressing");
  window.setTimeout(function () { shellCursor.classList.remove("pressing"); }, 520);

  if (action === "click" && el) {
    try { el.click(); } catch (e) {}
  } else if (action === "hover" && el && typeof el.focus === "function") {
    try { el.focus({ preventScroll: true }); } catch (e) {}
  }
}

function handleAgentCommand(command) {
  showDriverPill();
  var inCopiedFrame = !frame.hidden && frameMode === "copied";
  if (inCopiedFrame && frame.contentWindow) {
    hideShellCursor();
    shellCursorShown = false;
    try {
      frame.contentWindow.postMessage(
        {
          type: "kyoudai-apc",
          action: command.action,
          target: command.target || {},
          label: command.label || ""
        },
        "*"
      );
    } catch (e) {}
    return Promise.resolve();
  }
  return shellGlide(command);
}

async function pollAgentCursor() {
  try {
    var data = await fetchJson("/api/agent-cursor?since=" + lastAgentSeq);
    if (typeof data.seq === "number" && data.seq > lastAgentSeq && !data.commands) {
      lastAgentSeq = data.seq;
    }
    var commands = Array.isArray(data.commands) ? data.commands : [];
    commands.forEach(function (command) {
      if (typeof command.seq === "number" && command.seq > lastAgentSeq) {
        lastAgentSeq = command.seq;
      }
      agentQueue = agentQueue
        .then(function () { return handleAgentCommand(command); })
        .catch(function () {});
    });
    if (typeof data.seq === "number" && data.seq > lastAgentSeq) {
      lastAgentSeq = data.seq;
    }
  } catch (e) {}
}

/* ---------- bridge messages from copied pages ---------- */

window.addEventListener("message", function (event) {
  if (!frame.contentWindow || event.source !== frame.contentWindow) { return; }
  var data = event.data;
  if (!data || typeof data !== "object") { return; }
  if (data.type === "kyoudai-open") {
    var url = data.url || data.href || "";
    if (url && /^https?:\/\//i.test(url)) { navigateToUrl(url); }
  } else if (data.type === "kyoudai-search") {
    var q = data.q || data.query || "";
    if (String(q).trim()) { navigateSearch(String(q)); }
  } else if (data.type === "kyoudai-find-result") {
    if (!findQuery) { return; }
    findCountValue = typeof data.count === "number" ? data.count : 0;
    findIndex = typeof data.index === "number" ? data.index : 0;
    updateFindCountText();
  } else if (data.type === "kyoudai-apc-done") {
    // The in-page cursor has handled the command inside the copied page.
    showDriverPill();
  }
});

frame.addEventListener("load", function () {
  var tab = activeTab();
  var entry = currentEntry(tab);
  if (!tab || !entry || frameMode !== "framable") { return; }
  if (frameOwnerTabId !== tab.id || frameOwnerEntryUid !== entry.uid) { return; }
  try {
    var doc = frame.contentWindow.document;
    if (doc && doc.title) {
      entry.title = doc.title;
      tab.title = doc.title;
      refreshChrome(tab);
      scheduleSaveSession();
    }
  } catch (e) {}
});

/* ---------- event wiring ---------- */

newTabBtn.addEventListener("click", function () { newTab(); });
backBtn.addEventListener("click", historyBack);
forwardBtn.addEventListener("click", historyForward);
reloadBtn.addEventListener("click", reloadCurrent);
homeBtn.addEventListener("click", navigateHome);
brandBtn.addEventListener("click", navigateHome);
readerBtn.addEventListener("click", toggleReader);
bookmarkBtn.addEventListener("click", toggleBookmark);

openExternalBtn.addEventListener("click", function () {
  var entry = currentEntry(activeTab());
  if (!entry || !entry.url || !/^https?:\/\//i.test(entry.url)) { return; }
  var opened = window.open(entry.url, "_blank", "noopener");
  if (opened) { opened.opener = null; }
});

findBtn.addEventListener("click", function () {
  if (findbar.hidden) {
    findbar.hidden = false;
    findBtn.setAttribute("aria-expanded", "true");
    findInput.focus();
    findInput.select();
    if (findInput.value) { runFind(); }
  } else {
    findInput.focus();
    findInput.select();
  }
});
findCloseBtn.addEventListener("click", closeFind);
findPrevBtn.addEventListener("click", function () { stepFind(-1); });
findNextBtn.addEventListener("click", function () { stepFind(1); });
findInput.addEventListener("input", function () {
  findIndex = 0;
  if (findTimer) { window.clearTimeout(findTimer); }
  findTimer = window.setTimeout(function () { runFind(); }, 120);
});
findInput.addEventListener("keydown", function (event) {
  if (event.key === "Enter") {
    event.preventDefault();
    stepFind(event.shiftKey ? -1 : 1);
  } else if (event.key === "Escape") {
    event.preventDefault();
    closeFind();
    omniboxInput.focus();
  }
});

saveBtn.addEventListener("click", function () {
  savePageText().catch(function () {});
});

omniboxForm.addEventListener("submit", function (event) {
  event.preventDefault();
  if (suggestionActive >= 0 && suggestionItems[suggestionActive] && !suggestionsEl.hidden) {
    selectSuggestion(suggestionActive);
    return;
  }
  navigateToInput(omniboxInput.value);
});

omniboxInput.addEventListener("input", function () { queueSuggestions(); });
omniboxInput.addEventListener("focus", function () { queueSuggestions(); });
omniboxInput.addEventListener("blur", function () {
  window.setTimeout(function () {
    if (document.activeElement !== omniboxInput) { hideSuggestions(); }
  }, 140);
});
omniboxInput.addEventListener("keydown", function (event) {
  if (event.key === "ArrowDown" || event.key === "ArrowUp") {
    if (suggestionsEl.hidden || !suggestionItems.length) { return; }
    event.preventDefault();
    var delta = event.key === "ArrowDown" ? 1 : -1;
    suggestionActive = (((suggestionActive + delta) % suggestionItems.length)
      + suggestionItems.length) % suggestionItems.length;
    paintSuggestionActive();
  } else if (event.key === "Escape") {
    hideSuggestions();
  }
});

homeSearchForm.addEventListener("submit", function (event) {
  event.preventDefault();
  navigateToInput(homeSearchInput.value);
});

engineSelect.addEventListener("change", function () {
  engineSelect.value = ENGINE_VALUE;
});

/* ---------- boot ---------- */

function boot() {
  historyItems = loadJsonArray(HISTORY_KEY);
  bookmarkItems = loadJsonArray(BOOKMARKS_KEY);
  var restored = restoreSession();
  if (!restored || !tabs.length) {
    tabs = [createTab({})];
    activeTabId = tabs[0].id;
  } else if (!getTab(activeTabId)) {
    activeTabId = tabs[0].id;
  }
  engineSelect.value = ENGINE_VALUE;
  renderHomeLists();
  renderTabs();
  var tab = activeTab();
  var entry = currentEntry(tab);
  syncTabChrome(tab);
  syncToolbar();
  syncOmnibox(tab);
  if (entry && entry.view !== "home") {
    loadEntry(tab, entry, { record: false });
  } else {
    showHomeView();
    hideLoading();
  }
  pollAgentCursor();
  agentTimer = window.setInterval(pollAgentCursor, 900);
}

boot();
