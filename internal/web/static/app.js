// Client-side glue for the WAF policy editor. The server renders all UI;
// this file only handles what must happen in the browser: persisting state,
// loading ?ref= policies, JSON highlighting, pickers, row selection,
// drag-and-drop, the split pane and downloads.
(function () {
  "use strict";

  const STORAGE_KEY = "editor-state#0.2";
  const PANE_KEY = "editor-top-pane-height";

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const editorEl = () => document.getElementById("current-policy-json");

  // ---- htmx / idiomorph setup ------------------------------------------
  function setupMorph() {
    // New nodes inserted by a morph are initialised by htmx at settle time;
    // settle immediately so freshly rendered controls work right away.
    htmx.config.defaultSettleDelay = 0;
    if (!window.Idiomorph) return;
    // Never overwrite what the user is typing into the focused field.
    Idiomorph.defaults.ignoreActiveValue = true;
    const prev = Idiomorph.defaults.callbacks.beforeNodeMorphed;
    Idiomorph.defaults.callbacks.beforeNodeMorphed = function (oldNode, newNode) {
      // Highlighting is drawn client-side; keep it until we redraw.
      if (oldNode.id === "json-hl") return false;
      // A focused JSON editor keeps its text only while the user is typing
      // in it; edits made elsewhere (drag and drop, pickers) replace it.
      if (oldNode.id === "current-policy-json" && currentAction !== "json" && oldNode.value !== newNode.value) {
        oldNode.value = newNode.value;
      }
      return prev ? prev(oldNode, newNode) : true;
    };
  }

  // Requests are queued (hx-sync), so the action of the request being
  // swapped is the last one configured.
  let currentAction = "";

  function post(values) {
    return htmx.ajax("POST", "/ui", { source: "#app", values: values });
  }

  document.addEventListener("htmx:configRequest", function (evt) {
    const params = evt.detail.parameters;
    currentAction = params.action || "";
    const ed = editorEl();
    if (ed && ed.value.trim() !== "") {
      // The editor is the source of truth for the policy text.
      params.policy = ed.value;
    }
    const elt = evt.detail.elt;
    if (elt && elt.hasAttribute && elt.hasAttribute("data-delete-selected")) {
      const block = elt.closest(".grid-block");
      params.rows = $$(".row-select:checked", block).map((c) => c.value).join(",");
    }
  });

  // A box whose value the policy leaves to its template is neither on nor off.
  function markUnset() {
    $$("input[type=checkbox][name=value]").forEach(function (c) {
      c.indeterminate = c.hasAttribute("data-unset");
      if (c.indeterminate) c.title = c.dataset.unset;
      else c.removeAttribute("title");
    });
  }

  document.addEventListener("htmx:afterSettle", function () {
    markUnset();
    highlight();
    saveState();
  });

  // ---- state persistence (sessionStorage, like the original app) --------
  function saveState() {
    const ed = editorEl();
    const policy = ed && ed.value.trim() !== "" ? ed.value : $("#state-policy").value;
    const state = {
      policy: policy,
      policy_valid: $("#state-policy-valid").value,
      page: $("#state-page").value,
      show_default: $("#state-show-default").value,
      module: $("#state-module").value,
      src_url: $("#state-src-url").value,
    };
    try {
      sessionStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch (e) {
      /* storage full or unavailable */
    }
  }

  function loadState() {
    try {
      return JSON.parse(sessionStorage.getItem(STORAGE_KEY) || "null");
    } catch (e) {
      return null;
    }
  }

  function applySavedState(saved) {
    $("#state-policy").value = saved.policy || "";
    $("#state-policy-valid").value = saved.policy_valid || "";
    $("#state-page").value = saved.page || "";
    $("#state-show-default").value = saved.show_default || "false";
    $("#state-module").value = saved.module || "";
    $("#state-src-url").value = saved.src_url || "";
    const ed = editorEl();
    if (ed) ed.value = saved.policy || ed.value;
  }

  function boot() {
    const ref = new URLSearchParams(window.location.search).get("ref");
    const saved = loadState();
    if (saved) applySavedState(saved);

    if (ref && (!saved || saved.src_url !== ref)) {
      let url;
      try {
        url = decodeURI(ref);
      } catch (e) {
        url = ref;
      }
      // Fetched by the browser (as before), so the server never makes
      // requests to user-supplied URLs.
      fetch(url)
        .then((r) => {
          if (!r.ok) throw new Error("HTTP " + r.status);
          return r.text();
        })
        .then((text) => post({ action: "load", loaded: text, src_url: ref, policy: "", policy_valid: "" }))
        .catch(() => post({ action: "load-failed", src_url: ref }));
    } else if (saved) {
      post({ action: "restore" });
    } else {
      highlight();
      saveState();
    }
  }

  // ---- JSON highlighting ----------------------------------------------
  const TOKEN = /("(?:\\u[a-fA-F0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(?:true|false)\b|\bnull\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|[{}[\],])/g;

  function escapeHTML(s) {
    return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  function highlightJSON(text) {
    let out = "";
    let last = 0;
    text.replace(TOKEN, function (match, str, colon, offset) {
      out += escapeHTML(text.slice(last, offset));
      let cls = "tok-num";
      if (str !== undefined) cls = colon ? "tok-key" : "tok-str";
      else if (match === "true" || match === "false") cls = "tok-bool";
      else if (match === "null") cls = "tok-null";
      else if (/^[{}[\],]$/.test(match)) cls = "tok-punct";
      out += '<span class="' + cls + '">' + escapeHTML(match) + "</span>";
      last = offset + match.length;
      return match;
    });
    out += escapeHTML(text.slice(last));
    // keep a trailing newline visible so the overlay matches the textarea
    if (text.endsWith("\n")) out += " ";
    return out;
  }

  function highlight() {
    const ed = editorEl();
    const hl = document.getElementById("json-hl");
    if (!ed || !hl) return;
    const text = ed.value;
    if (hl.dataset.src === text) return;
    hl.dataset.src = text;
    hl.innerHTML = text.length > 400000 ? escapeHTML(text) : highlightJSON(text);
  }

  document.addEventListener("input", function (evt) {
    if (evt.target && evt.target.id === "current-policy-json") highlight();
  });

  // ---- pickers (searchable "Add ..." menus) ---------------------------
  function closePickers(except) {
    $$(".picker-pop").forEach((p) => {
      if (p !== except) p.hidden = true;
    });
  }

  function visibleItems(pop) {
    return $$(".picker-list li", pop).filter((li) => !li.hidden).map((li) => li.firstElementChild);
  }

  function setActive(pop, idx) {
    const items = visibleItems(pop);
    items.forEach((b, i) => b.classList.toggle("active", i === idx));
    pop.dataset.active = String(idx);
    if (items[idx]) items[idx].scrollIntoView({ block: "nearest" });
  }

  function openPicker(picker) {
    const pop = $(".picker-pop", picker);
    closePickers(pop);
    pop.hidden = false;
    const filter = $(".picker-filter", pop);
    filter.value = "";
    filterPicker(pop);
    filter.focus();
  }

  function filterPicker(pop) {
    const q = $(".picker-filter", pop).value.toLowerCase();
    $$(".picker-list li", pop).forEach((li) => {
      li.hidden = li.textContent.toLowerCase().indexOf(q) === -1;
    });
    setActive(pop, 0);
  }

  document.addEventListener("click", function (evt) {
    const t = evt.target;
    const toggle = t.closest && t.closest("[data-picker-toggle]");
    if (toggle) {
      const picker = toggle.closest("[data-picker]");
      const pop = $(".picker-pop", picker);
      if (pop.hidden) openPicker(picker);
      else pop.hidden = true;
      return;
    }
    const openLink = t.closest && t.closest("[data-open-picker]");
    if (openLink) {
      evt.preventDefault();
      const section = openLink.closest("[data-grid-section]");
      const picker = section && $("[data-picker]", section);
      if (picker) openPicker(picker);
      return;
    }
    if (!(t.closest && t.closest(".picker-pop"))) closePickers();
    if (t.closest && t.closest(".picker-item")) closePickers();

    // snackbar: close button or click-away
    const bar = document.getElementById("snackbar");
    if (bar && (!bar.contains(t) || (t.closest && t.closest("[data-close-snackbar]")))) bar.remove();

    if (t.closest && t.closest("[data-download]")) download();
    if (t.closest && t.closest("[data-clear-selection]")) {
      const block = t.closest(".grid-block");
      $$(".row-select, .select-all", block).forEach((c) => (c.checked = false));
      updateSelection(block);
    }
  });

  document.addEventListener("input", function (evt) {
    if (evt.target.classList && evt.target.classList.contains("picker-filter")) {
      filterPicker(evt.target.closest(".picker-pop"));
    }
  });

  document.addEventListener("keydown", function (evt) {
    const pop = evt.target.closest && evt.target.closest(".picker-pop");
    if (!pop) return;
    const items = visibleItems(pop);
    let idx = parseInt(pop.dataset.active || "0", 10);
    if (evt.key === "ArrowDown") {
      if (idx < items.length - 1) setActive(pop, idx + 1);
      evt.preventDefault();
    } else if (evt.key === "ArrowUp") {
      if (idx > 0) setActive(pop, idx - 1);
      evt.preventDefault();
    } else if (evt.key === "Enter") {
      if (items[idx]) items[idx].click();
      evt.preventDefault();
    } else if (evt.key === "Escape") {
      pop.hidden = true;
      const toggle = $("[data-picker-toggle]", pop.parentElement);
      if (toggle) toggle.focus();
    }
  });

  // ---- row selection ----------------------------------------------------
  function updateSelection(block) {
    const boxes = $$(".row-select", block);
    const n = boxes.filter((c) => c.checked).length;
    const all = $(".select-all", block);
    if (all) all.checked = boxes.length > 0 && n === boxes.length;
    const del = $("[data-delete-selected]", block);
    if (del) {
      del.disabled = n === 0;
      $(".delete-label", del).textContent = "Delete " + n + " items";
    }
    const clear = $("[data-clear-selection]", block);
    if (clear) clear.disabled = n === 0;
    const count = $(".selected-count", block);
    if (count) {
      count.hidden = n === 0;
      $("b", count).textContent = String(n);
    }
  }

  document.addEventListener("change", function (evt) {
    const t = evt.target;
    if (!t.classList) return;
    if (t.classList.contains("select-all")) {
      const block = t.closest(".grid-block");
      $$(".row-select", block).forEach((c) => (c.checked = t.checked));
      updateSelection(block);
    } else if (t.classList.contains("row-select")) {
      updateSelection(t.closest(".grid-block"));
    }
  });

  // ---- drag and drop reordering -----------------------------------------
  let drag = null;

  function clearDropMarks() {
    $$(".drop-before, .drop-after").forEach((r) => r.classList.remove("drop-before", "drop-after"));
  }

  document.addEventListener("dragstart", function (evt) {
    const row = evt.target.closest && evt.target.closest("tbody[data-dnd] tr[draggable]");
    if (!row) return;
    drag = { row: row, tbody: row.parentElement, from: parseInt(row.dataset.row, 10) };
    row.classList.add("dragging");
    evt.dataTransfer.effectAllowed = "move";
    evt.dataTransfer.setData("text/plain", String(drag.from));
  });

  function dropTarget(evt) {
    if (!drag) return null;
    const row = evt.target.closest && evt.target.closest("tr");
    if (!row || row.parentElement !== drag.tbody) return null;
    return row;
  }

  document.addEventListener("dragover", function (evt) {
    const row = dropTarget(evt);
    if (!row) return;
    evt.preventDefault();
    clearDropMarks();
    if (row === drag.row) return;
    const rect = row.getBoundingClientRect();
    row.classList.add(evt.clientY < rect.top + rect.height / 2 ? "drop-before" : "drop-after");
  });

  document.addEventListener("drop", function (evt) {
    const row = dropTarget(evt);
    if (!row) return;
    evt.preventDefault();
    const rows = $$("tr", drag.tbody).filter((r) => r.dataset.row !== "-1");
    const before = row.classList.contains("drop-before");
    clearDropMarks();
    let target = parseInt(row.dataset.row, 10);
    if (target < 0) target = rows.length - 1; // template rows sit at the end
    const from = drag.from;
    let to = target;
    if (from < target && before) to = target - 1;
    if (from > target && !before) to = target + 1;
    to = Math.max(0, Math.min(rows.length - 1, to));
    const grid = drag.tbody.closest(".grid-block").dataset.grid;
    if (to !== from) post({ action: "move", grid: grid, from: from, to: to });
  });

  document.addEventListener("dragend", function () {
    clearDropMarks();
    if (drag) drag.row.classList.remove("dragging");
    drag = null;
  });

  // ---- split pane -------------------------------------------------------
  function setPaneHeight(px) {
    const max = Math.max(120, window.innerHeight - 200);
    const h = Math.round(Math.max(80, Math.min(max, px)));
    document.documentElement.style.setProperty("--top-pane-height", h + "px");
    return h;
  }

  function setupSplitPane() {
    // desired is what the user chose; the applied height is clamped to the
    // current window so shrinking the window never loses the choice.
    let desired = parseInt(localStorage.getItem(PANE_KEY) || "500", 10);
    if (isNaN(desired)) desired = 500;
    setPaneHeight(desired);
    window.addEventListener("resize", function () {
      setPaneHeight(desired);
    });
    document.addEventListener("mousedown", function (evt) {
      const resizer = evt.target.closest && evt.target.closest("#split-resizer");
      if (!resizer) return;
      evt.preventDefault();
      const top = $("#pane-top").getBoundingClientRect().top;
      resizer.classList.add("dragging");
      function move(e) {
        desired = setPaneHeight(e.clientY - top);
        localStorage.setItem(PANE_KEY, String(desired));
      }
      function up() {
        resizer.classList.remove("dragging");
        document.removeEventListener("mousemove", move);
        document.removeEventListener("mouseup", up);
      }
      document.addEventListener("mousemove", move);
      document.addEventListener("mouseup", up);
    });
  }

  // ---- download ---------------------------------------------------------
  function download() {
    const ed = editorEl();
    const text = ed ? ed.value : $("#state-policy").value;
    const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "waf-" + Date.now() + ".json";
    a.style.display = "none";
    document.body.appendChild(a);
    a.click();
    setTimeout(function () {
      URL.revokeObjectURL(a.href);
      a.remove();
    }, 0);
  }

  window.addEventListener("beforeunload", saveState);

  document.addEventListener("DOMContentLoaded", function () {
    setupMorph();
    setupSplitPane();
    markUnset();
    boot();
  });
})();
