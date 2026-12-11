const state = {
  captures: [],
  activeCaptureId: null,
  activeTab: "packets",
  packetPage: 0,
  packetLimit: 100,
  packetTotal: 0,
  selectedPacketId: null,
  selectedSessionId: null,
  selectedSessionFlowId: null,
  sessionPage: 0,
  sessionLimit: 50,
  sessionTotal: 0,
  timelineMetric: "sessions",
  timelineStyle: "bars",
  timelineBounding: "last",
  timelineData: null,
  displayFilter: "",
  startTime: null,
  endTime: null,
  streamFormat: "text",
  streamDir: "both",
  lastPayload: null,
  lastPacketDetail: null,
  hiddenSessionCols: new Set(JSON.parse(localStorage.getItem("wc_hidden_session_cols") || "[]")),
  expandedSessionIds: new Set(),
  showConvGraph: true,
  selectedCaseId: null,
  filterHistory: JSON.parse(localStorage.getItem("pcap_filter_history") || "[]"),
};

const $ = (id) => document.getElementById(id);

function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatTime(isoStr) {
  if (!isoStr) return "";
  return isoStr.replace("T", " ").replace("+00:00", "").slice(0, 23);
}

function saveFilterHistory(expr) {
  if (!expr) return;
  state.filterHistory = [expr, ...state.filterHistory.filter((f) => f !== expr)].slice(0, 15);
  localStorage.setItem("pcap_filter_history", JSON.stringify(state.filterHistory));
  renderFilterHistory();
}

function renderFilterHistory() {
  const sel = $("filterHistorySelect");
  sel.innerHTML = '<option value="">History...</option>';
  for (const item of state.filterHistory) {
    const opt = document.createElement("option");
    opt.value = item;
    opt.textContent = item;
    sel.appendChild(opt);
  }
}

async function api(url, options = {}) {
  const res = await fetch(url, options);
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const data = await res.json();
      msg = data.detail || msg;
    } catch (_) {}
    throw new Error(msg);
  }
  if (res.status === 204) return null;
  return res.json();
}

async function loadCaptures() {
  state.captures = await api("/api/captures");
  const select = $("captureSelect");
  const prevVal = state.activeCaptureId ? String(state.activeCaptureId) : "";
  select.innerHTML = '<option value="">All Captures</option>';
  const diffBase = $("diffBaselineSelect");
  const diffTarg = $("diffTargetSelect");
  if (diffBase && diffTarg) {
    diffBase.innerHTML = "";
    diffTarg.innerHTML = "";
  }
  for (const cap of state.captures) {
    const opt = document.createElement("option");
    opt.value = String(cap.id);
    opt.textContent = `#${cap.id} ${cap.filename} (${cap.packet_count} pkts)`;
    select.appendChild(opt);
    if (diffBase && diffTarg) {
      diffBase.appendChild(opt.cloneNode(true));
      diffTarg.appendChild(opt.cloneNode(true));
    }
  }
  if (prevVal && state.captures.some((c) => String(c.id) === prevVal)) {
    select.value = prevVal;
  } else if (state.captures.length > 0 && state.activeCaptureId === null) {
    state.activeCaptureId = state.captures[0].id;
    select.value = String(state.activeCaptureId);
  }
  renderCapturesTable();
}

function renderCapturesTable() {
  const tbody = $("capturesTableBody");
  if (!state.captures.length) {
    tbody.innerHTML = '<tr><td colspan="9" class="empty-state">No captures uploaded yet.</td></tr>';
    return;
  }
  tbody.innerHTML = state.captures
    .map(
      (c) => `
    <tr>
      <td>${c.id}</td>
      <td>${escapeHtml(c.filename)}${c.sensor_name ? ` <span class="tag-pill">${escapeHtml(c.sensor_name)}</span>` : ""}</td>
      <td>${escapeHtml(c.file_format.toUpperCase())}</td>
      <td>${formatBytes(c.file_size)}</td>
      <td>${c.packet_count}</td>
      <td>${c.session_count}</td>
      <td>${escapeHtml(c.status)}${c.status === "ingesting" ? ` (${c.processed_packets})` : ""}</td>
      <td>${formatTime(c.created_at)}</td>
      <td>
        <button class="btn btn-sm" onclick="selectCapture(${c.id})">Inspect</button>
        <button class="btn btn-sm" onclick="verifyCapture(${c.id})" title="Verify capture SHA-256 chain of custody">Verify</button>
        <button class="btn btn-sm" onclick="toggleLegalHold(${c.id}, ${!c.legal_hold})">${c.legal_hold ? "Unhold" : "Hold"}</button>
        <button class="btn btn-sm" onclick="reingestCapture(${c.id})">Re-ingest</button>
        <button class="btn btn-sm btn-danger" onclick="deleteCapture(${c.id})" ${c.legal_hold ? "disabled title='Under Legal Hold'" : ""}>Delete</button>
      </td>
    </tr>`
    )
    .join("");
}

window.selectCapture = function (id) {
  state.activeCaptureId = id;
  $("captureSelect").value = String(id);
  state.packetPage = 0;
  state.startTime = null;
  state.endTime = null;
  updateTimeBadge();
  switchTab("packets");
  refreshActiveTab();
};

window.reingestCapture = async function (id) {
  await api(`/api/captures/${id}/ingest?background=true`, { method: "POST" });
  await pollCaptureUntilDone(id);
  await loadCaptures();
  refreshActiveTab();
};

window.verifyCapture = async function (id) {
  const res = await api(`/api/captures/${id}/verify`);
  alert(`Capture #${id} (${res.filename})\nVerified: ${res.verified ? "PASS" : "MISMATCH"}\nSHA-256: ${res.current_sha256}`);
};

window.toggleLegalHold = async function (id, hold) {
  await api(`/api/captures/${id}/legal-hold?hold=${hold}`, { method: "POST" });
  await loadCaptures();
};

window.deleteCapture = async function (id) {
  await api(`/api/captures/${id}`, { method: "DELETE" });
  if (state.activeCaptureId === id) state.activeCaptureId = null;
  await loadCaptures();
  refreshActiveTab();
};

async function pollCaptureUntilDone(captureId) {
  const badge = $("ingestStatusBadge");
  badge.hidden = false;
  while (true) {
    const cap = await api(`/api/captures/${captureId}`);
    badge.textContent = cap.status === "ingesting" ? `Ingesting (${cap.processed_packets} pkts)...` : cap.status;
    if (cap.status === "completed" || cap.status === "failed") {
      setTimeout(() => { badge.hidden = true; }, 1200);
      break;
    }
    await new Promise((r) => setTimeout(r, 400));
  }
}

async function uploadFile(file) {
  const form = new FormData();
  form.append("file", file);
  const created = await api("/api/captures?auto_ingest=true&background=true", {
    method: "POST",
    body: form,
  });
  state.activeCaptureId = created.id;
  state.packetPage = 0;
  await pollCaptureUntilDone(created.id);
  await loadCaptures();
  $("captureSelect").value = String(created.id);
  switchTab("packets");
  await refreshActiveTab();
}

function buildPacketParams(includePaging = true) {
  const params = new URLSearchParams();
  if (state.activeCaptureId) params.set("capture_id", String(state.activeCaptureId));
  if (state.displayFilter) params.set("filter", state.displayFilter);
  if (state.startTime) params.set("start_time", state.startTime);
  if (state.endTime) params.set("end_time", state.endTime);
  if (includePaging) {
    params.set("limit", String(state.packetLimit));
    params.set("offset", String(state.packetPage * state.packetLimit));
  }
  return params;
}

function updateTimeBadge() {
  const badge = $("timeWindowBadge");
  if (state.startTime && state.endTime) {
    badge.hidden = false;
    badge.innerHTML = `Time window active <span style="cursor:pointer;margin-left:4px;" onclick="clearTimeWindow()">&times;</span>`;
  } else {
    badge.hidden = true;
  }
}

window.clearTimeWindow = function () {
  state.startTime = null;
  state.endTime = null;
  updateTimeBadge();
  state.packetPage = 0;
  loadPackets();
};

async function loadPackets() {
  $("filterError").textContent = "";
  const params = buildPacketParams(true);

  try {
    const data = await api(`/api/packets?${params.toString()}`);
    state.packetTotal = data.total;
    $("packetCountLabel").textContent = `${data.total} packets`;
    const totalPages = Math.max(1, Math.ceil(data.total / state.packetLimit));
    $("pktPageLabel").textContent = `Page ${state.packetPage + 1} / ${totalPages}`;
    $("pktPrevBtn").disabled = state.packetPage <= 0;
    $("pktNextBtn").disabled = state.packetPage + 1 >= totalPages;

    const tbody = $("packetTableBody");
    if (!data.items.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-state">No matching packets.</td></tr>';
      return;
    }

    tbody.innerHTML = data.items
      .map((p) => {
        const src = p.src_port ? `${p.src_ip}:${p.src_port}` : p.src_ip || "-";
        const dst = p.dst_port ? `${p.dst_ip}:${p.dst_port}` : p.dst_ip || "-";
        const sel = p.id === state.selectedPacketId ? "selected" : "";
        return `
        <tr class="${sel}" data-packet-id="${p.id}">
          <td>${p.capture_index}</td>
          <td>${formatTime(p.timestamp)}</td>
          <td>${escapeHtml(src)}</td>
          <td>${escapeHtml(dst)}</td>
          <td><span class="proto-badge proto-${escapeHtml(p.protocol)}">${escapeHtml(p.protocol)}</span></td>
          <td>${p.packet_length}</td>
          <td>${escapeHtml(p.info || "")}</td>
        </tr>`;
      })
      .join("");

    tbody.querySelectorAll("tr[data-packet-id]").forEach((row) => {
      row.addEventListener("click", () => {
        selectPacket(Number(row.dataset.packetId));
      });
    });
  } catch (err) {
    $("filterError").textContent = err.message;
  }
}

function highlightHexRange(offset, length) {
  document.querySelectorAll(".hex-byte.highlight, .ascii-char.highlight").forEach((el) => {
    el.classList.remove("highlight");
  });
  if (!length || offset === undefined || offset === null) return;
  let firstEl = null;
  for (let i = offset; i < offset + length; i++) {
    const bEl = document.querySelector(`.hex-byte[data-byte-idx="${i}"]`);
    const aEl = document.querySelector(`.ascii-char[data-byte-idx="${i}"]`);
    if (bEl) {
      bEl.classList.add("highlight");
      if (!firstEl) firstEl = bEl;
    }
    if (aEl) aEl.classList.add("highlight");
  }
  if (firstEl) firstEl.scrollIntoView({ block: "nearest" });
}

async function selectPacket(packetId) {
  state.selectedPacketId = packetId;
  document.querySelectorAll("#packetTableBody tr").forEach((r) => {
    r.classList.toggle("selected", Number(r.dataset.packetId) === packetId);
  });

  const detail = await api(`/api/packets/${packetId}`);
  state.lastPacketDetail = detail;
  $("copyPacketJsonBtn").disabled = false;
  let noteData = { note: "", bookmarked: false };
  try {
    const notes = await api(`/api/notes?target_type=packet&target_id=${packetId}`);
    if (notes.length) noteData = notes[0];
  } catch (_) {}

  $("selectedPacketBadge").textContent = `Frame #${detail.capture_index} (${detail.protocol}, ${detail.packet_length} B)`;
  $("hexLengthLabel").textContent = `${detail.raw_length} bytes`;

  const noteBarHtml = `
    <div style="display:flex; gap:6px; align-items:center; margin-bottom:8px; padding-bottom:8px; border-bottom:1px solid var(--border);">
      <button class="btn btn-sm" id="pktBookmarkBtn" title="Bookmark Packet">${noteData.bookmarked ? "★ Bookmarked" : "☆ Bookmark"}</button>
      <input type="text" id="pktNoteInput" value="${escapeHtml(noteData.note)}" placeholder="Add analyst note for this packet..." style="flex:1;" />
      <button class="btn btn-sm btn-accent" id="pktSaveNoteBtn">Save</button>
      <button class="btn btn-sm" onclick="addToActiveCase('packet', ${packetId})">+ Case</button>
    </div>`;

  const tree = $("packetDetailTree");
  tree.innerHTML = noteBarHtml + detail.layers
    .map(
      (layer, idx) => `
    <details class="layer-node" ${idx >= 2 ? "open" : ""}>
      <summary class="layer-summary" data-offset="${layer.offset ?? 0}" data-length="${layer.length ?? 0}">
        <span>${escapeHtml(layer.name)}</span>
        <span class="muted">${escapeHtml(layer.summary)}</span>
      </summary>
      <div class="layer-fields">
        ${layer.fields
          .map(
            (f) => `
          <div class="field-row" data-offset="${f.offset ?? 0}" data-length="${f.length ?? 0}">
            <div class="layer-key">${escapeHtml(f.key)}</div>
            <div class="layer-val">${escapeHtml(f.value)}</div>
          </div>`
          )
          .join("")}
      </div>
    </details>`
    )
    .join("");

  tree.querySelectorAll("[data-offset]").forEach((el) => {
    el.addEventListener("click", () => {
      highlightHexRange(Number(el.dataset.offset), Number(el.dataset.length));
    });
  });

  let pktBookmarked = noteData.bookmarked;
  $("pktBookmarkBtn").addEventListener("click", async () => {
    pktBookmarked = !pktBookmarked;
    $("pktBookmarkBtn").textContent = pktBookmarked ? "★ Bookmarked" : "☆ Bookmark";
    await api("/api/notes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target_type: "packet", target_id: packetId, note: $("pktNoteInput").value, bookmarked: pktBookmarked }),
    });
  });
  $("pktSaveNoteBtn").addEventListener("click", async () => {
    await api("/api/notes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target_type: "packet", target_id: packetId, note: $("pktNoteInput").value, bookmarked: pktBookmarked }),
    });
  });

  const hexView = $("packetHexView");
  hexView.innerHTML = detail.hex_dump
    .map((line) => {
      const base = line.raw_offset ?? parseInt(line.offset, 16);
      const byteSpans = (line.bytes || line.hex.split(" "))
        .map((hx, idx) => `<span class="hex-byte" data-byte-idx="${base + idx}">${hx}</span>`)
        .join(" ");
      const asciiSpans = Array.from(line.ascii)
        .map((ch, idx) => `<span class="ascii-char" data-byte-idx="${base + idx}">${escapeHtml(ch)}</span>`)
        .join("");
      return `
      <div class="hex-line">
        <span class="hex-offset">${line.offset}</span>
        <span class="hex-bytes">${byteSpans}</span>
        <span class="hex-ascii">${asciiSpans}</span>
      </div>`;
    })
    .join("");
}

function formatDurationHMS(seconds) {
  const s = Math.max(0, Math.floor(seconds || 0));
  const h = String(Math.floor(s / 3600)).padStart(2, "0");
  const m = String(Math.floor((s % 3600) / 60)).padStart(2, "0");
  const sec = String(s % 60).padStart(2, "0");
  return `${h}:${m}:${sec}`;
}

function formatAxisTime(epochSec) {
  const d = new Date(epochSec * 1000);
  return d.toISOString().replace("T", " ").slice(5, 19);
}

async function loadTimeline() {
  const params = new URLSearchParams();
  if (state.activeCaptureId) params.set("capture_id", String(state.activeCaptureId));
  const q = $("sessionSearchInput").value.trim();
  if (q) params.set("q", q);
  if (state.startTime) params.set("start_time", state.startTime);
  if (state.endTime) params.set("end_time", state.endTime);
  params.set("metric", state.timelineMetric);
  params.set("bounding", state.timelineBounding);
  params.set("buckets", "80");

  const data = await api(`/api/timeline?${params.toString()}`);
  state.timelineData = data;

  $("tlDurationLabel").textContent = formatDurationHMS(data.duration_sec);
  $("tlIntervalLabel").textContent = data.interval_sec ? `${data.interval_sec.toFixed(2)}s` : "Auto";
  if (data.start_time && !$("tlStartInput").matches(":focus")) {
    $("tlStartInput").value = formatTime(data.start_time);
  }
  if (data.end_time && !$("tlEndInput").matches(":focus")) {
    $("tlEndInput").value = formatTime(data.end_time);
  }

  drawTimelineCanvas();
}

function drawTimelineCanvas(dragRange = null) {
  const canvas = $("arkimeTimelineCanvas");
  if (!canvas) return;
  const wrap = canvas.parentElement;
  const width = Math.max(300, wrap.clientWidth);
  const height = 125;
  canvas.width = width;
  canvas.height = height;

  const ctx = canvas.getContext("2d");
  ctx.clearRect(0, 0, width, height);

  const padL = 42;
  const padR = 12;
  const padT = 8;
  const padB = 22;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const data = state.timelineData;
  const buckets = data?.buckets || [];
  const maxVal = Math.max(1, ...buckets.map((b) => b.value));

  // Gridlines + Y-axis labels
  ctx.strokeStyle = "#21262d";
  ctx.lineWidth = 1;
  ctx.fillStyle = "#8b949e";
  ctx.font = "10px Consolas, monospace";
  ctx.textAlign = "right";
  for (let i = 0; i <= 4; i++) {
    const y = padT + (plotH * i) / 4;
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(width - padR, y);
    ctx.stroke();
    const labelVal = Math.round(maxVal * (1 - i / 4));
    ctx.fillText(String(labelVal), padL - 5, y + 3);
  }

  if (!buckets.length) {
    ctx.fillStyle = "#8b949e";
    ctx.textAlign = "center";
    ctx.fillText("No timeline data", padL + plotW / 2, padT + plotH / 2);
    return;
  }

  const barW = plotW / buckets.length;

  // Draw Bars or Lines
  if (state.timelineStyle === "bars") {
    ctx.fillStyle = "#0ea5e9";
    for (let i = 0; i < buckets.length; i++) {
      const h = (buckets[i].value / maxVal) * plotH;
      if (h > 0) {
        const x = padL + i * barW;
        const y = padT + plotH - h;
        ctx.fillRect(x + 0.5, y, Math.max(1.5, barW - 1.5), h);
      }
    }
  } else {
    ctx.strokeStyle = "#38bdf8";
    ctx.lineWidth = 2;
    ctx.beginPath();
    for (let i = 0; i < buckets.length; i++) {
      const x = padL + (i + 0.5) * barW;
      const y = padT + plotH - (buckets[i].value / maxVal) * plotH;
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.stroke();
  }

  // X-axis time ticks
  ctx.fillStyle = "#8b949e";
  ctx.textAlign = "center";
  const tickStep = Math.max(1, Math.floor(buckets.length / 6));
  for (let i = 0; i < buckets.length; i += tickStep) {
    const x = padL + (i + 0.5) * barW;
    ctx.fillText(formatAxisTime(buckets[i].start), x, height - 6);
  }

  // Drag-selection highlight
  if (dragRange) {
    const x1 = Math.max(padL, Math.min(dragRange.x1, dragRange.x2));
    const x2 = Math.min(width - padR, Math.max(dragRange.x1, dragRange.x2));
    ctx.fillStyle = "rgba(56, 189, 248, 0.22)";
    ctx.fillRect(x1, padT, x2 - x1, plotH);
    ctx.strokeStyle = "#38bdf8";
    ctx.strokeRect(x1, padT, x2 - x1, plotH);
  }
}

async function loadSessions() {
  const params = new URLSearchParams();
  if (state.activeCaptureId) params.set("capture_id", String(state.activeCaptureId));
  const q = $("sessionSearchInput").value.trim();
  if (q) params.set("q", q);
  if (state.startTime) params.set("start_time", state.startTime);
  if (state.endTime) params.set("end_time", state.endTime);
  params.set("sort_by", $("sessionSortSelect").value);
  params.set("limit", String(state.sessionLimit));
  params.set("offset", String(state.sessionPage * state.sessionLimit));

  const [data] = await Promise.all([
    api(`/api/sessions?${params.toString()}`),
    loadTimeline(),
  ]);

  state.sessionTotal = data.total;
  const startEntry = data.total === 0 ? 0 : state.sessionPage * state.sessionLimit + 1;
  const endEntry = Math.min(data.total, (state.sessionPage + 1) * state.sessionLimit);
  $("sessionCountLabel").textContent = `Showing ${startEntry} - ${endEntry} of ${data.total} entries`;
  const totalPages = Math.max(1, Math.ceil(data.total / state.sessionLimit));
  $("sessPageLabel").textContent = `Page ${state.sessionPage + 1} / ${totalPages}`;
  $("sessPrevBtn").disabled = state.sessionPage <= 0;
  $("sessNextBtn").disabled = state.sessionPage + 1 >= totalPages;

  const tbody = $("sessionTableBody");
  if (!data.items.length) {
    tbody.innerHTML = '<tr><td colspan="12" class="empty-state">No sessions found.</td></tr>';
    return;
  }

  const renderTagPill = (t) => {
    const alertTags = new Set([
      "port-scan", "high-entropy-dns", "non-standard-port", "tcp-reset",
      "metasploit-port", "ics-write", "beaconing-suspect", "exfil-suspect", "ioc-match",
      "self-signed-cert", "expired-cert", "cleartext-creds",
    ]);
    const cls = alertTags.has(t) || t.startsWith("rule:")
      ? "tag-alert"
      : t.startsWith("external")
      ? "tag-ext"
      : "";
    return `<span class="tag-pill ${cls}">${escapeHtml(t)}</span>`;
  };

  tbody.innerHTML = data.items
    .map((s) => {
      const protos = [s.protocol?.toLowerCase(), s.service && s.service !== s.protocol ? s.service.toLowerCase() : null]
        .filter(Boolean)
        .join(" ");
      const infoTags = [];
      const meta = s.metadata_json || {};
      if (meta.http_uris) infoTags.push(`<span class="arkime-info-tag">URI</span>${escapeHtml(meta.http_uris[0])}`);
      if (meta.dns_queries) infoTags.push(`<span class="arkime-info-tag">DNS</span>${escapeHtml(meta.dns_queries.join(", "))}`);
      if (meta.tls_snis) infoTags.push(`<span class="arkime-info-tag">SNI</span>${escapeHtml(meta.tls_snis.join(", "))}`);
      const tagsHtml = (meta.tags || []).slice(0, 3).map(renderTagPill).join("");
      const isExpanded = state.expandedSessionIds.has(s.id);
      const sel = s.id === state.selectedSessionId ? "selected" : "";

      let accordionHtml = "";
      if (isExpanded) {
        const spiEntries = [
          ["Flow ID", s.flow_id, null],
          ["TCP State", s.tcp_state || "-", null],
          ["Tags", (meta.tags || []).join(", ") || "-", null],
          ["Src Scope", meta.src_scope || "-", null],
          ["Dst Scope", meta.dst_scope || "-", null],
          ["Src GeoIP", meta.src_geo ? `${meta.src_geo.country || ""} ${meta.src_geo.asn || ""} ${meta.src_geo.org || ""}`.trim() : "", null],
          ["Dst GeoIP", meta.dst_geo ? `${meta.dst_geo.country || ""} ${meta.dst_geo.asn || ""} ${meta.dst_geo.org || ""}`.trim() : "", null],
          ["HTTP Hosts", (meta.http_hosts || []).join(", "), meta.http_hosts?.[0]],
          ["HTTP URIs", (meta.http_uris || []).join(", "), meta.http_uris?.[0]],
          ["User-Agents", (meta.http_user_agents || []).join(", "), meta.http_user_agents?.[0]],
          ["TLS SNI", (meta.tls_snis || []).join(", "), meta.tls_snis?.[0]],
          ["TLS JA3", (meta.tls_ja3 || []).join(", "), meta.tls_ja3?.[0]],
          ["TLS JA3S", (meta.tls_ja3s || []).join(", "), meta.tls_ja3s?.[0]],
          ["TLS JA4", (meta.tls_ja4 || []).join(", "), meta.tls_ja4?.[0]],
          ["TLS Cert Subject", (meta.tls_cert_subjects || []).join(", "), meta.tls_cert_subjects?.[0]],
          ["DNS Queries", (meta.dns_queries || []).join(", "), meta.dns_queries?.[0]],
        ].filter(([, val]) => val && val !== "-");

        accordionHtml = `
        <tr class="spi-accordion-row">
          <td colspan="12">
            <div class="spi-kv-grid">
              ${spiEntries
                .map(
                  ([k, v, filterVal]) => `
                <div class="spi-kv-item">
                  <div class="spi-kv-key">${escapeHtml(k)}</div>
                  <div class="spi-kv-val">
                    ${escapeHtml(v)}
                    ${filterVal ? `<button class="spi-filter-btn" onclick="event.stopPropagation(); applySessionQuickFilter('${escapeHtml(filterVal)}')">+</button>` : ""}
                  </div>
                </div>`
                )
                .join("")}
            </div>
          </td>
        </tr>`;
      }

      return `
      <tr class="${sel}" data-session-id="${s.id}" data-flow-id="${escapeHtml(s.flow_id)}">
        <td><button class="arkime-plus-btn" data-toggle-spi="${s.id}" title="Expand SPI Fields">${isExpanded ? "&minus;" : "+"}</button></td>
        <td><span class="proto-badge proto-${escapeHtml(s.service || s.protocol)}">${escapeHtml(protos)}</span></td>
        <td>${formatTime(s.first_seen)}</td>
        <td>${formatTime(s.last_seen)}</td>
        <td>${escapeHtml(s.src_ip || "-")}</td>
        <td>${s.src_port ?? "-"}</td>
        <td>${escapeHtml(s.dst_ip || "-")}</td>
        <td>${s.dst_port ?? "-"}</td>
        <td>${s.packet_count}</td>
        <td>${formatBytes(s.byte_count)}</td>
        <td>${tagsHtml}</td>
        <td>${infoTags.join(" ")}</td>
      </tr>${accordionHtml}`;
    })
    .join("");

  tbody.querySelectorAll("button[data-toggle-spi]").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const sid = Number(btn.dataset.toggleSpi);
      if (state.expandedSessionIds.has(sid)) state.expandedSessionIds.delete(sid);
      else state.expandedSessionIds.add(sid);
      loadSessions();
    });
  });

  tbody.querySelectorAll("tr[data-session-id]").forEach((row) => {
    row.addEventListener("click", () => {
      selectSession(Number(row.dataset.sessionId), row.dataset.flowId);
    });
  });
  applySessionColVisibility();
}

const SESSION_COLS = [
  [2, "Protocols"], [3, "Start Time"], [4, "Stop Time"], [5, "Src IP"],
  [6, "Src Port"], [7, "Dst IP"], [8, "Dst Port"], [9, "Packets"],
  [10, "Bytes"], [11, "Tags"], [12, "Info"],
];

function applySessionColVisibility() {
  const table = $("sessionTable");
  if (!table) return;
  for (const [idx] of SESSION_COLS) {
    const hide = state.hiddenSessionCols.has(idx);
    table.querySelectorAll(`th:nth-child(${idx}), tr:not(.spi-accordion-row) td:nth-child(${idx})`).forEach((cell) => {
      cell.style.display = hide ? "none" : "";
    });
  }
}

function initSessionColumnsMenu() {
  const menu = $("sessionColsMenu");
  if (!menu) return;
  menu.innerHTML = SESSION_COLS.map(
    ([idx, label]) => `<label style="font-size:11.5px; display:flex; gap:6px; align-items:center; cursor:pointer;">
      <input type="checkbox" data-col-idx="${idx}" ${state.hiddenSessionCols.has(idx) ? "" : "checked"} />
      <span>${label}</span>
    </label>`
  ).join("");
  menu.querySelectorAll("input[data-col-idx]").forEach((cb) => {
    cb.addEventListener("change", () => {
      const idx = Number(cb.dataset.colIdx);
      if (cb.checked) state.hiddenSessionCols.delete(idx);
      else state.hiddenSessionCols.add(idx);
      localStorage.setItem("wc_hidden_session_cols", JSON.stringify(Array.from(state.hiddenSessionCols)));
      applySessionColVisibility();
    });
  });
}

window.applySessionQuickFilter = function (val) {
  $("sessionSearchInput").value = val;
  state.sessionPage = 0;
  switchTab("sessions");
  loadSessions();
};

function renderStreamChunks() {
  const payload = state.lastPayload;
  if (!payload) return "";
  const filtered = payload.chunks.filter((c) => state.streamDir === "both" || c.direction === state.streamDir);
  if (!filtered.length) return '<div class="empty-state">No payload chunks match the selected direction.</div>';
  return filtered
    .map(
      (ch) => `
    <div class="stream-chunk stream-${ch.direction}">
      <div class="stream-chunk-hdr">
        <span>${ch.direction.toUpperCase()} (${escapeHtml(ch.src)} &rarr; ${escapeHtml(ch.dst)})</span>
        <span>Frame #${ch.capture_index} &middot; ${ch.length} B${ch.gap_before ? ` &middot; GAP ${ch.gap_before} B` : ""}</span>
      </div>
      <pre>${escapeHtml(state.streamFormat === "hex" ? ch.hex.match(/.{1,2}/g)?.join(" ") || ch.hex : ch.text)}</pre>
    </div>`
    )
    .join("");
}

window.setStreamFormat = function (fmt) {
  state.streamFormat = fmt;
  $("streamChunksContainer").innerHTML = renderStreamChunks();
};

window.setStreamDir = function (dir) {
  state.streamDir = dir;
  $("streamChunksContainer").innerHTML = renderStreamChunks();
};

window.copySessionJson = async function (sessionId) {
  const sess = await api(`/api/sessions/${sessionId}`);
  await navigator.clipboard.writeText(JSON.stringify(sess, null, 2));
};

window.copySessionCurl = async function (sessionId) {
  const payload = state.lastPayload;
  if (!payload) return;
  const reqChunk = payload.chunks.find((c) => c.direction === "client" && /^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s/i.test(c.text));
  if (!reqChunk) return;
  const lines = reqChunk.text.split("\r\n");
  const [method, uri] = lines[0].split(" ");
  let host = "";
  const hdrs = [];
  for (const ln of lines.slice(1)) {
    if (!ln) break;
    const idx = ln.indexOf(":");
    if (idx > 0) {
      const k = ln.slice(0, idx).trim();
      const v = ln.slice(idx + 1).trim();
      if (k.toLowerCase() === "host") host = v;
      else hdrs.push(`-H '${k}: ${v.replace(/'/g, "")}'`);
    }
  }
  const url = host ? `http://${host}${uri}` : uri;
  const cmd = `curl -X ${method} ${hdrs.join(" ")} '${url}'`.replace(/\s+/g, " ");
  await navigator.clipboard.writeText(cmd);
};

async function openAuthModal() {
  $("authModal").hidden = false;
  const st = await api("/api/auth/status");
  const body = $("authModalBody");
  if (!st.has_users) {
    body.innerHTML = `
      <div class="muted">No user accounts exist yet. Create the initial Administrator account:</div>
      <input type="text" id="authUserIn" placeholder="Admin username" />
      <input type="password" id="authPassIn" placeholder="Password" />
      <button class="btn btn-primary" id="authSetupBtn">Create Admin</button>
      <div id="authMsg" class="muted"></div>`;
    $("authSetupBtn").onclick = async () => {
      try {
        await api("/api/auth/setup", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: $("authUserIn").value, password: $("authPassIn").value }) });
        openAuthModal();
      } catch (e) { $("authMsg").textContent = e.message; }
    };
    return;
  }
  let usersHtml = "";
  if (st.user && st.user.role === "admin") {
    try {
      const users = await api("/api/auth/users");
      usersHtml = `
        <hr style="border-color:var(--border); width:100%;" />
        <strong style="font-size:12px;">User Management</strong>
        <div style="display:flex; gap:6px;">
          <input type="text" id="newUserIn" placeholder="Username" style="flex:1;" />
          <input type="password" id="newPassIn" placeholder="Password" style="flex:1;" />
          <select id="newRoleSel"><option value="analyst">Analyst</option><option value="readonly">Read-Only</option><option value="admin">Admin</option></select>
          <button class="btn btn-sm btn-accent" id="addUserBtn">Add</button>
        </div>
        ${users.map((u) => `<div style="display:flex; justify-content:space-between; font-family:var(--mono); font-size:11.5px;"><span>${escapeHtml(u.username)} (${escapeHtml(u.role)})</span><button class="btn btn-sm btn-danger" onclick="deleteAuthUser(${u.id})">Delete</button></div>`).join("")}
      `;
    } catch (_) {}
  }
  body.innerHTML = `
    <div style="font-family:var(--mono); font-size:12px;">
      <strong>Auth Mode:</strong> ${st.auth_enabled ? "Enforced (RBAC)" : "Local Single-User (set WIRECHISEL_AUTH_ENABLED=true to enforce)"}<br/>
      <strong>Current User:</strong> ${st.user ? `${escapeHtml(st.user.username)} (${escapeHtml(st.user.role)})` : "Not logged in"}
    </div>
    <div style="display:flex; gap:6px;">
      <input type="text" id="loginUserIn" placeholder="Username" style="flex:1;" />
      <input type="password" id="loginPassIn" placeholder="Password" style="flex:1;" />
      <button class="btn btn-sm btn-primary" id="loginBtn">Login</button>
      <button class="btn btn-sm" id="logoutBtn">Logout</button>
    </div>
    <div id="authMsg" class="muted"></div>
    ${usersHtml}`;
  $("loginBtn").onclick = async () => {
    try {
      await api("/api/auth/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: $("loginUserIn").value, password: $("loginPassIn").value }) });
      openAuthModal();
    } catch (e) { $("authMsg").textContent = e.message; }
  };
  $("logoutBtn").onclick = async () => {
    await api("/api/auth/logout", { method: "POST" });
    openAuthModal();
  };
  if ($("addUserBtn")) {
    $("addUserBtn").onclick = async () => {
      try {
        await api("/api/auth/users", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: $("newUserIn").value, password: $("newPassIn").value, role: $("newRoleSel").value }) });
        openAuthModal();
      } catch (e) { $("authMsg").textContent = e.message; }
    };
  }
}

window.deleteAuthUser = async function (id) {
  await api(`/api/auth/users/${id}`, { method: "DELETE" });
  openAuthModal();
};

window.loadSessionStrings = async function (sessionId) {
  const res = await api(`/api/sessions/${sessionId}/strings`);
  $("sessionForensicExtra").innerHTML = `
    <div class="artifact-card">
      <div><strong>Extracted Strings (${res.count})</strong> ${res.urls.length ? `| URLs: ${escapeHtml(res.urls.join(", "))}` : ""}</div>
      <pre style="max-height:140px; overflow:auto; margin:6px 0 0 0;">${escapeHtml(res.strings.join("\n") || "No printable strings found.")}</pre>
    </div>`;
};

window.loadSessionCreds = async function (sessionId) {
  const res = await api(`/api/sessions/${sessionId}/credentials`);
  $("sessionForensicExtra").innerHTML = `
    <div class="artifact-card">
      <div><strong>Credential / Secret Findings (${res.count})</strong></div>
      ${
        res.findings.length
          ? res.findings.map((f) => `<div><span class="tag-pill tag-alert">${escapeHtml(f.type)}</span> ${escapeHtml(f.value)}</div>`).join("")
          : '<div class="muted">No cleartext credentials detected.</div>'
      }
    </div>`;
};

async function selectSession(sessionId, flowId) {
  state.selectedSessionId = sessionId;
  state.selectedSessionFlowId = flowId;
  $("filterByFlowBtn").disabled = false;
  $("exportSessionPcapBtn").disabled = false;

  document.querySelectorAll("#sessionTableBody tr").forEach((r) => {
    r.classList.toggle("selected", Number(r.dataset.sessionId) === sessionId);
  });

  const [sess, payload, artifacts] = await Promise.all([
    api(`/api/sessions/${sessionId}`),
    api(`/api/sessions/${sessionId}/payload`),
    api(`/api/sessions/${sessionId}/artifacts`),
  ]);
  state.lastPayload = payload;

  const artifactsHtml = artifacts.count
    ? `<div style="margin-bottom:10px;">
        <div style="font-weight:600; font-size:12px; margin-bottom:6px;">Carved HTTP Artifacts (${artifacts.count})</div>
        ${artifacts.items
          .map(
            (a) => `
          <div class="artifact-card">
            <div>
              <strong>${escapeHtml(a.filename)}</strong> (${escapeHtml(a.content_type)}, ${formatBytes(a.size)})
              ${a.magic_type ? `<span class="tag-pill">${escapeHtml(a.magic_type)}</span>` : ""}
              ${a.magic_mismatch ? `<span class="tag-pill tag-alert">TYPE MISMATCH</span>` : ""}
              ${a.entropy !== undefined ? `<span class="muted">Entropy: ${a.entropy}</span>` : ""}
            </div>
            <div class="muted">SHA256: ${escapeHtml(a.sha256)}</div>
            <div class="muted">MD5: ${escapeHtml(a.md5)}</div>
            <div style="margin-top:4px;">
              <a class="btn btn-sm" href="/api/sessions/${sessionId}/artifacts/${a.index}/download">Download</a>
            </div>
          </div>`
          )
          .join("")}
      </div>`
    : "";

  const wsHtml = payload.websocket_frames?.length
    ? `<div class="artifact-card"><strong>WebSocket Frames (${payload.websocket_frames.length})</strong>${payload.websocket_frames.slice(0, 30).map((f) => `<div>[${f.direction}] ${escapeHtml(f.opcode)} (${f.length} B): ${escapeHtml(f.text.slice(0, 120))}</div>`).join("")}</div>`
    : "";
  const h2Html = payload.http2_frames?.length
    ? `<div class="artifact-card"><strong>HTTP/2 Frames (${payload.http2_frames.length})</strong>${payload.http2_frames.slice(0, 30).map((f) => `<div>[${f.direction}] ${escapeHtml(f.type)} stream=${f.stream_id} flags=${f.flags} (${f.length} B)</div>`).join("")}</div>`
    : "";

  const body = $("sessionInspectorBody");
  body.innerHTML = `
    <div style="margin-bottom: 10px; font-family: var(--mono); font-size: 11.5px;">
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
        <strong>Flow: ${escapeHtml(sess.flow_id)}</strong>
        <button class="btn btn-sm" onclick="addToActiveCase('session', ${sessionId})">+ Add to Case</button>
      </div>
      <div><strong>Client &rarr; Server:</strong> ${sess.client_packets} pkts / ${formatBytes(sess.client_bytes)}</div>
      <div><strong>Server &rarr; Client:</strong> ${sess.server_packets} pkts / ${formatBytes(sess.server_bytes)}</div>
      <div><strong>TCP Reassembly:</strong> ${payload.retransmissions} retransmissions, ${payload.gaps} gaps | <strong>Encryption:</strong> ${escapeHtml(payload.encryption_status || "-")}</div>
    </div>
    ${payload.decrypted_text ? `<div class="artifact-card"><strong>Decrypted TLS Payload (Keylog)</strong><pre style="max-height:140px;overflow:auto;margin:4px 0 0 0;">${escapeHtml(payload.decrypted_text)}</pre></div>` : ""}
    ${wsHtml}${h2Html}
    ${artifactsHtml}
    <div class="stream-controls">
      <button class="btn btn-sm" onclick="setStreamFormat('text')">Text</button>
      <button class="btn btn-sm" onclick="setStreamFormat('hex')">Hex</button>
      <span class="muted">|</span>
      <button class="btn btn-sm" onclick="setStreamDir('both')">Both</button>
      <button class="btn btn-sm" onclick="setStreamDir('client')">Client Only</button>
      <button class="btn btn-sm" onclick="setStreamDir('server')">Server Only</button>
      <span class="muted">|</span>
      <button class="btn btn-sm" onclick="loadSessionStrings(${sessionId})">Strings</button>
      <button class="btn btn-sm" onclick="loadSessionCreds(${sessionId})">Creds</button>
      <button class="btn btn-sm" onclick="copySessionJson(${sessionId})">Copy JSON</button>
      ${sess.service === "HTTP" ? `<button class="btn btn-sm" onclick="copySessionCurl(${sessionId})">Copy cURL</button>` : ""}
    </div>
    <div id="sessionForensicExtra"></div>
    <div id="streamChunksContainer">${renderStreamChunks()}</div>
  `;
}

const SPIGRAPH_COLORS = ["#38bdf8", "#3fb950", "#f59e0b", "#a371f7", "#f85149", "#f778ba"];

function drawSPIGraph(graphData) {
  const canvas = $("spiGraphCanvas");
  const legend = $("spiGraphLegend");
  if (!canvas) return;
  const width = Math.max(300, canvas.parentElement.clientWidth - 20);
  const height = 135;
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d");
  ctx.clearRect(0, 0, width, height);

  const buckets = graphData.buckets || [];
  const series = graphData.series || [];
  if (!buckets.length || !series.length) {
    legend.innerHTML = "";
    ctx.fillStyle = "#8b949e";
    ctx.textAlign = "center";
    ctx.fillText("No SPIGraph data", width / 2, height / 2);
    return;
  }

  legend.innerHTML = series
    .map((s, idx) => `<span style="color:${SPIGRAPH_COLORS[idx % SPIGRAPH_COLORS.length]};">&#9632; ${escapeHtml(s.name)} (${s.total})</span>`)
    .join("");

  const padL = 42;
  const padR = 12;
  const padT = 10;
  const padB = 22;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const barW = plotW / buckets.length;

  const colTotals = buckets.map((_, bi) => series.reduce((sum, s) => sum + (s.counts[bi] || 0), 0));
  const maxTotal = Math.max(1, ...colTotals);

  // Gridlines + Y-axis labels (sessions)
  ctx.strokeStyle = "#21262d";
  ctx.lineWidth = 1;
  ctx.fillStyle = "#8b949e";
  ctx.font = "10px Consolas, monospace";
  ctx.textAlign = "right";
  for (let i = 0; i <= 4; i++) {
    const y = padT + (plotH * i) / 4;
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(width - padR, y);
    ctx.stroke();
    ctx.fillText(String(Math.round(maxTotal * (1 - i / 4))), padL - 5, y + 3);
  }

  // Stacked bars
  for (let bi = 0; bi < buckets.length; bi++) {
    let yCursor = padT + plotH;
    const x = padL + bi * barW;
    for (let si = 0; si < series.length; si++) {
      const val = series[si].counts[bi] || 0;
      if (!val) continue;
      const h = (val / maxTotal) * plotH;
      yCursor -= h;
      ctx.fillStyle = SPIGRAPH_COLORS[si % SPIGRAPH_COLORS.length];
      ctx.fillRect(x + 1, yCursor, Math.max(2, barW - 2), h);
    }
  }

  // X-axis timestamp ticks
  ctx.fillStyle = "#8b949e";
  ctx.textAlign = "center";
  const tickStep = Math.max(1, Math.floor(buckets.length / 6));
  for (let bi = 0; bi < buckets.length; bi += tickStep) {
    const x = padL + (bi + 0.5) * barW;
    ctx.fillText(formatAxisTime(buckets[bi]), x, height - 6);
  }

  // Hover breakdown
  canvas.onmousemove = (ev) => {
    const rect = canvas.getBoundingClientRect();
    const mx = ev.clientX - rect.left;
    const bi = Math.floor(((mx - padL) / plotW) * buckets.length);
    if (bi >= 0 && bi < buckets.length) {
      const parts = series
        .map((s) => (s.counts[bi] ? `${s.name}: ${s.counts[bi]}` : null))
        .filter(Boolean);
      $("spiGraphHover").textContent = `${formatAxisTime(buckets[bi])} | Total: ${colTotals[bi]}${parts.length ? " (" + parts.join(", ") + ")" : ""}`;
    }
  };
}

async function loadSPIView() {
  const params = new URLSearchParams();
  if (state.activeCaptureId) params.set("capture_id", String(state.activeCaptureId));
  const q = $("spiSearchInput").value.trim();
  if (q) params.set("q", q);
  if (state.startTime) params.set("start_time", state.startTime);
  if (state.endTime) params.set("end_time", state.endTime);

  const graphParams = new URLSearchParams(params);
  graphParams.set("field", $("spiGraphFieldSelect").value);

  const [data, graphData, stats] = await Promise.all([
    api(`/api/spiview?${params.toString()}`),
    api(`/api/spiview/graph?${graphParams.toString()}`),
    state.activeCaptureId ? api(`/api/captures/${state.activeCaptureId}/stats`) : Promise.resolve(null),
  ]);
  drawSPIGraph(graphData);
  $("spiSessionCount").textContent = `${data.session_count} sessions`;

  const kpiRow = $("analyticsKpiRow");
  const breakdowns = $("analyticsBreakdowns");
  if (stats) {
    kpiRow.innerHTML = `
      <div class="kpi-box"><div class="kpi-label">Total Packets</div><div class="kpi-value">${stats.packet_count}</div></div>
      <div class="kpi-box"><div class="kpi-label">Total Sessions</div><div class="kpi-value">${stats.session_count}</div></div>
      <div class="kpi-box"><div class="kpi-label">Total Volume</div><div class="kpi-value">${formatBytes(stats.total_bytes)}</div></div>
      <div class="kpi-box"><div class="kpi-label">Protocols</div><div class="kpi-value">${stats.protocols.length}</div></div>
    `;
    const maxProto = Math.max(1, ...stats.protocols.map((p) => p.packets));
    const maxEp = Math.max(1, ...stats.top_endpoints.map((e) => e.packets));
    breakdowns.innerHTML = `
      <div class="stat-card">
        <h3>Protocol Distribution</h3>
        ${stats.protocols.slice(0, 8).map((p) => `
          <div class="bar-row">
            <span>${escapeHtml(p.protocol)}</span>
            <div class="bar-track"><div class="bar-fill" style="width:${(p.packets / maxProto) * 100}%"></div></div>
            <span class="muted">${p.packets} pkts</span>
          </div>`).join("")}
      </div>
      <div class="stat-card">
        <h3>Top Endpoints (Click to filter)</h3>
        ${stats.top_endpoints.slice(0, 8).map((ep) => `
          <div class="bar-row" style="cursor:pointer" onclick="filterByIp('${escapeHtml(ep.ip)}')">
            <span>${escapeHtml(ep.ip)}</span>
            <div class="bar-track"><div class="bar-fill" style="width:${(ep.packets / maxEp) * 100}%"></div></div>
            <span class="muted">${ep.packets} pkts</span>
          </div>`).join("")}
      </div>
    `;
  } else {
    kpiRow.innerHTML = "";
    breakdowns.innerHTML = "";
  }
  const grid = $("spiViewGrid");
  const entries = Object.entries(data.fields || {});
  if (!entries.length) {
    grid.innerHTML = '<div class="empty-state">No SPI fields found for the current filter.</div>';
    return;
  }

  grid.innerHTML = entries
    .map(
      ([fname, vals]) => `
    <div class="spi-card">
      <h4>${escapeHtml(fname)}</h4>
      <div class="spi-card-list">
        ${vals
          .map(
            (v) => `
          <div class="spi-card-row" onclick="applySessionQuickFilter('${escapeHtml(v.value)}')">
            <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(v.value)}</span>
            <span class="muted">${v.count}</span>
          </div>`
          )
          .join("")}
      </div>
    </div>`
    )
    .join("");
}

let graphAnimId = null;
function isInternalIp(ip) {
  return /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1|fe80:)/.test(ip || "");
}

function renderConnectionsGraph(conversations) {
  const canvas = $("connectionsGraphCanvas");
  if (!canvas || !state.showConvGraph) return;
  if (graphAnimId) cancelAnimationFrame(graphAnimId);

  const width = Math.max(320, canvas.parentElement.clientWidth);
  const height = Math.max(110, canvas.parentElement.clientHeight - 34);
  canvas.width = width;
  canvas.height = height;

  const topConvs = conversations.slice(0, 35);
  const nodeMap = new Map();
  topConvs.forEach((c) => {
    if (!nodeMap.has(c.ip_a)) nodeMap.set(c.ip_a, { id: c.ip_a, bytes: 0, internal: isInternalIp(c.ip_a) });
    if (!nodeMap.has(c.ip_b)) nodeMap.set(c.ip_b, { id: c.ip_b, bytes: 0, internal: isInternalIp(c.ip_b) });
    nodeMap.get(c.ip_a).bytes += c.byte_count;
    nodeMap.get(c.ip_b).bytes += c.byte_count;
  });

  const nodes = Array.from(nodeMap.values()).map((n, idx, arr) => {
    const angle = (idx / Math.max(1, arr.length)) * Math.PI * 2;
    const rad = Math.min(width, height) * 0.34;
    return {
      ...n,
      x: width / 2 + Math.cos(angle) * rad,
      y: height / 2 + Math.sin(angle) * rad,
      vx: 0,
      vy: 0,
      r: Math.max(6, Math.min(16, 5 + Math.log10(Math.max(10, n.bytes)) * 2)),
    };
  });

  const idxById = new Map(nodes.map((n, i) => [n.id, i]));
  const edges = topConvs
    .map((c) => ({ a: idxById.get(c.ip_a), b: idxById.get(c.ip_b), bytes: c.byte_count, pkts: c.packet_count }))
    .filter((e) => e.a !== undefined && e.b !== undefined);
  const maxEdgeBytes = Math.max(1, ...edges.map((e) => e.bytes));

  $("convGraphStatus").textContent = `${nodes.length} nodes, ${edges.length} links`;

  let draggedNode = null;
  let hoveredNode = null;
  let isPanning = false;
  let panStart = { x: 0, y: 0 };
  const view = { scale: 1, tx: 0, ty: 0 };

  function toWorld(sx, sy) {
    return { x: (sx - view.tx) / view.scale, y: (sy - view.ty) / view.scale };
  }

  function zoomBy(factor, cx = width / 2, cy = height / 2) {
    const nextScale = Math.max(0.35, Math.min(4.0, view.scale * factor));
    view.tx = cx - ((cx - view.tx) * nextScale) / view.scale;
    view.ty = cy - ((cy - view.ty) * nextScale) / view.scale;
    view.scale = nextScale;
  }

  $("convZoomInBtn").onclick = () => zoomBy(1.25);
  $("convZoomOutBtn").onclick = () => zoomBy(0.8);
  $("convZoomResetBtn").onclick = () => {
    view.scale = 1;
    view.tx = 0;
    view.ty = 0;
  };

  function stepPhysics() {
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const dx = nodes[j].x - nodes[i].x || 0.1;
        const dy = nodes[j].y - nodes[i].y || 0.1;
        const distSq = Math.max(180, dx * dx + dy * dy);
        const force = 3600 / distSq;
        const d = Math.sqrt(distSq);
        nodes[i].vx -= (dx / d) * force;
        nodes[i].vy -= (dy / d) * force;
        nodes[j].vx += (dx / d) * force;
        nodes[j].vy += (dy / d) * force;
      }
    }
    for (const e of edges) {
      const na = nodes[e.a];
      const nb = nodes[e.b];
      const dx = nb.x - na.x;
      const dy = nb.y - na.y;
      const d = Math.max(1, Math.sqrt(dx * dx + dy * dy));
      const pull = (d - 125) * 0.014;
      na.vx += (dx / d) * pull;
      na.vy += (dy / d) * pull;
      nb.vx -= (dx / d) * pull;
      nb.vy -= (dy / d) * pull;
    }
    for (const n of nodes) {
      if (n === draggedNode) continue;
      n.vx = (n.vx + (width / 2 - n.x) * 0.003) * 0.82;
      n.vy = (n.vy + (height / 2 - n.y) * 0.003) * 0.82;
      n.x += n.vx;
      n.y += n.vy;
    }
  }

  function draw() {
    if (canvas.parentElement.clientHeight - 34 !== canvas.height && canvas.parentElement.clientHeight > 60) {
      canvas.width = Math.max(320, canvas.parentElement.clientWidth);
      canvas.height = Math.max(110, canvas.parentElement.clientHeight - 34);
    }
    stepPhysics();
    const ctx = canvas.getContext("2d");
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.save();
    ctx.translate(view.tx, view.ty);
    ctx.scale(view.scale, view.scale);

    for (const e of edges) {
      const na = nodes[e.a];
      const nb = nodes[e.b];
      ctx.strokeStyle = "rgba(88, 166, 255, 0.38)";
      ctx.lineWidth = Math.max(1, (e.bytes / maxEdgeBytes) * 5) / Math.sqrt(view.scale);
      ctx.beginPath();
      ctx.moveTo(na.x, na.y);
      ctx.lineTo(nb.x, nb.y);
      ctx.stroke();
    }

    ctx.font = "10.5px Consolas, monospace";
    for (const n of nodes) {
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
      ctx.fillStyle = n.internal ? "#3fb950" : "#f59e0b";
      ctx.fill();
      ctx.strokeStyle = n === hoveredNode ? "#ffffff" : "#0d1117";
      ctx.lineWidth = 2;
      ctx.stroke();

      ctx.fillStyle = "#e6edf3";
      ctx.textAlign = "center";
      ctx.fillText(n.id, n.x, n.y - n.r - 4);
    }

    ctx.restore();
    graphAnimId = requestAnimationFrame(draw);
  }

  canvas.onwheel = (ev) => {
    ev.preventDefault();
    const rect = canvas.getBoundingClientRect();
    zoomBy(ev.deltaY < 0 ? 1.12 : 0.89, ev.clientX - rect.left, ev.clientY - rect.top);
  };
  canvas.onmousedown = (ev) => {
    const rect = canvas.getBoundingClientRect();
    const sx = ev.clientX - rect.left;
    const sy = ev.clientY - rect.top;
    const w = toWorld(sx, sy);
    draggedNode = nodes.find((n) => Math.hypot(n.x - w.x, n.y - w.y) <= n.r + 5) || null;
    if (!draggedNode) {
      isPanning = true;
      panStart = { x: sx - view.tx, y: sy - view.ty };
    }
  };
  canvas.onmousemove = (ev) => {
    const rect = canvas.getBoundingClientRect();
    const sx = ev.clientX - rect.left;
    const sy = ev.clientY - rect.top;
    const w = toWorld(sx, sy);
    if (draggedNode) {
      draggedNode.x = w.x;
      draggedNode.y = w.y;
    } else if (isPanning) {
      view.tx = sx - panStart.x;
      view.ty = sy - panStart.y;
    } else {
      hoveredNode = nodes.find((n) => Math.hypot(n.x - w.x, n.y - w.y) <= n.r + 5) || null;
      canvas.style.cursor = hoveredNode ? "pointer" : "grab";
    }
  };
  canvas.onmouseup = () => {
    if (draggedNode && hoveredNode === draggedNode) {
      $("convSearchInput").value = draggedNode.id;
      loadConversations();
    }
    draggedNode = null;
    isPanning = false;
  };

  draw();
}

async function loadConversations() {
  const params = new URLSearchParams();
  if (state.activeCaptureId) params.set("capture_id", String(state.activeCaptureId));
  const q = $("convSearchInput").value.trim();
  if (q) params.set("q", q);
  params.set("sort_by", $("convSortSelect").value);
  params.set("limit", "200");

  const data = await api(`/api/conversations?${params.toString()}`);
  $("convCountLabel").textContent = `${data.total} connections`;
  renderConnectionsGraph(data.items);
  const tbody = $("convTableBody");
  if (!data.items.length) {
    tbody.innerHTML = '<tr><td colspan="11" class="empty-state">No connections found.</td></tr>';
    return;
  }

  tbody.innerHTML = data.items
    .map((c) => {
      const totalB = Math.max(1, c.byte_count);
      const pctA = Math.round((c.a_to_b_bytes / totalB) * 100);
      const pctB = 100 - pctA;
      return `
      <tr>
        <td>${escapeHtml(c.ip_a)}</td>
        <td>${escapeHtml(c.ip_b)}</td>
        <td>${c.session_count}</td>
        <td>${c.packet_count}</td>
        <td>${formatBytes(c.byte_count)}</td>
        <td>${c.a_to_b_packets} pkts / ${formatBytes(c.a_to_b_bytes)}</td>
        <td>${c.b_to_a_packets} pkts / ${formatBytes(c.b_to_a_bytes)}</td>
        <td>
          <div class="ratio-bar" title="A->B ${pctA}% | B->A ${pctB}%">
            <div class="ratio-a" style="width:${pctA}%"></div>
            <div class="ratio-b" style="width:${pctB}%"></div>
          </div>
        </td>
        <td>${c.protocols.map((p) => `<span class="proto-badge proto-${escapeHtml(p)}">${escapeHtml(p)}</span>`).join(" ")}</td>
        <td>${c.duration.toFixed(3)}s</td>
        <td>
          <button class="btn btn-sm" onclick="filterConversationPackets('${escapeHtml(c.ip_a)}', '${escapeHtml(c.ip_b)}')">Packets</button>
          <button class="btn btn-sm" onclick="filterConversationSessions('${escapeHtml(c.ip_a)}')">Sessions</button>
        </td>
      </tr>`;
    })
    .join("");
}

window.filterConversationPackets = function (ipA, ipB) {
  state.displayFilter = `(ip.src == ${ipA} && ip.dst == ${ipB}) || (ip.src == ${ipB} && ip.dst == ${ipA})`;
  $("displayFilterInput").value = state.displayFilter;
  saveFilterHistory(state.displayFilter);
  state.packetPage = 0;
  switchTab("packets");
  loadPackets();
};

window.filterConversationSessions = function (ipA) {
  $("sessionSearchInput").value = ipA;
  state.sessionPage = 0;
  switchTab("sessions");
  loadSessions();
};

async function loadNetworkMap() {
  const params = new URLSearchParams();
  if (state.activeCaptureId) params.set("capture_id", String(state.activeCaptureId));
  const q = $("mapSearchInput").value.trim();
  if (q) params.set("q", q);
  const svc = $("mapServiceSelect").value;
  if (svc) params.set("service", svc);
  if ($("mapThreatsOnly").checked) params.set("threat_only", "true");

  const data = await api(`/api/map?${params.toString()}`);
  $("mapSummaryLabel").textContent = `${data.zones.length} zones · ${data.nodes.length} assets · ${data.edges.length} links`;
  renderNetworkMapCanvas(data);
}

function renderNetworkMapCanvas(data) {
  const canvas = $("networkMapCanvas");
  if (!canvas) return;
  const width = Math.max(400, canvas.parentElement.clientWidth);
  const height = Math.max(320, canvas.parentElement.clientHeight - 32);
  canvas.width = width;
  canvas.height = height;

  const zones = data.zones || [];
  const nodes = data.nodes || [];
  const edges = data.edges || [];
  const showZones = $("mapShowZones").checked;

  // Compute deterministic zone boxes
  const cols = Math.max(1, Math.ceil(Math.sqrt(zones.length)));
  const rows = Math.max(1, Math.ceil(zones.length / cols));
  const zoneW = (width - 24) / cols;
  const zoneH = (height - 24) / rows;
  const zoneBox = {};
  zones.forEach((z, idx) => {
    const col = idx % cols;
    const row = Math.floor(idx / cols);
    zoneBox[z.id] = {
      x: z.pinned && z.x !== null ? z.x : 12 + col * zoneW + 6,
      y: z.pinned && z.y !== null ? z.y : 12 + row * zoneH + 6,
      w: zoneW - 12,
      h: zoneH - 12,
      zone: z,
    };
  });

  // Assign positions within zones if not pinned
  const byZone = {};
  nodes.forEach((n) => {
    byZone[n.zone] = byZone[n.zone] || [];
    byZone[n.zone].push(n);
  });
  Object.entries(byZone).forEach(([zid, znodes]) => {
    const box = zoneBox[zid] || { x: 20, y: 20, w: width - 40, h: height - 40 };
    znodes.forEach((n, i) => {
      if (n.x !== null && n.y !== null) return;
      const gCols = Math.max(1, Math.ceil(Math.sqrt(znodes.length)));
      const gRows = Math.max(1, Math.ceil(znodes.length / gCols));
      const c = i % gCols;
      const r = Math.floor(i / gCols);
      n.x = box.x + ((c + 0.5) / gCols) * box.w;
      n.y = box.y + 26 + ((r + 0.5) / gRows) * Math.max(40, box.h - 32);
    });
  });

  const nodeByIp = new Map(nodes.map((n) => [n.ip, n]));
  const maxEdgeBytes = Math.max(1, ...edges.map((e) => e.bytes));
  let selectedIp = null;
  let selectedEdge = null;
  let draggedNode = null;
  let draggedZone = null;
  let draggedZoneMoved = false;
  let zoneDragPrev = { x: 0, y: 0 };
  let hoveredNode = null;
  let isPanning = false;
  let panStart = { x: 0, y: 0 };
  const view = { scale: 1, tx: 0, ty: 0 };

  function toWorld(sx, sy) {
    return { x: (sx - view.tx) / view.scale, y: (sy - view.ty) / view.scale };
  }

  function pointToSegDist(px, py, x1, y1, x2, y2) {
    const dx = x2 - x1;
    const dy = y2 - y1;
    const lenSq = dx * dx + dy * dy;
    if (!lenSq) return Math.hypot(px - x1, py - y1);
    const t = Math.max(0, Math.min(1, ((px - x1) * dx + (py - y1) * dy) / lenSq));
    return Math.hypot(px - (x1 + t * dx), py - (y1 + t * dy));
  }

  function drawShape(ctx, role, x, y, r) {
    ctx.beginPath();
    if (role === "ics_plc") {
      ctx.moveTo(x, y - r - 2);
      ctx.lineTo(x + r + 2, y);
      ctx.lineTo(x, y + r + 2);
      ctx.lineTo(x - r - 2, y);
      ctx.closePath();
    } else if (role === "server") {
      ctx.rect(x - r, y - r, r * 2, r * 2);
    } else if (role === "dns_server") {
      ctx.moveTo(x, y - r - 2);
      ctx.lineTo(x + r + 2, y + r);
      ctx.lineTo(x - r - 2, y + r);
      ctx.closePath();
    } else {
      ctx.arc(x, y, r, 0, Math.PI * 2);
    }
  }

  function roleColor(role) {
    if (role === "ics_plc") return "#a371f7";
    if (role === "server") return "#388bfd";
    if (role === "dns_server") return "#22d3ee";
    if (role === "external") return "#f59e0b";
    return "#3fb950";
  }

  function draw() {
    const ctx = canvas.getContext("2d");
    ctx.clearRect(0, 0, width, height);
    ctx.save();
    ctx.translate(view.tx, view.ty);
    ctx.scale(view.scale, view.scale);

    if (showZones) {
      Object.values(zoneBox).forEach((b) => {
        ctx.fillStyle = b.zone.id === "External / Internet" ? "rgba(245, 158, 11, 0.05)" : "rgba(56, 139, 253, 0.05)";
        ctx.strokeStyle = b.zone.id === "External / Internet" ? "#f59e0b44" : "#30363d";
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.roundRect(b.x, b.y, b.w, b.h, 8);
        ctx.fill();
        ctx.stroke();

        // Subtle header bar background + 6-dot drag handle icon
        ctx.fillStyle = b.zone.id === "External / Internet" ? "rgba(245, 158, 11, 0.10)" : "rgba(56, 139, 253, 0.10)";
        ctx.beginPath();
        ctx.roundRect(b.x, b.y, b.w, 22, [8, 8, 0, 0]);
        ctx.fill();

        ctx.fillStyle = "#6e7681";
        for (let row = 0; row < 3; row++) {
          for (let col = 0; col < 2; col++) {
            ctx.beginPath();
            ctx.arc(b.x + 10 + col * 4, b.y + 6 + row * 4.5, 1.2, 0, Math.PI * 2);
            ctx.fill();
          }
        }

        ctx.fillStyle = "#8b949e";
        ctx.font = "11px Consolas, monospace";
        ctx.textAlign = "left";
        const vlanTxt = b.zone.vlans.length ? ` · VLAN ${b.zone.vlans.join(",")}` : "";
        ctx.fillText(`${b.zone.label || b.zone.id}${vlanTxt}`, b.x + 22, b.y + 15);
      });
    }

    // Directed edges with arrowheads
    for (const e of edges) {
      const s = nodeByIp.get(e.source);
      const t = nodeByIp.get(e.target);
      if (!s || !t) continue;
      const angle = Math.atan2(t.y - s.y, t.x - s.x);
      const dist = Math.hypot(t.x - s.x, t.y - s.y);
      if (dist < 4) continue;
      const tx = t.x - Math.cos(angle) * 14;
      const ty = t.y - Math.sin(angle) * 14;

      ctx.strokeStyle = e.risk === "alert" ? "#f85149cc" : e.risk === "warn" ? "#d29922aa" : "rgba(88, 166, 255, 0.42)";
      ctx.lineWidth = Math.max(1.2, (e.bytes / maxEdgeBytes) * 4.5);
      ctx.beginPath();
      ctx.moveTo(s.x, s.y);
      ctx.lineTo(tx, ty);
      ctx.stroke();

      // Arrowhead
      const headLen = 7;
      ctx.fillStyle = ctx.strokeStyle;
      ctx.beginPath();
      ctx.moveTo(tx, ty);
      ctx.lineTo(tx - headLen * Math.cos(angle - Math.PI / 6), ty - headLen * Math.sin(angle - Math.PI / 6));
      ctx.lineTo(tx - headLen * Math.cos(angle + Math.PI / 6), ty - headLen * Math.sin(angle + Math.PI / 6));
      ctx.closePath();
      ctx.fill();
    }

    // Nodes
    ctx.font = "10.5px Consolas, monospace";
    for (const n of nodes) {
      const r = 10;
      if (n.risk === "alert") {
        ctx.beginPath();
        ctx.arc(n.x, n.y, r + 5, 0, Math.PI * 2);
        ctx.strokeStyle = "#f85149";
        ctx.lineWidth = 2;
        ctx.stroke();
      }
      if (n.role === "gateway") {
        ctx.beginPath();
        ctx.arc(n.x, n.y, r + 3, 0, Math.PI * 2);
        ctx.strokeStyle = "#3fb950";
        ctx.lineWidth = 1.5;
        ctx.stroke();
      }
      drawShape(ctx, n.role, n.x, n.y, r);
      ctx.fillStyle = roleColor(n.role);
      ctx.fill();
      ctx.strokeStyle = n.ip === selectedIp || n === hoveredNode ? "#ffffff" : "#0d1117";
      ctx.lineWidth = 2;
      ctx.stroke();

      ctx.fillStyle = "#e6edf3";
      ctx.textAlign = "center";
      ctx.fillText(n.label, n.x, n.y + r + 13);
    }
    ctx.restore();
  }

  function showEdgeInspector(e) {
    selectedIp = null;
    selectedEdge = e;
    $("mapNodeRiskBadge").textContent = `LINK (${e.risk.toUpperCase()})`;
    $("mapInspectorBody").innerHTML = `
      <div style="font-family:var(--mono); font-size:11.5px; display:flex; flex-direction:column; gap:6px;">
        <div><strong>Source:</strong> ${escapeHtml(e.source)}</div>
        <div><strong>Destination:</strong> ${escapeHtml(e.target)}</div>
        <div><strong>Services:</strong> ${escapeHtml(e.services.join(", ") || "-")}</div>
        <div><strong>Ports:</strong> ${escapeHtml(e.ports.join(", ") || "-")}</div>
        <div><strong>Sessions:</strong> ${e.sessions}</div>
        <div><strong>Packets / Bytes:</strong> ${e.packets} pkts / ${formatBytes(e.bytes)}</div>
        <div><strong>Tags:</strong> ${escapeHtml(e.tags.join(", ") || "-")}</div>
      </div>
      <div style="display:flex; gap:8px; margin-top:12px;">
        <button class="btn btn-sm btn-accent" onclick="filterConversationPackets('${escapeHtml(e.source)}', '${escapeHtml(e.target)}')">Filter Flow Packets</button>
      </div>
    `;
    draw();
  }

  function showZoneInspector(z) {
    selectedIp = null;
    selectedEdge = null;
    $("mapNodeRiskBadge").textContent = "SUBNET / ZONE";
    $("mapInspectorBody").innerHTML = `
      <div style="display:flex; gap:6px; margin-bottom:10px; flex-wrap:wrap;">
        <input type="text" id="mapZoneLabelInput" value="${escapeHtml(z.custom_label || "")}" placeholder="Subnet name (e.g. OT Plant Floor)..." style="flex:1;" />
        <button class="btn btn-sm btn-accent" id="mapSaveZoneBtn">Save Name</button>
      </div>
      <div style="font-family:var(--mono); font-size:11.5px; display:flex; flex-direction:column; gap:5px;">
        <div><strong>Zone / Subnet:</strong> ${escapeHtml(z.id)}</div>
        <div><strong>VLANs:</strong> ${escapeHtml(z.vlans.join(", ") || "-")}</div>
        <div><strong>Assets in Zone:</strong> ${z.node_count}</div>
      </div>
    `;
    $("mapSaveZoneBtn").addEventListener("click", async () => {
      await api("/api/map/zone", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ zone_id: z.id, custom_label: $("mapZoneLabelInput").value }),
      });
      loadNetworkMap();
    });
  }

  function showNodeInspector(n) {
    selectedIp = n.ip;
    $("mapNodeRiskBadge").textContent = `${n.role.toUpperCase()} (${n.risk.toUpperCase()})`;
    const body = $("mapInspectorBody");
    body.innerHTML = `
      <div style="display:flex; gap:6px; margin-bottom:10px; flex-wrap:wrap;">
        <input type="text" id="mapCustomLabelInput" value="${escapeHtml(n.custom_label || "")}" placeholder="Custom asset label..." style="flex:1;" />
        <select id="mapRoleSelect">
          <option value="">Auto Role (${escapeHtml(n.role)})</option>
          <option value="ics_plc">ICS / PLC</option>
          <option value="server">Server</option>
          <option value="dns_server">DNS Server</option>
          <option value="gateway">Gateway</option>
          <option value="workstation">Workstation</option>
          <option value="external">External</option>
        </select>
        <button class="btn btn-sm btn-accent" id="mapSaveNodeBtn">Save</button>
      </div>
      <div style="font-family:var(--mono); font-size:11.5px; display:flex; flex-direction:column; gap:5px;">
        <div><strong>IP:</strong> ${escapeHtml(n.ip)} (${escapeHtml(n.scope)})</div>
        ${n.geo ? `<div><strong>GeoIP / ASN:</strong> ${escapeHtml([n.geo.country, n.geo.asn, n.geo.org].filter(Boolean).join(" · "))}</div>` : ""}
        <div><strong>Zone:</strong> ${escapeHtml(n.zone)}</div>
        <div><strong>MACs:</strong> ${escapeHtml(n.macs.join(", ") || "-")}</div>
        <div><strong>Vendors (OUI):</strong> ${escapeHtml(n.vendors.join(", ") || "-")}</div>
        <div><strong>Hostnames:</strong> ${escapeHtml(n.hostnames.join(", ") || "-")}</div>
        <div><strong>Services:</strong> ${escapeHtml(n.services.join(", ") || "-")}</div>
        <div><strong>VLANs:</strong> ${escapeHtml(n.vlans.join(", ") || "-")}</div>
        <div><strong>Sensors:</strong> ${escapeHtml(n.sensors.join(", ") || "-")}</div>
        <div><strong>Traffic:</strong> ${n.outbound_sessions} out / ${n.inbound_sessions} in (${formatBytes(n.bytes)})</div>
        <div><strong>Tags:</strong> ${escapeHtml(n.tags.join(", ") || "-")}</div>
      </div>
      <div style="display:flex; gap:8px; margin-top:12px;">
        <button class="btn btn-sm btn-accent" onclick="filterByIp('${escapeHtml(n.ip)}')">Filter Packets</button>
        <button class="btn btn-sm" onclick="applySessionQuickFilter('${escapeHtml(n.ip)}')">Filter Sessions</button>
      </div>
    `;
    $("mapSaveNodeBtn").addEventListener("click", async () => {
      await api("/api/map/node", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ip: n.ip,
          custom_label: $("mapCustomLabelInput").value,
          role_override: $("mapRoleSelect").value,
          x: n.x,
          y: n.y,
          pinned: n.pinned,
        }),
      });
      loadNetworkMap();
    });
    draw();
  }

  canvas.onwheel = (ev) => {
    ev.preventDefault();
    const rect = canvas.getBoundingClientRect();
    const mx = ev.clientX - rect.left;
    const my = ev.clientY - rect.top;
    const factor = ev.deltaY < 0 ? 1.12 : 0.89;
    const nextScale = Math.max(0.4, Math.min(4.0, view.scale * factor));
    view.tx = mx - ((mx - view.tx) * nextScale) / view.scale;
    view.ty = my - ((my - view.ty) * nextScale) / view.scale;
    view.scale = nextScale;
    draw();
  };

  canvas.onmousedown = (ev) => {
    const rect = canvas.getBoundingClientRect();
    const sx = ev.clientX - rect.left;
    const sy = ev.clientY - rect.top;
    const w = toWorld(sx, sy);
    draggedNode = nodes.find((n) => Math.hypot(n.x - w.x, n.y - w.y) <= 14) || null;
    if (!draggedNode && showZones) {
      draggedZone =
        Object.values(zoneBox).find(
          (b) => w.x >= b.x && w.x <= b.x + b.w && w.y >= b.y && w.y <= b.y + 26
        ) || null;
      if (draggedZone) {
        draggedZoneMoved = false;
        zoneDragPrev = { x: w.x, y: w.y };
      }
    }
    if (!draggedNode && !draggedZone) {
      isPanning = true;
      panStart = { x: sx - view.tx, y: sy - view.ty };
    }
  };
  canvas.onmousemove = (ev) => {
    const rect = canvas.getBoundingClientRect();
    const sx = ev.clientX - rect.left;
    const sy = ev.clientY - rect.top;
    const w = toWorld(sx, sy);
    if (draggedNode) {
      draggedNode.x = w.x;
      draggedNode.y = w.y;
      draggedNode.pinned = true;
      draw();
    } else if (draggedZone) {
      const dx = w.x - zoneDragPrev.x;
      const dy = w.y - zoneDragPrev.y;
      if (Math.abs(dx) > 0.5 || Math.abs(dy) > 0.5) draggedZoneMoved = true;
      draggedZone.x += dx;
      draggedZone.y += dy;
      zoneDragPrev = { x: w.x, y: w.y };
      nodes
        .filter((n) => n.zone === draggedZone.zone.id)
        .forEach((n) => {
          n.x += dx;
          n.y += dy;
          if (n.pinned) n._movedWithZone = true;
        });
      draw();
    } else if (isPanning) {
      view.tx = sx - panStart.x;
      view.ty = sy - panStart.y;
      draw();
    } else {
      hoveredNode = nodes.find((n) => Math.hypot(n.x - w.x, n.y - w.y) <= 14) || null;
      const hoveredZone =
        !hoveredNode && showZones
          ? Object.values(zoneBox).find((b) => w.x >= b.x && w.x <= b.x + b.w && w.y >= b.y && w.y <= b.y + 26)
          : null;
      canvas.style.cursor = hoveredNode ? "pointer" : hoveredZone ? "move" : "grab";
    }
  };
  canvas.onmouseup = async (ev) => {
    if (draggedNode) {
      const n = draggedNode;
      draggedNode = null;
      showNodeInspector(n);
      await api("/api/map/node", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip: n.ip, x: n.x, y: n.y, pinned: true }),
      });
    } else if (draggedZone) {
      const b = draggedZone;
      const moved = draggedZoneMoved;
      draggedZone = null;
      if (moved) {
        await api("/api/map/zone", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ zone_id: b.zone.id, x: b.x, y: b.y, pinned: true }),
        });
        for (const n of nodes.filter((nd) => nd.zone === b.zone.id && nd._movedWithZone)) {
          n._movedWithZone = false;
          await api("/api/map/node", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ ip: n.ip, x: n.x, y: n.y, pinned: true }),
          });
        }
      } else {
        showZoneInspector(b.zone);
      }
    } else if (isPanning) {
      isPanning = false;
      const rect = canvas.getBoundingClientRect();
      const w = toWorld(ev.clientX - rect.left, ev.clientY - rect.top);
      const hitEdge = edges.find((e) => {
        const s = nodeByIp.get(e.source);
        const t = nodeByIp.get(e.target);
        return s && t && pointToSegDist(w.x, w.y, s.x, s.y, t.x, t.y) <= 8;
      });
      if (hitEdge) {
        showEdgeInspector(hitEdge);
      }
    }
  };

  draw();
}

async function loadCases() {
  const [cases, rules] = await Promise.all([api("/api/cases"), api("/api/cases/rules")]);
  const tbody = $("casesTableBody");
  if (!cases.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No investigation cases yet.</td></tr>';
  } else {
    tbody.innerHTML = cases
      .map(
        (c) => `
      <tr class="${c.id === state.selectedCaseId ? "selected" : ""}" onclick="selectCase(${c.id})">
        <td>${c.id}</td>
        <td>${escapeHtml(c.title)}</td>
        <td><span class="tag-pill ${c.severity === "high" || c.severity === "critical" ? "tag-alert" : ""}">${escapeHtml(c.severity.toUpperCase())}</span></td>
        <td>${escapeHtml(c.status)}</td>
        <td>${c.item_count}</td>
        <td><button class="btn btn-sm btn-danger" onclick="event.stopPropagation(); deleteCase(${c.id})">Delete</button></td>
      </tr>`
      )
      .join("");
  }

  const rbody = $("caseRulesTableBody");
  if (rbody) {
    rbody.innerHTML = rules.length
      ? rules
          .map(
            (r) => `<tr>
              <td>${escapeHtml(r.name)}</td>
              <td><span class="tag-pill">${escapeHtml(r.match_tag)}</span></td>
              <td>${escapeHtml(r.severity.toUpperCase())}</td>
              <td>${escapeHtml(r.case_title_template)}</td>
              <td>${r.auto_legal_hold ? '<span class="tag-pill tag-alert">Legal Hold</span>' : ""}${r.notify_webhook ? '<span class="tag-pill">Webhook</span>' : ""}</td>
              <td><button class="btn btn-sm btn-danger" onclick="deleteCaseRule(${r.id})">Delete</button></td>
            </tr>`
          )
          .join("")
      : '<tr><td colspan="6" class="empty-state">No custom playbooks yet (default auto-triage still catches high-severity tags).</td></tr>';
  }
}

window.deleteCaseRule = async function (ruleId) {
  await api(`/api/cases/rules/${ruleId}`, { method: "DELETE" });
  loadCases();
};

window.selectCase = async function (caseId) {
  state.selectedCaseId = caseId;
  $("downloadCaseReportBtn").disabled = false;
  const [detail, timeline] = await Promise.all([
    api(`/api/cases/${caseId}`),
    api(`/api/cases/${caseId}/timeline`),
  ]);
  const body = $("caseDetailBody");
  body.innerHTML = `
    <div style="margin-bottom:10px;">
      <strong>${escapeHtml(detail.title)}</strong> (${escapeHtml(detail.severity.toUpperCase())})
      <div class="muted" style="margin-top:4px;">${escapeHtml(detail.description || "No description.")}</div>
    </div>
    <h4 style="font-size:12px; margin:8px 0;">Evidence Items (${detail.items.length})</h4>
    ${
      detail.items.length
        ? detail.items
            .map(
              (it) => `
          <div class="artifact-card">
            <div><strong>${it.item_type.toUpperCase()} #${it.item_id}</strong></div>
            <div>${escapeHtml(it.summary)}</div>
            ${it.mitre_technique ? `<div style="color:#f59e0b;">MITRE: ${escapeHtml(it.mitre_technique)}</div>` : ""}
            ${it.note ? `<div class="muted">Note: ${escapeHtml(it.note)}</div>` : ""}
          </div>`
            )
            .join("")
        : '<div class="empty-state">No evidence items linked yet. Use "+ Case" in Packets or Sessions.</div>'
    }
    <h4 style="font-size:12px; margin:10px 0 6px 0;">Forensic Timeline (${timeline.count} events)</h4>
    ${
      timeline.events.length
        ? timeline.events
            .map(
              (ev) => `<div style="font-family:var(--mono); font-size:11px; padding:3px 0; border-bottom:1px solid #21262d;">
                <span class="muted">${formatTime(ev.timestamp)}</span>
                <span class="tag-pill">${escapeHtml(ev.service)}</span>
                ${escapeHtml(ev.src)} &rarr; ${escapeHtml(ev.dst)}
              </div>`
            )
            .join("")
        : '<div class="muted">No timeline events.</div>'
    }
  `;
  loadCases();
};

window.deleteCase = async function (caseId) {
  await api(`/api/cases/${caseId}`, { method: "DELETE" });
  if (state.selectedCaseId === caseId) {
    state.selectedCaseId = null;
    $("downloadCaseReportBtn").disabled = true;
    $("caseDetailBody").innerHTML = '<div class="empty-state">Select a case to inspect.</div>';
  }
  loadCases();
};

window.addToActiveCase = async function (itemType, itemId) {
  let caseId = state.selectedCaseId;
  if (!caseId) {
    const cases = await api("/api/cases");
    if (cases.length) {
      caseId = cases[0].id;
    } else {
      const created = await api("/api/cases", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title: "Default Investigation", severity: "medium" }),
      });
      caseId = created.id;
    }
    state.selectedCaseId = caseId;
  }
  const note = prompt(`Add ${itemType} #${itemId} to Case #${caseId}. Optional note:`, "") ?? "";
  await api(`/api/cases/${caseId}/items`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ item_type: itemType, item_id: itemId, note }),
  });
};

async function loadSavedHunts() {
  const hunts = await api("/api/hunts");
  const pktSel = $("savedPacketHuntsSelect");
  const sessSel = $("savedSessionHuntsSelect");
  if (pktSel) {
    pktSel.innerHTML = '<option value="">Saved Hunts...</option>';
    hunts.filter((h) => h.target === "packets").forEach((h) => {
      const opt = document.createElement("option");
      opt.value = h.query;
      opt.textContent = h.name;
      pktSel.appendChild(opt);
    });
  }
  if (sessSel) {
    sessSel.innerHTML = '<option value="">Saved Hunts...</option>';
    hunts.filter((h) => h.target === "sessions").forEach((h) => {
      const opt = document.createElement("option");
      opt.value = h.query;
      opt.textContent = h.name;
      sessSel.appendChild(opt);
    });
  }
}

async function loadIntel() {
  const [iocs, rules] = await Promise.all([api("/api/intel/iocs"), api("/api/intel/rules")]);
  $("iocTableBody").innerHTML = iocs.length
    ? iocs
        .map(
          (i) => `<tr>
            <td>${escapeHtml(i.ioc_type)}</td>
            <td>${escapeHtml(i.value)}</td>
            <td>${escapeHtml(i.label)}</td>
            <td><button class="btn btn-sm btn-danger" onclick="deleteIoc(${i.id})">Delete</button></td>
          </tr>`
        )
        .join("")
    : '<tr><td colspan="4" class="empty-state">No IOCs configured.</td></tr>';

  $("ruleTableBody").innerHTML = rules.length
    ? rules
        .map(
          (r) => `<tr>
            <td>${escapeHtml(r.name)}</td>
            <td>${escapeHtml(r.pattern_type)}</td>
            <td>${escapeHtml(r.pattern)}</td>
            <td><button class="btn btn-sm btn-danger" onclick="deleteRule(${r.id})">Delete</button></td>
          </tr>`
        )
        .join("")
    : '<tr><td colspan="4" class="empty-state">No signature rules configured.</td></tr>';

  if (state.activeCaptureId) {
    const arts = await api(`/api/captures/${state.activeCaptureId}/artifacts`);
    $("captureArtifactsCount").textContent = `${arts.count} artifacts`;
    $("captureArtifactsBody").innerHTML = arts.items.length
      ? arts.items
          .map(
            (a) => `<tr>
              <td>#${a.session_id}</td>
              <td>${escapeHtml(a.filename)}</td>
              <td>${escapeHtml(a.content_type)}</td>
              <td>${formatBytes(a.size)}</td>
              <td>${escapeHtml(a.sha256)}</td>
              <td><a class="btn btn-sm" href="/api/sessions/${a.session_id}/artifacts/${a.index}/download">Download</a></td>
            </tr>`
          )
          .join("")
      : '<tr><td colspan="6" class="empty-state">No carved HTTP artifacts in this capture.</td></tr>';
  } else {
    $("captureArtifactsCount").textContent = "Select a capture";
    $("captureArtifactsBody").innerHTML = '<tr><td colspan="6" class="empty-state">Select a capture to view carved artifacts.</td></tr>';
  }
}

window.deleteIoc = async function (id) {
  await api(`/api/intel/iocs/${id}`, { method: "DELETE" });
  loadIntel();
};

window.deleteRule = async function (id) {
  await api(`/api/intel/rules/${id}`, { method: "DELETE" });
  loadIntel();
};

async function loadLiveAndWatch() {
  try {
    const [watch, live, health, settings, sensors] = await Promise.all([
      api("/api/live/watch"),
      api("/api/live/interfaces"),
      api("/api/health/details"),
      api("/api/settings"),
      api("/api/live/sensors"),
    ]);
    $("watchStatusText").textContent = `${watch.watch_dir} (${watch.pending_files.length} pending)`;
    $("opsHealthText").textContent = `DB: ${formatBytes(health.db_size_bytes)} | Captures: ${formatBytes(health.captures_size_bytes)} | Free Disk: ${formatBytes(health.disk_free_bytes)} | Plugins: ${health.plugins_loaded.length}`;
    $("settingCarveHttp").checked = settings.carve_http;
    $("settingRedactPii").checked = settings.redact_pii;
    $("settingAutoCase").checked = settings.auto_case_on_ingest;
    if ($("deploySensorServer") && !$("deploySensorServer").value) {
      $("deploySensorServer").value = window.location.origin;
    }
    if ($("connectedSensorsList")) {
      $("connectedSensorsList").innerHTML = sensors.length
        ? sensors
            .map(
              (s) =>
                `<span class="tag-pill" style="border-color:${s.online ? "#3fb950" : "#8b949e"}; color:${s.online ? "#7ee787" : "#8b949e"};">${s.online ? "●" : "○"} ${escapeHtml(s.sensor_name)} (${escapeHtml(s.interface || "-")})</span>`
            )
            .join("")
        : '<span class="muted">No remote sensors reporting yet</span>';
    }
    updateSensorPreview();
    try {
      const [authSt, auditRows] = await Promise.all([api("/api/auth/status"), api("/api/auth/audit?limit=30")]);
      if ($("authStatusBadge")) {
        $("authStatusBadge").textContent = authSt.auth_enabled
          ? `Auth: ON (${authSt.user ? authSt.user.username : "Guest"})`
          : "Auth: Local Single-User Mode";
      }
      if ($("auditLogBody")) {
        $("auditLogBody").innerHTML = auditRows.length
          ? auditRows
              .map(
                (a) => `<tr>
                  <td>${formatTime(a.created_at)}</td>
                  <td>${escapeHtml(a.username)}</td>
                  <td>${escapeHtml(a.action)}</td>
                  <td>${escapeHtml(a.resource)}</td>
                  <td>${escapeHtml(a.detail)}</td>
                </tr>`
              )
              .join("")
          : '<tr><td colspan="5" class="empty-state">No audit events recorded yet.</td></tr>';
      }
    } catch (_) {}
    const sel = $("liveIfaceSelect");
    sel.innerHTML = "";
    if (live.available && live.interfaces.length) {
      for (const iface of live.interfaces) {
        const opt = document.createElement("option");
        opt.value = iface.split(".")[0].trim();
        opt.textContent = iface;
        sel.appendChild(opt);
      }
      $("startLiveBtn").disabled = false;
      $("liveStatusText").textContent = `Using ${live.tool}`;
    } else {
      const opt = document.createElement("option");
      opt.textContent = "Unavailable";
      sel.appendChild(opt);
      $("startLiveBtn").disabled = true;
      $("liveStatusText").textContent = live.message || "dumpcap/tshark not found";
    }
  } catch (_) {}
}

function buildSensorInstallerUrl() {
  const params = new URLSearchParams({
    os: $("deploySensorOs").value,
    server_url: $("deploySensorServer").value.trim() || window.location.origin,
    sensor_name: $("deploySensorName").value.trim() || "sensor-01",
    interface: $("deploySensorIface").value.trim() || "eth0",
    interval: $("deploySensorInterval").value.trim() || "30",
    compress: "true",
  });
  const bpf = $("deploySensorBpf").value.trim();
  if (bpf) params.set("bpf", bpf);
  const key = $("deploySensorKey").value.trim();
  if (key) params.set("api_key", key);
  return `${($("deploySensorServer").value.trim() || window.location.origin).replace(/\/$/, "")}/api/live/sensor/installer?${params.toString()}`;
}

function getSensorOneLiner() {
  const url = buildSensorInstallerUrl();
  if ($("deploySensorOs").value === "windows") {
    return `powershell -ExecutionPolicy Bypass -Command "irm '${url}' | iex"`;
  }
  return `curl -fsSL '${url}' | sudo bash`;
}

function updateSensorPreview() {
  if ($("deploySensorPreview")) {
    $("deploySensorPreview").textContent = getSensorOneLiner();
  }
}

window.brushTimeline = function (startEpoch, endEpoch) {
  state.startTime = new Date(startEpoch * 1000).toISOString();
  state.endTime = new Date(endEpoch * 1000).toISOString();
  updateTimeBadge();
  state.packetPage = 0;
  switchTab("packets");
  loadPackets();
};

window.filterByIp = function (ip) {
  state.displayFilter = `ip.addr == ${ip}`;
  $("displayFilterInput").value = state.displayFilter;
  saveFilterHistory(state.displayFilter);
  state.packetPage = 0;
  switchTab("packets");
  loadPackets();
};

function switchTab(tabName) {
  state.activeTab = tabName;
  document.querySelectorAll(".tab-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tabName);
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("active", p.id === `tab-${tabName}`);
  });
  $("filterBar").style.display = tabName === "packets" ? "flex" : "none";
}

async function refreshActiveTab() {
  if (state.activeTab === "packets") await loadPackets();
  else if (state.activeTab === "sessions") await loadSessions();
  else if (state.activeTab === "spiview") await loadSPIView();
  else if (state.activeTab === "conversations") await loadConversations();
  else if (state.activeTab === "map") await loadNetworkMap();
  else if (state.activeTab === "cases") await loadCases();
  else if (state.activeTab === "intel") await loadIntel();
  else if (state.activeTab === "captures") {
    await loadCaptures();
    await loadLiveAndWatch();
  }
}

function initEvents() {
  renderFilterHistory();
  initSessionColumnsMenu();

  $("authModalBtn").addEventListener("click", openAuthModal);
  $("closeAuthModalBtn").addEventListener("click", () => { $("authModal").hidden = true; });
  $("copyPacketJsonBtn").addEventListener("click", async () => {
    if (!state.lastPacketDetail) return;
    await navigator.clipboard.writeText(JSON.stringify(state.lastPacketDetail, null, 2));
    $("copyPacketJsonBtn").textContent = "Copied!";
    setTimeout(() => { $("copyPacketJsonBtn").textContent = "Copy JSON"; }, 1200);
  });
  $("sessionColsBtn").addEventListener("click", (e) => {
    e.stopPropagation();
    $("sessionColsMenu").hidden = !$("sessionColsMenu").hidden;
  });
  document.addEventListener("click", (e) => {
    if ($("sessionColsMenu") && !$("sessionColsMenu").contains(e.target) && e.target !== $("sessionColsBtn")) {
      $("sessionColsMenu").hidden = true;
    }
  });

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      switchTab(btn.dataset.tab);
      refreshActiveTab();
    });
  });

  $("captureSelect").addEventListener("change", (e) => {
    state.activeCaptureId = e.target.value ? Number(e.target.value) : null;
    state.packetPage = 0;
    state.selectedPacketId = null;
    state.selectedSessionId = null;
    state.startTime = null;
    state.endTime = null;
    updateTimeBadge();
    refreshActiveTab();
  });

  $("applyFilterBtn").addEventListener("click", () => {
    state.displayFilter = $("displayFilterInput").value.trim();
    saveFilterHistory(state.displayFilter);
    state.packetPage = 0;
    loadPackets();
  });

  $("displayFilterInput").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      state.displayFilter = $("displayFilterInput").value.trim();
      saveFilterHistory(state.displayFilter);
      state.packetPage = 0;
      loadPackets();
    }
  });

  $("filterHistorySelect").addEventListener("change", (e) => {
    if (!e.target.value) return;
    $("displayFilterInput").value = e.target.value;
    state.displayFilter = e.target.value;
    state.packetPage = 0;
    loadPackets();
    e.target.value = "";
  });

  $("clearFilterBtn").addEventListener("click", () => {
    $("displayFilterInput").value = "";
    state.displayFilter = "";
    state.startTime = null;
    state.endTime = null;
    updateTimeBadge();
    state.packetPage = 0;
    loadPackets();
  });

  $("exportPacketsBtn").addEventListener("click", () => {
    const params = buildPacketParams(false);
    window.location.href = `/api/packets/export?${params.toString()}`;
  });
  $("exportPacketsCsvBtn").addEventListener("click", () => {
    const params = buildPacketParams(false);
    window.location.href = `/api/packets/export/csv?${params.toString()}`;
  });
  $("exportPacketsJsonlBtn").addEventListener("click", () => {
    const params = buildPacketParams(false);
    window.location.href = `/api/packets/export/jsonl?${params.toString()}`;
  });
  $("exportSessionsCsvBtn").addEventListener("click", () => {
    const params = new URLSearchParams();
    if (state.activeCaptureId) params.set("capture_id", String(state.activeCaptureId));
    const q = $("sessionSearchInput").value.trim();
    if (q) params.set("q", q);
    window.location.href = `/api/sessions/export/csv?${params.toString()}`;
  });
  $("exportSessionsJsonlBtn").addEventListener("click", () => {
    const params = new URLSearchParams();
    if (state.activeCaptureId) params.set("capture_id", String(state.activeCaptureId));
    const q = $("sessionSearchInput").value.trim();
    if (q) params.set("q", q);
    window.location.href = `/api/sessions/export/jsonl?${params.toString()}`;
  });
  $("exportStixBtn").addEventListener("click", () => {
    window.location.href = "/api/intel/stix";
  });
  $("importLogsInput").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const form = new FormData();
    form.append("file", file);
    const res = await api("/api/intel/import-logs", { method: "POST", body: form });
    $("intelScanStatus").textContent = `Imported ${res.imported_sessions} log sessions (Capture #${res.capture_id}).`;
    await loadCaptures();
    e.target.value = "";
  });
  $("saveSettingsBtn").addEventListener("click", async () => {
    await api("/api/settings", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        carve_http: $("settingCarveHttp").checked,
        redact_pii: $("settingRedactPii").checked,
        auto_case_on_ingest: $("settingAutoCase").checked,
      }),
    });
    $("opsHealthText").textContent += " | Settings saved";
  });

  document.querySelectorAll(".chip[data-filter]").forEach((chip) => {
    chip.addEventListener("click", () => {
      $("displayFilterInput").value = chip.dataset.filter;
      state.displayFilter = chip.dataset.filter;
      saveFilterHistory(state.displayFilter);
      state.packetPage = 0;
      loadPackets();
    });
  });

  $("pktPrevBtn").addEventListener("click", () => {
    if (state.packetPage > 0) {
      state.packetPage -= 1;
      loadPackets();
    }
  });

  $("pktNextBtn").addEventListener("click", () => {
    state.packetPage += 1;
    loadPackets();
  });

  $("sessionSearchBtn").addEventListener("click", () => {
    state.sessionPage = 0;
    loadSessions();
  });
  $("sessionSortSelect").addEventListener("change", () => {
    state.sessionPage = 0;
    loadSessions();
  });
  $("sessionSearchInput").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      state.sessionPage = 0;
      loadSessions();
    }
  });

  $("sessionPageSizeSelect").addEventListener("change", (e) => {
    state.sessionLimit = Number(e.target.value);
    state.sessionPage = 0;
    loadSessions();
  });
  $("sessPrevBtn").addEventListener("click", () => {
    if (state.sessionPage > 0) {
      state.sessionPage -= 1;
      loadSessions();
    }
  });
  $("sessNextBtn").addEventListener("click", () => {
    state.sessionPage += 1;
    loadSessions();
  });

  $("tlBoundingSelect").addEventListener("change", (e) => {
    state.timelineBounding = e.target.value;
    loadTimeline();
  });

  $("tlMetricGroup").querySelectorAll(".tl-pill").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("tlMetricGroup").querySelectorAll(".tl-pill").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.timelineMetric = btn.dataset.metric;
      loadTimeline();
    });
  });

  $("tlStyleGroup").querySelectorAll(".tl-pill").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("tlStyleGroup").querySelectorAll(".tl-pill").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.timelineStyle = btn.dataset.style;
      drawTimelineCanvas();
    });
  });

  $("tlApplyTimeBtn").addEventListener("click", () => {
    const s = $("tlStartInput").value.trim();
    const e = $("tlEndInput").value.trim();
    state.startTime = s ? new Date(s.replace(" ", "T") + (s.endsWith("Z") ? "" : "Z")).toISOString() : null;
    state.endTime = e ? new Date(e.replace(" ", "T") + (e.endsWith("Z") ? "" : "Z")).toISOString() : null;
    updateTimeBadge();
    state.sessionPage = 0;
    loadSessions();
  });

  $("tlResetZoomBtn").addEventListener("click", () => {
    state.startTime = null;
    state.endTime = null;
    $("tlStartInput").value = "";
    $("tlEndInput").value = "";
    updateTimeBadge();
    state.sessionPage = 0;
    loadSessions();
  });

  $("tlZoomOutBtn").addEventListener("click", () => {
    const data = state.timelineData;
    if (!data || !data.start_time || !data.end_time) return;
    const s = new Date(data.start_time).getTime();
    const e = new Date(data.end_time).getTime();
    const half = Math.max(500, (e - s) / 2);
    state.startTime = new Date(s - half).toISOString();
    state.endTime = new Date(e + half).toISOString();
    updateTimeBadge();
    state.sessionPage = 0;
    loadSessions();
  });

  $("tlZoomInBtn").addEventListener("click", () => {
    const data = state.timelineData;
    if (!data || !data.start_time || !data.end_time) return;
    const s = new Date(data.start_time).getTime();
    const e = new Date(data.end_time).getTime();
    const quarter = (e - s) / 4;
    if (quarter < 100) return;
    state.startTime = new Date(s + quarter).toISOString();
    state.endTime = new Date(e - quarter).toISOString();
    updateTimeBadge();
    state.sessionPage = 0;
    loadSessions();
  });

  // Canvas drag-brush zoom & hover tooltip
  const tlCanvas = $("arkimeTimelineCanvas");
  let dragStartX = null;
  tlCanvas.addEventListener("mousedown", (e) => {
    const rect = tlCanvas.getBoundingClientRect();
    dragStartX = e.clientX - rect.left;
  });
  tlCanvas.addEventListener("mousemove", (e) => {
    const rect = tlCanvas.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const data = state.timelineData;
    if (data && data.buckets && data.buckets.length) {
      const padL = 42;
      const plotW = tlCanvas.width - padL - 12;
      const idx = Math.floor(((x - padL) / plotW) * data.buckets.length);
      if (idx >= 0 && idx < data.buckets.length) {
        const b = data.buckets[idx];
        $("tlHoverInfo").textContent = `${formatAxisTime(b.start)}  |  ${state.timelineMetric}: ${b.value}`;
      }
    }
    if (dragStartX !== null) {
      drawTimelineCanvas({ x1: dragStartX, x2: x });
    }
  });
  window.addEventListener("mouseup", (e) => {
    if (dragStartX === null) return;
    const rect = tlCanvas.getBoundingClientRect();
    const dragEndX = e.clientX - rect.left;
    const startX = dragStartX;
    dragStartX = null;

    const data = state.timelineData;
    if (!data || !data.buckets || !data.buckets.length || Math.abs(dragEndX - startX) < 8) {
      drawTimelineCanvas();
      return;
    }
    const padL = 42;
    const plotW = tlCanvas.width - padL - 12;
    const i1 = Math.max(0, Math.min(data.buckets.length - 1, Math.floor(((Math.min(startX, dragEndX) - padL) / plotW) * data.buckets.length)));
    const i2 = Math.max(0, Math.min(data.buckets.length - 1, Math.floor(((Math.max(startX, dragEndX) - padL) / plotW) * data.buckets.length)));
    state.startTime = new Date(data.buckets[i1].start * 1000).toISOString();
    state.endTime = new Date(data.buckets[i2].end * 1000).toISOString();
    updateTimeBadge();
    state.sessionPage = 0;
    loadSessions();
  });
  window.addEventListener("resize", () => {
    if (state.activeTab === "sessions") drawTimelineCanvas();
  });

  $("filterByFlowBtn").addEventListener("click", () => {
    if (!state.selectedSessionFlowId) return;
    state.displayFilter = `flow.id == "${state.selectedSessionFlowId}"`;
    $("displayFilterInput").value = state.displayFilter;
    state.packetPage = 0;
    switchTab("packets");
    loadPackets();
  });

  $("exportSessionPcapBtn").addEventListener("click", () => {
    if (!state.selectedSessionId) return;
    window.location.href = `/api/sessions/${state.selectedSessionId}/pcap`;
  });

  $("fileUploadInput").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    if (file) await uploadFile(file);
    e.target.value = "";
  });

  const dz = $("uploadDropzone");
  dz.addEventListener("dragover", (e) => {
    e.preventDefault();
    dz.classList.add("dragover");
  });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", async (e) => {
    e.preventDefault();
    dz.classList.remove("dragover");
    const file = e.dataTransfer.files[0];
    if (file) await uploadFile(file);
  });

  $("spiRefreshBtn").addEventListener("click", loadSPIView);
  $("spiGraphFieldSelect").addEventListener("change", loadSPIView);
  $("spiSearchInput").addEventListener("keydown", (e) => {
    if (e.key === "Enter") loadSPIView();
  });

  $("mapRefreshBtn").addEventListener("click", loadNetworkMap);
  $("mapServiceSelect").addEventListener("change", loadNetworkMap);
  $("mapThreatsOnly").addEventListener("change", loadNetworkMap);
  $("mapShowZones").addEventListener("change", loadNetworkMap);
  $("mapSearchInput").addEventListener("keydown", (e) => {
    if (e.key === "Enter") loadNetworkMap();
  });
  $("mapResetLayoutBtn").addEventListener("click", async () => {
    await api("/api/map/layout", { method: "DELETE" });
    loadNetworkMap();
  });

  function mapExportUrl(fmt) {
    const params = new URLSearchParams({ format: fmt });
    if (state.activeCaptureId) params.set("capture_id", String(state.activeCaptureId));
    const q = $("mapSearchInput").value.trim();
    if (q) params.set("q", q);
    const svc = $("mapServiceSelect").value;
    if (svc) params.set("service", svc);
    if ($("mapThreatsOnly").checked) params.set("threat_only", "true");
    return `/api/map/export?${params.toString()}`;
  }

  $("mapExportPngBtn").addEventListener("click", () => {
    const canvas = $("networkMapCanvas");
    if (!canvas) return;
    const tmp = document.createElement("canvas");
    tmp.width = canvas.width;
    tmp.height = canvas.height;
    const tctx = tmp.getContext("2d");
    tctx.fillStyle = "#0b1117";
    tctx.fillRect(0, 0, tmp.width, tmp.height);
    tctx.drawImage(canvas, 0, 0);
    const a = document.createElement("a");
    a.href = tmp.toDataURL("image/png");
    a.download = "wirechisel_network_map.png";
    a.click();
  });
  $("mapExportJsonBtn").addEventListener("click", () => { window.location.href = mapExportUrl("json"); });
  $("mapExportGraphmlBtn").addEventListener("click", () => { window.location.href = mapExportUrl("graphml"); });
  $("mapExportMermaidBtn").addEventListener("click", () => { window.location.href = mapExportUrl("mermaid"); });

  $("createCaseBtn").addEventListener("click", async () => {
    const title = $("caseTitleInput").value.trim();
    if (!title) return;
    await api("/api/cases", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title,
        severity: $("caseSeveritySelect").value,
        description: $("caseDescInput").value.trim(),
      }),
    });
    $("caseTitleInput").value = "";
    $("caseDescInput").value = "";
    loadCases();
  });

  $("downloadCaseReportBtn").addEventListener("click", () => {
    if (!state.selectedCaseId) return;
    window.location.href = `/api/cases/${state.selectedCaseId}/report`;
  });

  $("autoTriageBtn").addEventListener("click", async () => {
    if (!state.activeCaptureId) {
      $("caseAutoStatus").textContent = "Select a capture first.";
      return;
    }
    const res = await api(`/api/cases/auto-triage/${state.activeCaptureId}`, { method: "POST" });
    $("caseAutoStatus").textContent = `Auto-triage created/updated ${res.cases_created.length} case(s).`;
    loadCases();
  });

  $("addCaseRuleBtn").addEventListener("click", async () => {
    const name = $("caseRuleNameInput").value.trim();
    const matchTag = $("caseRuleTagInput").value.trim();
    if (!name || !matchTag) return;
    await api("/api/cases/rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name,
        match_tag: matchTag,
        severity: $("caseRuleSevSelect").value,
        case_title_template: $("caseRuleTplInput").value.trim() || "Playbook Alert: {tag} ({dst_ip})",
        auto_legal_hold: $("caseRuleLegalHold").checked,
        notify_webhook: $("caseRuleWebhook").checked,
      }),
    });
    $("caseRuleNameInput").value = "";
    $("caseRuleTagInput").value = "";
    loadCases();
  });

  $("loadDefaultPlaybooksBtn").addEventListener("click", async () => {
    const res = await api("/api/intel/starter-pack", { method: "POST" });
    $("caseAutoStatus").textContent = `Loaded +${res.playbooks_added} default playbook(s) (+${res.rules_added} intel rules).`;
    loadCases();
  });

  async function promoteHunt(target, query) {
    const q = (query || "").trim();
    if (!q) return;
    const title = prompt("Case title for promoted hunt:", `Hunt: ${q.slice(0, 40)}`);
    if (!title) return;
    const res = await api("/api/cases/promote-hunt", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title,
        target,
        query: q,
        capture_id: state.activeCaptureId,
      }),
    });
    state.selectedCaseId = res.case_id;
    switchTab("cases");
    await loadCases();
    selectCase(res.case_id);
  }

  $("promotePacketHuntBtn").addEventListener("click", () => promoteHunt("packets", $("displayFilterInput").value));
  $("promoteSessionHuntBtn").addEventListener("click", () => promoteHunt("sessions", $("sessionSearchInput").value));

  ["deploySensorOs", "deploySensorServer", "deploySensorName", "deploySensorIface", "deploySensorInterval", "deploySensorBpf", "deploySensorKey"].forEach((id) => {
    $(id).addEventListener("input", updateSensorPreview);
    $(id).addEventListener("change", updateSensorPreview);
  });
  $("copySensorCmdBtn").addEventListener("click", async () => {
    const cmd = getSensorOneLiner();
    try {
      await navigator.clipboard.writeText(cmd);
      $("copySensorCmdBtn").textContent = "Copied!";
      setTimeout(() => { $("copySensorCmdBtn").textContent = "Copy One-Liner"; }, 1200);
    } catch (_) {}
  });
  $("downloadInstallerBtn").addEventListener("click", () => {
    window.location.href = buildSensorInstallerUrl();
  });
  $("downloadSensorPyBtn").addEventListener("click", () => {
    window.location.href = "/api/live/sensor/script";
  });

  $("runDiffBtn").addEventListener("click", async () => {
    const b = $("diffBaselineSelect").value;
    const t = $("diffTargetSelect").value;
    if (!b || !t) return;
    const res = await api(`/api/captures/diff?baseline_id=${b}&target_id=${t}`);
    $("diffResultsBox").innerHTML = `
      <strong>New IPs (${res.new_ips.length}):</strong> ${escapeHtml(res.new_ips.join(", ") || "None")} |
      <strong>New External (${res.new_external_ips.length}):</strong> ${escapeHtml(res.new_external_ips.join(", ") || "None")} |
      <strong>New Ports (${res.new_dst_ports.length}):</strong> ${escapeHtml(res.new_dst_ports.join(", ") || "None")} |
      <strong>New JA3 (${res.new_ja3.length}):</strong> ${escapeHtml(res.new_ja3.join(", ") || "None")} |
      <strong>New Domains (${res.new_domains.length}):</strong> ${escapeHtml(res.new_domains.join(", ") || "None")}
    `;
  });

  $("savedPacketHuntsSelect").addEventListener("change", (e) => {
    if (!e.target.value) return;
    $("displayFilterInput").value = e.target.value;
    state.displayFilter = e.target.value;
    state.packetPage = 0;
    loadPackets();
    e.target.value = "";
  });

  $("savePacketHuntBtn").addEventListener("click", async () => {
    const q = $("displayFilterInput").value.trim();
    if (!q) return;
    const name = prompt("Name this Packet Hunt query:", q.slice(0, 30));
    if (!name) return;
    await api("/api/hunts", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, target: "packets", query: q }),
    });
    loadSavedHunts();
  });

  $("savedSessionHuntsSelect").addEventListener("change", (e) => {
    if (!e.target.value) return;
    $("sessionSearchInput").value = e.target.value;
    state.sessionPage = 0;
    loadSessions();
    e.target.value = "";
  });

  $("saveSessionHuntBtn").addEventListener("click", async () => {
    const q = $("sessionSearchInput").value.trim();
    if (!q) return;
    const name = prompt("Name this Session Hunt query:", q.slice(0, 30));
    if (!name) return;
    await api("/api/hunts", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, target: "sessions", query: q }),
    });
    loadSavedHunts();
  });

  $("addIocBtn").addEventListener("click", async () => {
    const val = $("iocValueInput").value.trim();
    if (!val) return;
    await api("/api/intel/iocs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ioc_type: $("iocTypeSelect").value,
        value: val,
        label: $("iocLabelInput").value.trim() || "ioc",
      }),
    });
    $("iocValueInput").value = "";
    loadIntel();
  });

  $("addRuleBtn").addEventListener("click", async () => {
    const name = $("ruleNameInput").value.trim();
    const pattern = $("rulePatternInput").value;
    if (!name || !pattern) return;
    await api("/api/intel/rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name,
        pattern,
        pattern_type: $("ruleTypeSelect").value,
      }),
    });
    $("ruleNameInput").value = "";
    $("rulePatternInput").value = "";
    loadIntel();
  });

  $("scanCaptureIntelBtn").addEventListener("click", async () => {
    if (!state.activeCaptureId) {
      $("intelScanStatus").textContent = "Select a capture first.";
      return;
    }
    const res = await api(`/api/intel/scan/${state.activeCaptureId}`, { method: "POST" });
    $("intelScanStatus").textContent = `Scan complete: ${res.matched_sessions} session(s) matched.`;
  });

  $("loadStarterPackBtn").addEventListener("click", async () => {
    const res = await api("/api/intel/starter-pack", { method: "POST" });
    $("intelScanStatus").textContent = `Loaded starter pack: +${res.rules_added} rule(s), +${res.playbooks_added} playbook(s).`;
    loadIntel();
  });

  $("syncFeodoBtn").addEventListener("click", async () => {
    try {
      const res = await api("/api/intel/sync-feeds?feed=feodo", { method: "POST" });
      $("intelScanStatus").textContent = `Synced Feodo Tracker: +${res.iocs_added} IP IOCs.`;
      loadIntel();
    } catch (e) { $("intelScanStatus").textContent = e.message; }
  });

  $("syncSslblBtn").addEventListener("click", async () => {
    try {
      const res = await api("/api/intel/sync-feeds?feed=sslbl", { method: "POST" });
      $("intelScanStatus").textContent = `Synced SSLBL: +${res.iocs_added} JA3 IOCs.`;
      loadIntel();
    } catch (e) { $("intelScanStatus").textContent = e.message; }
  });

  $("scanWatchBtn").addEventListener("click", async () => {
    const res = await api("/api/live/watch/scan", { method: "POST" });
    await loadCaptures();
    await loadLiveAndWatch();
    $("watchStatusText").textContent += ` | Ingested ${res.ingested.length} file(s)`;
  });

  $("startLiveBtn").addEventListener("click", async () => {
    $("liveStatusText").textContent = "Capturing...";
    const res = await api("/api/live/capture", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        interface: $("liveIfaceSelect").value,
        bpf_filter: $("liveBpfInput").value.trim() || null,
        duration_sec: Number($("liveDurationInput").value) || 5,
      }),
    });
    await loadCaptures();
    $("liveStatusText").textContent = `Captured #${res.id} (${res.packet_count} pkts)`;
  });

  // Keyboard navigation: Ctrl+K focuses filter/search, ArrowUp/ArrowDown steps packet rows
  window.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (state.activeTab === "packets") $("displayFilterInput").focus();
      else if (state.activeTab === "sessions") $("sessionSearchInput").focus();
      else if (state.activeTab === "spiview") $("spiSearchInput").focus();
      else if (state.activeTab === "conversations") $("convSearchInput").focus();
      return;
    }
    if (document.activeElement && ["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName)) return;
    if (state.activeTab === "packets" && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
      const rows = Array.from(document.querySelectorAll("#packetTableBody tr[data-packet-id]"));
      if (!rows.length) return;
      e.preventDefault();
      const idx = rows.findIndex((r) => Number(r.dataset.packetId) === state.selectedPacketId);
      const nextIdx = e.key === "ArrowDown" ? Math.min(rows.length - 1, idx + 1) : Math.max(0, idx <= 0 ? 0 : idx - 1);
      selectPacket(Number(rows[nextIdx].dataset.packetId));
      rows[nextIdx].scrollIntoView({ block: "nearest" });
    }
  });

  $("toggleConvGraphBtn").addEventListener("click", () => {
    state.showConvGraph = !state.showConvGraph;
    $("convGraphPane").style.display = state.showConvGraph ? "flex" : "none";
    $("convSplitter").style.display = state.showConvGraph ? "flex" : "none";
    if (state.showConvGraph) loadConversations();
  });

  // Draggable vertical splitter between Connections Graph and Conversations table
  const convSplitter = $("convSplitter");
  let resizingConv = false;
  convSplitter.addEventListener("mousedown", (e) => {
    e.preventDefault();
    resizingConv = true;
    document.body.style.cursor = "row-resize";
  });
  window.addEventListener("mousemove", (e) => {
    if (!resizingConv) return;
    const layoutRect = $("convLayout").getBoundingClientRect();
    const newH = Math.max(120, Math.min(layoutRect.height - 130, e.clientY - layoutRect.top));
    $("convGraphPane").style.height = `${newH}px`;
  });
  window.addEventListener("mouseup", () => {
    if (resizingConv) {
      resizingConv = false;
      document.body.style.cursor = "";
    }
  });

  $("convSearchBtn").addEventListener("click", loadConversations);
  $("convSortSelect").addEventListener("change", loadConversations);
  $("convSearchInput").addEventListener("keydown", (e) => {
    if (e.key === "Enter") loadConversations();
  });

  $("refreshCapturesBtn").addEventListener("click", loadCaptures);
}

function initTooltips() {
  const tip = document.createElement("div");
  tip.className = "ps-tooltip";
  document.body.appendChild(tip);

  let activeTarget = null;
  document.addEventListener("mouseover", (e) => {
    const el = e.target.closest("button[title], label.btn[title], [data-tip]");
    if (!el) return;
    const text = el.getAttribute("data-tip") || el.getAttribute("title");
    if (!text) return;
    if (el.hasAttribute("title")) {
      el.setAttribute("data-tip", text);
      el.removeAttribute("title");
    }
    activeTarget = el;
    tip.textContent = text;
    tip.classList.add("visible");
    const rect = el.getBoundingClientRect();
    const tipRect = tip.getBoundingClientRect();
    const top = rect.top - tipRect.height - 6 > 4 ? rect.top - tipRect.height - 6 : rect.bottom + 6;
    const left = Math.max(6, Math.min(window.innerWidth - tipRect.width - 6, rect.left + rect.width / 2 - tipRect.width / 2));
    tip.style.top = `${top}px`;
    tip.style.left = `${left}px`;
  });

  document.addEventListener("mouseout", (e) => {
    if (activeTarget && !activeTarget.contains(e.relatedTarget)) {
      tip.classList.remove("visible");
      activeTarget = null;
    }
  });
}

function initWebSocketFeed() {
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  try {
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/events`);
    ws.onmessage = async (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        const banner = $("liveEventBanner");
        if (banner && (msg.type === "capture_ingested" || msg.type === "watch_ingested")) {
          banner.hidden = false;
          banner.textContent = `Live: ${msg.data.filename} (${msg.data.packet_count ?? ""} pkts)`;
          setTimeout(() => { banner.hidden = true; }, 4500);
          await loadCaptures();
        }
      } catch (_) {}
    };
  } catch (_) {}
}

(async function boot() {
  initTooltips();
  initEvents();
  initWebSocketFeed();
  await loadCaptures();
  await loadSavedHunts();
  await refreshActiveTab();
})();
